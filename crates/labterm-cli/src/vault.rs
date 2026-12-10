//! keyd's one vault: read `/bridge/me`, open the vault key with the device's
//! ML-KEM-1024 key, check it against the commitment from the enrolment file,
//! pull the vault and turn its `ssh_key`, `known_host` and `secret` items
//! into served keys, host pins and secrets.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use labterm_bridge::server::ServerClient;
use labterm_bridge::vault::VaultState;
use labterm_core::agent_server::ServedKey;
use labterm_crypto::encoding::unb64_array;
use labterm_crypto::sealed;
use labterm_crypto::suite2::{KEM_SEED_LEN, KemKeyPair};
use labterm_proto::bridge::{BridgeKind, KeydEnrolment};
use labterm_proto::entities::payload::{KnownHost, Secret, SshKey};
use labterm_proto::sync::PullRequest;
use russh::keys::PublicKey;
use tokio::sync::Mutex;

use crate::enrol::Stored;
use crate::error::{Error, Result};
use crate::keyd::{KeySource, Loaded};
use crate::seal::Protection;
use crate::secrets::{SecretValue, parse_date, valid_name};

/// Pages pulled per refresh at most; a vault this small never needs more.
const MAX_PAGES: usize = 50;

/// The [`KeySource`] of an enrolled keyd.
pub struct VaultSource {
    server: ServerClient,
    kem: KemKeyPair,
    enrolment: KeydEnrolment,
    protection: Option<Protection>,
    state: Mutex<Option<VaultState>>,
}

impl std::fmt::Debug for VaultSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSource")
            .field("vault_id", &self.enrolment.vault_id)
            .finish()
    }
}

impl VaultSource {
    /// Source for a stored enrolment.
    pub fn new(enrolment: KeydEnrolment) -> Result<Arc<Self>> {
        let seed: [u8; KEM_SEED_LEN] = unb64_array(&enrolment.kem_seed)
            .map_err(|_| Error::Enrolment("kem_seed is not 64 bytes".into()))?;
        let server = ServerClient::new(enrolment.server.trim(), enrolment.token.clone())
            .map_err(|e| Error::Enrolment(e.to_string()))?;
        Ok(Arc::new(Self {
            server,
            kem: KemKeyPair::from_seed(&seed),
            enrolment,
            protection: None,
            state: Mutex::new(None),
        }))
    }

    /// Source for an enrolment read with [`crate::enrol::load`], which also
    /// reports how it is kept at rest.
    pub fn from_stored(stored: Stored) -> Result<Arc<Self>> {
        let mut source = Arc::into_inner(Self::new(stored.enrolment)?).expect("just made");
        source.protection = Some(stored.protection);
        Ok(Arc::new(source))
    }

    async fn refresh(&self) -> Result<Loaded> {
        let me = self
            .server
            .me()
            .await
            .map_err(|e| Error::Vault(e.to_string()))?;
        if me.kind != BridgeKind::Keyd {
            return Err(Error::Vault("this token is not a keyd device".into()));
        }
        let e = &self.enrolment;
        let v = me
            .vaults
            .iter()
            .find(|v| v.vault_id == e.vault_id)
            .ok_or_else(|| Error::Vault("the server no longer lists the enrolled vault".into()))?;
        let sealed_key = match (&v.sealed_key, v.key_version == e.key_version) {
            (Some(k), true) => k,
            _ => {
                return Err(Error::Vault(
                    "the vault key was rotated: enrol a new keyd device".into(),
                ));
            }
        };
        let key = sealed::open_vault_key_v2_with(&self.kem, &e.vault_id.to_string(), sealed_key)
            .map_err(|_| Error::Vault("cannot open the sealed vault key".into()))?;
        let commitment = sealed::vault_key_commitment(
            &e.vault_id.to_string(),
            u64::try_from(e.key_version).unwrap_or_default(),
            &key,
        );
        if commitment != e.key_commitment {
            // The server handed over a key the cabinet did not commit to.
            return Err(Error::Vault(
                "the vault key does not match the enrolment: refusing it".into(),
            ));
        }

        let mut guard = self.state.lock().await;
        let state = guard.get_or_insert_with(|| {
            VaultState::new(v.vault_id, v.name.clone(), v.kind, v.role, v.key_version)
        });
        if state.key.is_none() {
            state.key = Some(key);
            state.reset();
        }
        for _ in 0..MAX_PAGES {
            let resp = self
                .server
                .pull(&PullRequest {
                    protocol: labterm_proto::sync::SYNC_PROTOCOL,
                    cursors: [(state.id, state.cursor)].into_iter().collect(),
                    limit: Some(1000),
                })
                .await
                .map_err(|e| Error::Vault(e.to_string()))?;
            let id = state.id;
            for entity in resp.entities.iter().filter(|x| x.vault_id == id) {
                state.apply(entity);
            }
            if let Some(c) = resp.cursors.get(&state.id) {
                state.cursor = state.cursor.max(*c);
            }
            if !resp.has_more {
                break;
            }
        }
        Ok(items(state))
    }
}

/// Served keys and pins from a decrypted vault. Items keyd can't use (agent
/// or FIDO2 keys, encrypted keys, two keys with one label) are skipped with
/// a warning, never guessed at.
pub fn items(state: &VaultState) -> Loaded {
    let mut keys: Vec<ServedKey> = Vec::new();
    let mut duplicate: Vec<String> = Vec::new();
    for (_, _, k) in state.iter_kind::<SshKey>("ssh_key") {
        if k.private_key.trim().is_empty() {
            continue;
        }
        match labterm_core::ssh::load_private_key(&k.private_key, k.passphrase.as_deref()) {
            Ok(pk) => {
                if keys.iter().any(|s| s.label == k.label) {
                    duplicate.push(k.label.clone());
                }
                keys.push(ServedKey::new(k.label, pk));
            }
            Err(_) => tracing::warn!(item = %k.label, "skipping a key keyd can't load"),
        }
    }
    // A rule names a key by label; two keys with one label would make that
    // ambiguous, so neither is served.
    keys.retain(|k| !duplicate.contains(&k.label));
    for label in &duplicate {
        tracing::warn!(item = %label, "two keys share this label; serving neither");
    }
    let pins = state
        .iter_kind::<KnownHost>("known_host")
        .filter_map(|(_, _, h)| {
            PublicKey::from_openssh(&format!("{} {}", h.key_type.trim(), h.public_key.trim())).ok()
        })
        .collect();
    let mut secrets: Vec<SecretValue> = Vec::new();
    let mut dup_secrets: Vec<String> = Vec::new();
    for (_, _, s) in state.iter_kind::<Secret>("secret") {
        if !valid_name(&s.name) {
            tracing::warn!("skipping a secret with an unusable name");
            continue;
        }
        if secrets.iter().any(|v| v.name == s.name) {
            dup_secrets.push(s.name.clone());
        }
        let expires_on = s.expires_on.as_deref().and_then(|d| {
            let parsed = parse_date(d);
            if parsed.is_none() {
                tracing::warn!(secret = %s.name, "ignoring an expiry date that is not YYYY-MM-DD");
            }
            parsed
        });
        secrets.push(SecretValue::new(s.name, s.value, expires_on));
    }
    // A rule names a secret by name: two with one name are ambiguous.
    secrets.retain(|v| !dup_secrets.contains(&v.name));
    for name in &dup_secrets {
        tracing::warn!(secret = %name, "two secrets share this name; handing out neither");
    }
    Loaded {
        keys,
        pins,
        secrets,
    }
}

impl KeySource for VaultSource {
    fn enrolled(&self) -> bool {
        true
    }

    fn protection(&self) -> Option<Protection> {
        self.protection
    }

    fn load(&self) -> Pin<Box<dyn Future<Output = Result<Loaded>> + Send + '_>> {
        Box::pin(self.refresh())
    }
}
