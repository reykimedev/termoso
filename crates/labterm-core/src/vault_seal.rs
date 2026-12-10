//! Sealing vault keys to members in the vault's key suite (CNSA 2.0 step 4,
//! `docs/CNSA2.md`), shared by the desktop and mobile clients.
//!
//! New team vaults are suite 2 (ML-KEM-1024) when every initial member has
//! suite 2 account keys, else suite 1. A rotation moves a vault to suite 2
//! as soon as every member who holds the key has them; it never goes back.

use std::collections::HashMap;

use labterm_crypto::encoding::b64;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::sealed::{self, MemberKeys};
use labterm_crypto::suite2::AccountSecret;
use labterm_proto::vault::{
    CreateVaultRequest, RotateVaultKeyRequest, SealedKeyFor, VaultMemberUpsert, VaultRole,
};
use uuid::Uuid;

use crate::api::ApiClient;
use crate::error::{CoreError, Result};
use crate::store::{LocalVaultKind, Store};

/// A member's public keys: X25519 and, with suite 2 keys, ML-KEM-1024.
#[derive(Debug, Clone)]
pub struct Keys {
    /// X25519 account key (base64).
    pub public_key: String,
    /// ML-KEM-1024 account key (base64), once the account has suite 2 keys.
    pub kem_public_key: Option<String>,
}

impl Keys {
    fn as_member(&self) -> MemberKeys<'_> {
        MemberKeys {
            public_key: &self.public_key,
            kem_public_key: self.kem_public_key.as_deref(),
        }
    }
}

/// The signed-in account's secret, with the suite 2 seed when it has one.
pub fn account_secret(store: &Store) -> Result<AccountSecret> {
    let s = store.account_secrets()?;
    Ok(AccountSecret {
        key_pair: s.private_key,
        seed: s.suite2_seed,
    })
}

/// Our own public keys, from the local secret.
pub fn own_keys(me: &AccountSecret) -> Result<Keys> {
    Ok(Keys {
        public_key: me.key_pair.public_b64(),
        kem_public_key: match &me.seed {
            Some(seed) => Some(b64(&seed.kem()?.public().to_bytes())),
            None => None,
        },
    })
}

/// Public keys of a team's members, by user id.
pub async fn team_keys(api: &ApiClient, team_id: Uuid) -> Result<HashMap<Uuid, Keys>> {
    Ok(api
        .team_members(team_id)
        .await?
        .members
        .into_iter()
        .map(|m| {
            (
                m.user_id,
                Keys {
                    public_key: m.public_key,
                    kem_public_key: m.kem_public_key,
                },
            )
        })
        .collect())
}

/// Seal `key` to `member` for vault `vault_id` in `suite`. A member without
/// suite 2 keys cannot get a suite 2 vault key yet.
pub fn seal(member: &Keys, vault_id: Uuid, suite: u8, key: &SymmetricKey) -> Result<String> {
    sealed::seal_vault_key_to(member.as_member(), &vault_id.to_string(), suite, key).map_err(|e| {
        match e {
            labterm_crypto::CryptoError::Key if suite >= 2 => CoreError::Invalid(
                "this member needs an updated Labterm app before they can get this vault's key"
                    .into(),
            ),
            e => e.into(),
        }
    })
}

/// A new team vault with a fresh key: us as manager plus `others`. The
/// suite is 2 when everyone has suite 2 keys; the id is chosen here because
/// suite 2 keys are bound to it.
pub fn new_team_vault(
    me: &AccountSecret,
    my_id: Uuid,
    name: String,
    others: &[(Uuid, VaultRole, Keys)],
) -> Result<CreateVaultRequest> {
    let mine = own_keys(me)?;
    let suite = sealed::suite_for(
        std::iter::once(mine.as_member()).chain(others.iter().map(|(_, _, k)| k.as_member())),
    );
    let id = Uuid::new_v4();
    let key = SymmetricKey::generate();
    let mut members = vec![VaultMemberUpsert {
        user_id: my_id,
        role: VaultRole::Manager,
        sealed_key: seal(&mine, id, suite, &key)?,
    }];
    for (user_id, role, keys) in others.iter().filter(|(u, _, _)| *u != my_id) {
        members.push(VaultMemberUpsert {
            user_id: *user_id,
            role: *role,
            sealed_key: seal(keys, id, suite, &key)?,
        });
    }
    Ok(CreateVaultRequest {
        id: Some(id),
        name,
        members,
    })
}

/// A rotation of `vault_id`: a new key sealed to every member who holds the
/// current one (pending members keep waiting for a grant). Suite 2 once
/// every such member has suite 2 keys; the personal vault is self-sealed.
pub async fn rotation(
    api: &ApiClient,
    store: &Store,
    vault_id: Uuid,
) -> Result<RotateVaultKeyRequest> {
    Ok(rotation_with_suite(api, store, vault_id).await?.0)
}

/// [`rotation`] and the suite it moves the vault to.
async fn rotation_with_suite(
    api: &ApiClient,
    store: &Store,
    vault_id: Uuid,
) -> Result<(RotateVaultKeyRequest, u8)> {
    let vault = store.vault(vault_id)?;
    if !vault.unlocked {
        return Err(CoreError::Invalid(
            "you need the vault key to rotate it".into(),
        ));
    }
    let key = SymmetricKey::generate();
    let members = api.vault_members(vault_id).await?.members;
    let holders: Vec<_> = members.iter().filter(|m| !m.pending).collect();
    let (sealed_for, suite) = if vault.kind == LocalVaultKind::Personal {
        // Only we hold it, and our devices only accept a self-sealed key.
        let me = account_secret(store)?;
        let sealed_key = sealed::seal_vault_key_self_any(&me, &vault_id.to_string(), &key)?;
        let sealed_for = holders
            .iter()
            .map(|m| SealedKeyFor {
                user_id: m.user_id,
                sealed_key: sealed_key.clone(),
            })
            .collect();
        (sealed_for, if me.seed.is_some() { 2 } else { 1 })
    } else {
        let keys: Vec<Keys> = holders
            .iter()
            .map(|m| Keys {
                public_key: m.public_key.clone(),
                kem_public_key: m.kem_public_key.clone(),
            })
            .collect();
        let current = api.vault(vault_id).await?.suite;
        let suite = sealed::suite_for(keys.iter().map(Keys::as_member)).max(current);
        let sealed_for = holders
            .iter()
            .zip(&keys)
            .map(|(m, k)| {
                Ok(SealedKeyFor {
                    user_id: m.user_id,
                    sealed_key: seal(k, vault_id, suite, &key)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        (sealed_for, suite)
    };
    Ok((
        RotateVaultKeyRequest {
            base_key_version: vault.key_version,
            members: sealed_for,
        },
        suite,
    ))
}

/// A vault of ours still in suite 1, which we may move to suite 2.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultUpgrade {
    /// The vault.
    pub vault_id: Uuid,
    /// Its name.
    pub name: String,
    /// The personal vault (else a team vault we manage).
    pub personal: bool,
    /// Members who hold the key but have no suite 2 account keys yet (their
    /// display name, else email). The upgrade waits until this is empty.
    pub waiting_for: Vec<String>,
}

impl VaultUpgrade {
    /// Everyone who holds the key can get it in suite 2.
    pub fn ready(&self) -> bool {
        self.waiting_for.is_empty()
    }
}

/// Our vaults that are still suite 1 and that we may upgrade: the personal
/// vault and team vaults we manage. Vaults we only use are upgraded by
/// their managers.
pub async fn upgrades(api: &ApiClient, store: &Store) -> Result<Vec<VaultUpgrade>> {
    let me = account_secret(store)?;
    let mut out = Vec::new();
    for v in api.vaults().await? {
        if v.suite >= 2 || v.sealed_key.is_none() {
            continue;
        }
        let personal = v.kind == labterm_proto::vault::VaultKind::Personal;
        if !personal && v.my_role != VaultRole::Manager {
            continue;
        }
        let waiting_for = if personal {
            if me.seed.is_some() {
                Vec::new()
            } else {
                vec!["you".to_owned()]
            }
        } else {
            api.vault_members(v.id)
                .await?
                .members
                .into_iter()
                .filter(|m| !m.pending && m.kem_public_key.is_none())
                .map(|m| {
                    m.display_name
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or(m.email)
                })
                .collect()
        };
        out.push(VaultUpgrade {
            vault_id: v.id,
            name: v.name,
            personal,
            waiting_for,
        });
    }
    Ok(out)
}

/// Move `vault_id` to suite 2: a new key sealed with ML-KEM-1024 to every
/// member who holds the key (self-sealed for the personal vault). The old
/// key stays readable to an attacker who keeps today's X25519 sealed copies,
/// so every item is then re-encrypted under the new key: the vault refresh
/// that callers run next does that ([`crate::store::Store::reencrypt_vault`])
/// and the following sync pushes the rows.
pub async fn upgrade(api: &ApiClient, store: &Store, vault_id: Uuid) -> Result<()> {
    let (req, suite) = rotation_with_suite(api, store, vault_id).await?;
    if suite < 2 {
        return Err(CoreError::Invalid(
            "every member needs an updated Labterm app before this vault can be upgraded".into(),
        ));
    }
    api.rotate_vault_key(vault_id, &req).await?;
    Ok(())
}

/// Seal our copy of `vault_id`'s key to a teammate (grant or role change),
/// in the vault's suite.
pub async fn grant(
    api: &ApiClient,
    store: &Store,
    vault_id: Uuid,
    user_id: Uuid,
    role: VaultRole,
) -> Result<VaultMemberUpsert> {
    let vault = store.vault(vault_id)?;
    let team_id = vault
        .team_id
        .ok_or_else(|| CoreError::Invalid("not a team vault".into()))?;
    let key = store.vault_key(vault_id)?;
    let keys = team_keys(api, team_id).await?;
    let member = keys
        .get(&user_id)
        .ok_or_else(|| CoreError::NotFound("user is not a member of this team".into()))?;
    let suite = api.vault(vault_id).await?.suite;
    Ok(VaultMemberUpsert {
        user_id,
        role,
        sealed_key: seal(member, vault_id, suite, &key)?,
    })
}
