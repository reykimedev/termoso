//! Account lifecycle on a device: registration, sign-in (OPAQUE + MFA + new
//! device approval), unlocking the account key, discovering vault keys and
//! signing out.
//!
//! Zero-knowledge boundary: the password only feeds the OPAQUE client, the
//! export key stays in memory for the duration of the flow, and the server
//! receives exclusively public keys, wrapped/sealed blobs and OPAQUE
//! messages. Everything secret that must survive a restart goes into the
//! encrypted [`Store`].

use std::sync::Arc;

use labterm_crypto::aead::Aad;
use labterm_crypto::encoding::b64;
use labterm_crypto::encoding::unb64;
use labterm_crypto::kdf::{Label, derive_key};
use labterm_crypto::keys::{KeyPair, SymmetricKey, public_key_from_b64};
use labterm_crypto::opaque::{self, ClientLoginState};
use labterm_crypto::opaque2;
use labterm_crypto::recovery::RecoveryKey;
use labterm_crypto::sealed;
use labterm_crypto::signing::AccountSigner;
use labterm_crypto::suite2::{AccountSecret, AccountSuite2};
use labterm_proto::auth::{
    AccountKeysUpload, AuthResponse, DeviceInfo, LoginFinishRequest, LoginStartRequest,
    MfaCredential, MfaMethod, Platform, ReauthFinishRequest, ReauthMethod, ReauthStartRequest,
    RegisterFinishRequest, RegisterStartRequest, Session,
};
use labterm_proto::vault::{ResealMyKeyRequest, Vault};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::error::{CoreError, Result};
use crate::store::{LocalVaultKind, Store, StoredAccount};

/// Describe this installation to the server. `client_device_id` is the
/// stable per-store id so re-logins reuse the device record.
pub fn device_info(
    store: &Store,
    name: &str,
    platform: Platform,
    app_version: &str,
) -> Result<DeviceInfo> {
    Ok(DeviceInfo {
        name: name.to_string(),
        platform,
        app_version: app_version.to_string(),
        client_device_id: Some(store.device_id()?),
        posture: crate::posture::reported(),
    })
}

/// Platform of the current build.
pub fn current_platform() -> Platform {
    if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(target_os = "ios") {
        Platform::Ios
    } else {
        Platform::Linux
    }
}

/// Signed-in account plus everything the rest of the core needs to talk to
/// the server on its behalf.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// Persisted profile.
    pub account: StoredAccount,
    /// Session expiry reported by the server at sign-in (`None` after a
    /// resume — the server extends it on every request).
    pub expires_at: Option<OffsetDateTime>,
    /// Vaults now available locally (personal first).
    pub vaults: Vec<Uuid>,
}

/// What a sign-in step produced.
#[derive(Debug)]
pub enum LoginStep {
    /// Done — the store holds the session and keys.
    Done(Box<SignedIn>),
    /// The account has a second factor. Call [`LoginFlow::mfa`].
    MfaRequired {
        /// Methods the account can answer with.
        methods: Vec<MfaMethod>,
    },
    /// The server emailed a code to the account owner. Call
    /// [`LoginFlow::approve_device`].
    DeviceApprovalRequired {
        /// Masked recipient for the UI.
        email_hint: String,
    },
}

/// Multi-step sign-in. Holds the OPAQUE export key between steps so the
/// private key can be unwrapped once the server finally hands back a session.
pub struct LoginFlow {
    api: Arc<ApiClient>,
    store: Arc<Store>,
    email: String,
    /// OPAQUE suite the server answered in (1 or 2).
    suite: u8,
    export_key: Zeroizing<Vec<u8>>,
    /// Kept only after a suite 1 sign-in, to register the same password in
    /// suite 2 once the session is there; dropped right after.
    password: Option<Zeroizing<String>>,
    mfa_token: Option<String>,
    approval_token: Option<String>,
}

impl std::fmt::Debug for LoginFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginFlow")
            .field("email", &self.email)
            .field("suite", &self.suite)
            .field("mfa_pending", &self.mfa_token.is_some())
            .field("approval_pending", &self.approval_token.is_some())
            .finish()
    }
}

impl LoginFlow {
    /// Run the OPAQUE exchange. On success the session (or the next
    /// challenge) is returned together with the flow to continue it.
    pub async fn start(
        api: Arc<ApiClient>,
        store: Arc<Store>,
        email: &str,
        password: &str,
        device: DeviceInfo,
        sso_session: Option<String>,
        turnstile_token: Option<String>,
    ) -> Result<(Self, LoginStep)> {
        let email = email.trim().to_lowercase();
        let login = LoginStates::start(password)?;
        let start = api
            .login_start(&LoginStartRequest {
                opaque_request_v2: Some(login.request_v2.clone()),
                email: email.clone(),
                opaque_request: login.request.clone(),
                device,
                sso_session,
                turnstile_token,
            })
            .await?;
        let suite = start.opaque_suite.unwrap_or(1);
        let (finalization, export_key) =
            login.finish(suite, password, &email, &start.opaque_response)?;
        let resp = api
            .login_finish(&LoginFinishRequest {
                login_id: start.login_id,
                opaque_finalization: finalization,
            })
            .await?;
        let mut flow = Self {
            api,
            store,
            email,
            suite,
            export_key,
            password: (suite == 1).then(|| Zeroizing::new(password.to_string())),
            mfa_token: None,
            approval_token: None,
        };
        let step = flow.handle(resp).await?;
        Ok((flow, step))
    }

    /// Answer the second factor.
    pub async fn mfa(&mut self, credential: MfaCredential) -> Result<LoginStep> {
        let token = self
            .mfa_token
            .clone()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        let resp = self.api.mfa_verify(&token, credential).await?;
        self.handle(resp).await
    }

    /// Ask the server to email a one-time MFA code (method `email`).
    pub async fn send_mfa_email(&self) -> Result<()> {
        let token = self
            .mfa_token
            .as_deref()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        self.api.mfa_email_send(token).await
    }

    /// WebAuthn request options for the platform authenticator.
    pub async fn webauthn_challenge(&self) -> Result<serde_json::Value> {
        let token = self
            .mfa_token
            .as_deref()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        self.api.mfa_webauthn_challenge(token).await
    }

    /// Submit the emailed new-device code.
    pub async fn approve_device(&mut self, code: &str) -> Result<LoginStep> {
        let token = self
            .approval_token
            .clone()
            .ok_or_else(|| CoreError::Invalid("no device approval pending".into()))?;
        let resp = self.api.device_approve(&token, code.trim()).await?;
        self.handle(resp).await
    }

    /// Re-send the new-device code.
    pub async fn resend_device_code(&self) -> Result<()> {
        let token = self
            .approval_token
            .as_deref()
            .ok_or_else(|| CoreError::Invalid("no device approval pending".into()))?;
        self.api.device_approve_resend(token).await
    }

    async fn handle(&mut self, resp: AuthResponse) -> Result<LoginStep> {
        match resp {
            AuthResponse::Authenticated(session) => {
                let (mut secret, keks) = unlock(self.suite, &self.export_key, &session)?;
                let signed =
                    install_session(&self.api, &self.store, &session, &mut secret, &keks).await?;
                if let (Some(password), Some(kek)) = (self.password.take(), keks.v1.as_ref()) {
                    // Best effort: the account keeps working in suite 1 and
                    // the next sign-in tries again.
                    if let Err(e) =
                        move_to_suite2(&self.api, &self.email, &password, kek, &secret).await
                    {
                        tracing::warn!("could not move the password to OPAQUE suite 2: {e}");
                    }
                }
                Ok(LoginStep::Done(Box::new(signed)))
            }
            AuthResponse::MfaRequired { mfa_token, methods } => {
                self.mfa_token = Some(mfa_token);
                Ok(LoginStep::MfaRequired { methods })
            }
            AuthResponse::DeviceApprovalRequired {
                approval_token,
                email_hint,
            } => {
                self.approval_token = Some(approval_token);
                Ok(LoginStep::DeviceApprovalRequired { email_hint })
            }
            AuthResponse::Reauthenticated { .. } => Err(CoreError::Invalid(
                "unexpected step-up answer during sign-in".into(),
            )),
        }
    }
}

/// What a step-up (re-authentication) step produced.
#[derive(Debug)]
pub enum ReauthStep {
    /// The session may perform sensitive changes until `expires_at`.
    Done {
        /// When the step-up window closes.
        expires_at: OffsetDateTime,
    },
    /// The account has a second factor. Call [`ReauthFlow::mfa`].
    MfaRequired {
        /// Methods the account can answer with.
        methods: Vec<MfaMethod>,
    },
    /// The account has no password; the server emailed a code. Call
    /// [`ReauthFlow::email_code`].
    EmailCodeRequired {
        /// Masked recipient for the UI.
        email_hint: String,
    },
}

/// Step-up for the current session: sensitive account mutations (revoking
/// devices, deleting security keys, dropping the SSH ID, ...) answer
/// `reauth_required` until the owner proves the password (and second factor)
/// again. The password feeds the OPAQUE client only, exactly as at sign-in.
pub struct ReauthFlow {
    api: Arc<ApiClient>,
    reauth_id: String,
    mfa_token: Option<String>,
}

impl std::fmt::Debug for ReauthFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReauthFlow")
            .field("mfa_pending", &self.mfa_token.is_some())
            .finish_non_exhaustive()
    }
}

impl ReauthFlow {
    /// Prove the password for the signed-in session. Accounts without a
    /// password (SSO) get an emailed code instead; `password` is ignored then.
    pub async fn start(
        api: Arc<ApiClient>,
        email: &str,
        password: &str,
    ) -> Result<(Self, ReauthStep)> {
        let email = email.trim().to_lowercase();
        let login = LoginStates::start(password)?;
        let start = api
            .reauth_start(&ReauthStartRequest {
                opaque_request_v2: Some(login.request_v2.clone()),
                opaque_request: Some(login.request.clone()),
            })
            .await?;
        let suite = start.opaque_suite.unwrap_or(1);
        let mut flow = Self {
            api,
            reauth_id: start.reauth_id,
            mfa_token: None,
        };
        match start.method {
            ReauthMethod::Password => {
                let response = start
                    .opaque_response
                    .as_deref()
                    .ok_or_else(|| CoreError::Invalid("server sent no OPAQUE response".into()))?;
                let (finalization, _) = login.finish(suite, password, &email, response)?;
                let step = flow.finish(Some(finalization), None).await?;
                Ok((flow, step))
            }
            ReauthMethod::Email => Ok((
                flow,
                ReauthStep::EmailCodeRequired {
                    email_hint: start.email_hint.unwrap_or_default(),
                },
            )),
            ReauthMethod::None => {
                let step = flow.finish(None, None).await?;
                Ok((flow, step))
            }
        }
    }

    /// Submit the emailed code (method `email`).
    pub async fn email_code(&mut self, code: &str) -> Result<ReauthStep> {
        self.finish(None, Some(code.trim().to_string())).await
    }

    /// Answer the second factor.
    pub async fn mfa(&mut self, credential: MfaCredential) -> Result<ReauthStep> {
        let token = self
            .mfa_token
            .clone()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        let resp = self.api.mfa_verify(&token, credential).await?;
        self.handle(resp)
    }

    /// Ask the server to email a one-time MFA code (method `email`).
    pub async fn send_mfa_email(&self) -> Result<()> {
        let token = self
            .mfa_token
            .as_deref()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        self.api.mfa_email_send(token).await
    }

    /// WebAuthn request options for the platform authenticator.
    pub async fn webauthn_challenge(&self) -> Result<serde_json::Value> {
        let token = self
            .mfa_token
            .as_deref()
            .ok_or_else(|| CoreError::Invalid("no MFA challenge pending".into()))?;
        self.api.mfa_webauthn_challenge(token).await
    }

    async fn finish(
        &mut self,
        opaque_finalization: Option<String>,
        code: Option<String>,
    ) -> Result<ReauthStep> {
        let resp = self
            .api
            .reauth_finish(&ReauthFinishRequest {
                reauth_id: self.reauth_id.clone(),
                opaque_finalization,
                code,
            })
            .await?;
        self.handle(resp)
    }

    fn handle(&mut self, resp: AuthResponse) -> Result<ReauthStep> {
        match resp {
            AuthResponse::Reauthenticated { reauth_expires_at } => Ok(ReauthStep::Done {
                expires_at: reauth_expires_at,
            }),
            AuthResponse::MfaRequired { mfa_token, methods } => {
                self.mfa_token = Some(mfa_token);
                Ok(ReauthStep::MfaRequired { methods })
            }
            AuthResponse::Authenticated(_) | AuthResponse::DeviceApprovalRequired { .. } => Err(
                CoreError::Invalid("unexpected sign-in answer during step-up".into()),
            ),
        }
    }
}

/// Inputs for a new account.
#[derive(Debug, Clone)]
pub struct RegisterInput {
    /// Email.
    pub email: String,
    /// Master password (never leaves the OPAQUE client).
    pub password: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// This device.
    pub device: DeviceInfo,
    /// Team invitation to accept on creation.
    pub invite_token: Option<String>,
    /// Verified SSO session to bind.
    pub sso_session: Option<String>,
    /// Cloudflare Turnstile token when the server demands one
    /// (`turnstile_required`); native clients get it from `/captcha`.
    pub turnstile_token: Option<String>,
}

/// Result of a successful registration.
pub struct Registered {
    /// Signed-in state (the store is populated).
    pub signed_in: SignedIn,
    /// 24-word recovery phrase. Shown exactly once; it is not stored anywhere.
    pub recovery_phrase: Zeroizing<String>,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("signed_in", &self.signed_in)
            .finish_non_exhaustive()
    }
}

/// Create an account: OPAQUE registration, fresh account keypair, recovery
/// key and personal vault key, all generated here. The server gets the
/// public key and wrapped/sealed blobs only.
pub async fn register(
    api: Arc<ApiClient>,
    store: Arc<Store>,
    input: RegisterInput,
) -> Result<Registered> {
    let email = input.email.trim().to_lowercase();
    let (request, state) = opaque::client_registration_start(input.password.as_bytes())?;
    let (request2, state2) = opaque2::client_registration_start(input.password.as_bytes())?;
    let start = api
        .register_start(&RegisterStartRequest {
            opaque_request_v2: Some(request2),
            email: email.clone(),
            opaque_request: request,
            turnstile_token: input.turnstile_token.clone(),
        })
        .await?;
    let out = opaque::client_registration_finish(
        state,
        input.password.as_bytes(),
        &email,
        &start.opaque_response,
    )?;
    let export_key = Zeroizing::new(out.export_key.to_vec());
    // A server that knows suite 2 answers both; an older one only suite 1.
    let out2 = start
        .opaque_response_v2
        .as_deref()
        .map(|r| opaque2::client_registration_finish(state2, input.password.as_bytes(), &email, r))
        .transpose()?;

    let kek = derive_key(&export_key, Label::AccountKek)?;
    let kek2 = out2
        .as_ref()
        .map(|o| opaque2::account_kek(&o.export_key))
        .transpose()?;
    let pair = KeyPair::generate();
    let recovery = RecoveryKey::generate();
    let recovery_kek = recovery.kek()?;
    let personal_vault_key = SymmetricKey::generate();
    // New accounts get their suite 2 seed from the start, in both copies.
    let mut secret = AccountSecret::from_bytes(&pair.secret_bytes())?;
    secret.ensure_seed();
    // ...and a suite 2 personal vault, whose key is bound to its id.
    let personal_vault_id = uuid::Uuid::new_v4();

    let keys = AccountKeysUpload {
        wrapped_private_key2: kek2
            .as_ref()
            .map(|k| secret.wrap(k, &Aad::account_private_key()))
            .transpose()?,
        public_key: pair.public_b64(),
        wrapped_private_key: secret.wrap(&kek, &Aad::account_private_key())?,
        recovery_wrapped_private_key: secret.wrap(&recovery_kek, &Aad::recovery_private_key())?,
        recovery_verifier: recovery.verifier_b64()?,
        personal_vault_sealed_key: sealed::seal_vault_key_self_v2(
            &secret,
            &personal_vault_id.to_string(),
            &personal_vault_key,
        )?,
        personal_vault_id: Some(personal_vault_id),
    };

    let resp = api
        .register_finish(&RegisterFinishRequest {
            opaque_upload_v2: out2.map(|o| o.upload_b64),
            email,
            opaque_upload: out.upload_b64,
            display_name: input.display_name,
            device: input.device,
            keys,
            invite_token: input.invite_token,
            sso_session: input.sso_session,
        })
        .await?;
    let AuthResponse::Authenticated(session) = resp else {
        return Err(CoreError::Invalid(
            "server did not return a session after registration".into(),
        ));
    };
    let mut secret = unlock_private_key(&export_key, &session)?;
    let keks = Keks {
        v1: Some(kek),
        v2: kek2,
    };
    let signed_in = install_session(&api, &store, &session, &mut secret, &keks).await?;
    Ok(Registered {
        signed_in,
        recovery_phrase: Zeroizing::new(recovery.phrase()),
    })
}

/// Resume a previously persisted session: installs the token on the API
/// client and refreshes profile + vault keys. Returns `Ok(None)` when no
/// account is stored.
pub async fn resume(api: &ApiClient, store: &Store) -> Result<Option<SignedIn>> {
    if store.account()?.is_none() {
        return Ok(None);
    }
    let secrets = store.account_secrets()?;
    api.set_token(Some(secrets.token));
    let me = api.account().await?;
    store.update_account_profile(
        &me.user.email,
        me.user.display_name.as_deref(),
        me.user.avatar.as_deref(),
        me.user.is_admin,
    )?;
    let vaults = refresh_vaults(api, store).await?;
    let account = store.account()?.ok_or(CoreError::NotSignedIn)?;
    Ok(Some(SignedIn {
        account,
        expires_at: None,
        vaults,
    }))
}

/// Sign out: revoke the session on the server (best effort) and forget the
/// token, account keys and synced vaults locally. The local vault stays.
pub async fn sign_out(api: &ApiClient, store: &Store) -> Result<()> {
    if api.token().is_some() {
        match api.logout().await {
            Ok(()) => {}
            Err(e) if e.is_unauthorized() => {}
            Err(e) => tracing::warn!("server logout failed: {e}"),
        }
    }
    sign_out_local(api, store)
}

/// Forget the session locally without contacting the server (revoked
/// session, offline sign-out).
pub fn sign_out_local(api: &ApiClient, store: &Store) -> Result<()> {
    api.set_token(None);
    crate::sshid::forget(store)?;
    crate::ca::forget_certificates(store)?;
    crate::policy::clear(store)?;
    store.clear_account()
}

/// Fetch `GET /vaults`, open every sealed key with the account private key
/// and mirror the list into the store. Vaults we lost access to are removed.
/// When the key version moved, everything we hold is re-encrypted under the
/// new key and queued for push (the protocol has members re-upload after a
/// rotation). Returns the ids of unlocked vaults.
pub async fn refresh_vaults(api: &ApiClient, store: &Store) -> Result<Vec<Uuid>> {
    let remote = api.vaults().await?;
    let secrets = store.account_secrets()?;
    let me = AccountSecret {
        key_pair: secrets.private_key,
        seed: secrets.suite2_seed,
    };
    let applied = apply_vault_list(store, &me, &remote)?;
    for (id, key_version) in applied.reseal {
        let sealed_key = sealed::seal_vault_key_self(&me.key_pair, &store.vault_key(id)?)?;
        if let Err(e) = api
            .reseal_my_key(
                id,
                &ResealMyKeyRequest {
                    key_version,
                    sealed_key,
                },
            )
            .await
        {
            tracing::warn!(vault = %id, "cannot upgrade personal vault key envelope: {e}");
        }
    }
    Ok(applied.unlocked)
}

struct AppliedVaults {
    /// Ids of vaults whose key we hold, personal vault first.
    unlocked: Vec<Uuid>,
    /// Personal vaults whose server-side envelope is still an anonymous
    /// sealed box and should be re-sealed to ourselves: `(id, key_version)`.
    reseal: Vec<(Uuid, i32)>,
}

/// Mirror the server's vault list into the store, deciding per vault whether
/// the offered key may replace the one we hold. The server is not trusted
/// with key material, so:
///
/// * a key we already hold is never replaced at the same `key_version`;
/// * `key_version` never moves backwards;
/// * for the personal vault a new key is only accepted from a
///   self-authenticated envelope (produced with the account private key);
///   team vault keys are sealed by a team manager, whose identity the
///   anonymous sealed box cannot prove (see SECURITY.md);
/// * a vault we have no key for yet accepts whatever opens (first use).
fn apply_vault_list(store: &Store, me: &AccountSecret, remote: &[Vault]) -> Result<AppliedVaults> {
    let local = store.vaults()?;
    let mut unlocked = Vec::new();
    let mut reseal = Vec::new();
    for v in remote {
        let existing = local.iter().find(|l| l.id == v.id);
        // A vault never changes kind. The server names the kind, so a
        // personal vault it relabels as a team vault would otherwise take a
        // key from an anonymous envelope, which the server can make: we
        // would re-encrypt the vault under that key and push it back.
        if let Some(l) = existing
            && l.kind != LocalVaultKind::from(v.kind)
        {
            tracing::warn!(vault = %v.id, local = l.kind.as_str(), "server changed the kind of a vault; ignoring this entry");
            if l.unlocked {
                unlocked.push(l.id);
            }
            continue;
        }
        let offered = match &v.sealed_key {
            // Suite 1 or suite 2; suite 2 envelopes are bound to the vault id.
            Some(sealed) => match sealed::open_vault_key_for(me, &v.id.to_string(), sealed) {
                Ok((k, format)) => Some((k, format.origin())),
                Err(e) => {
                    tracing::warn!(vault = %v.id, "cannot open sealed vault key: {e}");
                    None
                }
            },
            None => None,
        };
        let held = match existing {
            Some(l) if l.unlocked => Some((store.vault_key(l.id)?, l.key_version)),
            _ => None,
        };
        let personal = v.kind == labterm_proto::vault::VaultKind::Personal;
        let offered_origin = offered.as_ref().map(|(_, o)| *o);
        // Only a key this device already held may be re-sealed as
        // self-authenticated (the re-seal uses the local copy): re-sealing a
        // key first seen in an anonymous envelope would vouch for whatever
        // the server sent.
        let held_at_version = held.as_ref().is_some_and(|(_, hv)| *hv == v.key_version);
        // (key to install, key to re-encrypt from, key_version to record)
        let (install, rotated_from, key_version) = match (held, offered) {
            // A personal vault key is only taken from an envelope produced
            // with the account private key, even on first use: an anonymous
            // box needs only our public key, which the server holds. Accounts
            // still on a legacy anonymous envelope are upgraded by a device
            // that already holds the key (see `reseal` below).
            (None, Some((_, origin)))
                if personal && origin != sealed::SealedKeyOrigin::SelfAuthenticated =>
            {
                tracing::warn!(vault = %v.id, "refusing personal vault key from an anonymous envelope on first use");
                (None, None, v.key_version)
            }
            (None, Some((k, _))) => (Some(k), None, v.key_version),
            (None, None) => (None, None, v.key_version),
            (Some((h, hv)), Some((k, _))) if hv == v.key_version => {
                if h.as_bytes() != k.as_bytes() {
                    tracing::warn!(vault = %v.id, "server offered a different key for the version we hold; ignoring");
                }
                (None, None, hv)
            }
            (Some((_, hv)), Some(_)) if v.key_version < hv => {
                tracing::warn!(vault = %v.id, "server rolled the vault key version back ({} -> {}); ignoring", hv, v.key_version);
                (None, None, hv)
            }
            (Some((_, hv)), Some((_, origin)))
                if personal && origin != sealed::SealedKeyOrigin::SelfAuthenticated =>
            {
                tracing::warn!(vault = %v.id, "refusing personal vault key rotation: envelope was not produced with the account key");
                (None, None, hv)
            }
            (Some((h, _)), Some((k, _))) => (Some(k), Some(h), v.key_version),
            (Some((_, hv)), None) => (None, None, hv),
        };
        store.upsert_vault(
            v.id,
            LocalVaultKind::from(v.kind),
            &v.name,
            v.team_id,
            v.my_role,
            install.as_ref(),
            key_version,
        )?;
        store.set_vault_session_logging(v.id, v.session_logging)?;
        store.set_vault_default(v.id, v.is_default)?;
        store.set_vault_style(v.id, v.color.as_deref(), v.icon.as_deref())?;
        if let Some(old) = rotated_from {
            store.reencrypt_vault(v.id, &old)?;
        }
        let now_unlocked = install.is_some() || existing.is_some_and(|l| l.unlocked);
        if now_unlocked {
            unlocked.push(v.id);
        }
        if personal
            && held_at_version
            && key_version == v.key_version
            && offered_origin == Some(sealed::SealedKeyOrigin::Anonymous)
        {
            reseal.push((v.id, v.key_version));
        }
    }
    // Our personal vault never goes away on the server's word alone: dropping
    // it would lose edits not pushed yet, and let the server offer a vault of
    // its own in its place. It goes once another personal vault opened with
    // a key our account sealed (a new account after starting over).
    let new_personal = remote.iter().any(|v| {
        v.kind == labterm_proto::vault::VaultKind::Personal
            && unlocked.contains(&v.id)
            && !local
                .iter()
                .any(|l| l.id == v.id && l.kind == LocalVaultKind::Personal)
    });
    for l in local.iter().filter(|l| l.kind.is_synced()) {
        if !remote.iter().any(|v| v.id == l.id) {
            if l.kind == LocalVaultKind::Personal && !new_personal {
                tracing::warn!(vault = %l.id, "server left out the personal vault; keeping it");
                if l.unlocked {
                    unlocked.push(l.id);
                }
                continue;
            }
            store.remove_vault(l.id)?;
        }
    }
    // Personal vault first so callers that want "the" vault get it cheaply.
    unlocked.sort_by_key(|id| {
        remote.iter().position(|v| v.id == *id).map(|p| {
            (
                remote[p].kind != labterm_proto::vault::VaultKind::Personal,
                p,
            )
        })
    });
    Ok(AppliedVaults { unlocked, reseal })
}

/// Both OPAQUE client states of one sign-in: the request goes out in suite 1
/// and suite 2, and the server's answer is finished in the suite it names.
struct LoginStates {
    request: String,
    request_v2: String,
    state: ClientLoginState,
    state_v2: opaque2::ClientLoginState,
}

impl LoginStates {
    fn start(password: &str) -> Result<Self> {
        let (request, state) = opaque::client_login_start(password.as_bytes())?;
        let (request_v2, state_v2) = opaque2::client_login_start(password.as_bytes())?;
        Ok(Self {
            request,
            request_v2,
            state,
            state_v2,
        })
    }

    /// Finish in `suite`. Returns the finalization and the export key.
    fn finish(
        self,
        suite: u8,
        password: &str,
        email: &str,
        response_b64: &str,
    ) -> Result<(String, Zeroizing<Vec<u8>>)> {
        let out = match suite {
            1 => opaque::client_login_finish(self.state, password.as_bytes(), email, response_b64)
                .map(|o| (o.finalization_b64, Zeroizing::new(o.export_key.to_vec()))),
            2 => opaque2::client_login_finish(
                self.state_v2,
                password.as_bytes(),
                email,
                response_b64,
            )
            .map(|o| (o.finalization_b64, Zeroizing::new(o.export_key.to_vec()))),
            other => {
                return Err(CoreError::Invalid(format!(
                    "server answered in unknown OPAQUE suite {other}"
                )));
            }
        };
        out.map_err(|e| {
            // A wrong password surfaces as an envelope failure on the client side.
            match e {
                labterm_crypto::CryptoError::Opaque(_) => CoreError::Api {
                    status: 401,
                    code: labterm_proto::error::codes::INVALID_CREDENTIALS.into(),
                    message: "Invalid email or password".into(),
                },
                other => other.into(),
            }
        })
    }
}

/// The account KEKs this client holds: suite 1 from a suite 1 export key,
/// suite 2 from a suite 2 one, both at registration.
struct Keks {
    v1: Option<SymmetricKey>,
    v2: Option<SymmetricKey>,
}

/// Open the account secret with the copy that matches the sign-in suite.
fn unlock(suite: u8, export_key: &[u8], session: &Session) -> Result<(AccountSecret, Keks)> {
    if suite == 2 {
        let kek = opaque2::account_kek(export_key)?;
        let wrapped = session
            .keys
            .wrapped_private_key2
            .as_deref()
            .ok_or_else(|| {
                CoreError::Invalid(
                    "server signed in with suite 2 but sent no suite 2 key copy".into(),
                )
            })?;
        let secret = AccountSecret::unwrap(&kek, &Aad::account_private_key(), wrapped)?;
        check_public_key(&secret, session)?;
        Ok((
            secret,
            Keks {
                v1: None,
                v2: Some(kek),
            },
        ))
    } else {
        let secret = unlock_private_key(export_key, session)?;
        let kek = derive_key(export_key, Label::AccountKek)?;
        Ok((
            secret,
            Keks {
                v1: Some(kek),
                v2: None,
            },
        ))
    }
}

/// Register the password a second time in OPAQUE suite 2 right after a
/// suite 1 sign-in (the new session counts as the step-up), wrapping the
/// account secret the server holds under the suite 2 KEK. The server keeps the
/// suite 1 record for older clients (#391).
async fn move_to_suite2(
    api: &ApiClient,
    email: &str,
    password: &str,
    kek: &SymmetricKey,
    installed: &AccountSecret,
) -> Result<()> {
    let current = api.account().await?.keys;
    if current.wrapped_private_key2.is_some() {
        return Ok(());
    }
    // Wrap exactly what the suite 1 copy holds now (it may have just gained
    // the suite 2 seed), so both copies open to the same secret.
    let secret = AccountSecret::unwrap(
        kek,
        &Aad::account_private_key(),
        &current.wrapped_private_key,
    )?;
    // And only if that is the secret this device just installed, seed and
    // all: an older copy served back would otherwise end up in suite 2.
    let same_seed = match (&secret.seed, &installed.seed) {
        (None, None) => true,
        (Some(a), Some(b)) => a.as_bytes() == b.as_bytes(),
        _ => false,
    };
    if secret.key_pair.public_bytes() != installed.key_pair.public_bytes() || !same_seed {
        return Err(CoreError::Invalid(
            "the server's account key copy is not the one this device holds".into(),
        ));
    }
    let (request, state) = opaque2::client_registration_start(password.as_bytes())?;
    let start = api
        .opaque_suite2_start(&labterm_proto::account::OpaqueSuite2StartRequest {
            opaque_request: request,
        })
        .await?;
    let out = opaque2::client_registration_finish(
        state,
        password.as_bytes(),
        email,
        &start.opaque_response,
    )?;
    let kek2 = opaque2::account_kek(&out.export_key)?;
    api.opaque_suite2_finish(&labterm_proto::account::OpaqueSuite2FinishRequest {
        opaque_upload: out.upload_b64,
        wrapped_private_key2: secret.wrap(&kek2, &Aad::account_private_key())?,
        wrapped_private_key: current.wrapped_private_key,
    })
    .await
}

fn unlock_private_key(export_key: &[u8], session: &Session) -> Result<AccountSecret> {
    let kek = derive_key(export_key, Label::AccountKek)?;
    let secret = AccountSecret::unwrap(
        &kek,
        &Aad::account_private_key(),
        &session.keys.wrapped_private_key,
    )?;
    check_public_key(&secret, session)?;
    Ok(secret)
}

fn check_public_key(secret: &AccountSecret, session: &Session) -> Result<()> {
    let expected = public_key_from_b64(&session.keys.public_key)?;
    if secret.key_pair.public().as_bytes() != expected.as_bytes() {
        return Err(CoreError::Crypto(labterm_crypto::CryptoError::Key));
    }
    // Sanity: the server must hand back valid base64 for the public key it
    // claims we own.
    unb64(&session.keys.public_key)?;
    Ok(())
}

/// Give the account its suite 2 (CNSA 2.0) keys if it has none yet, and make
/// sure the server has them (`docs/CNSA2.md`). An existing account gets a new
/// seed here, at a sign-in where the account KEK is at hand: the re-wrapped
/// secret goes up with the keys, in one request the server only takes from
/// the holder of the account key. Best effort: on any failure the account
/// keeps working with suite 1 and the next sign-in tries again.
async fn ensure_suite2(
    api: &ApiClient,
    keks: &Keks,
    session: &Session,
    secret: &mut AccountSecret,
) -> bool {
    let added = secret.ensure_seed();
    if let Err(e) = publish_suite2(api, keks, session, secret, added).await {
        tracing::warn!("could not publish suite 2 account keys: {e}");
        if added {
            secret.seed = None;
        }
        return false;
    }
    added
}

/// The account's CNSA 2.0 (suite 2) identity as this device knows it.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Suite2Status {
    /// Fingerprint v2, short form (ten groups of four hex digits).
    pub short_fingerprint: String,
    /// The recovery key predates the suite 2 seed: suggest a new one.
    pub recovery_nudge: bool,
}

/// `None` until the account has suite 2 keys on this device.
pub fn suite2_status(store: &Store) -> Result<Option<Suite2Status>> {
    let s = store.account_secrets()?;
    let Some(seed) = s.suite2_seed else {
        return Ok(None);
    };
    let secret = AccountSecret {
        key_pair: s.private_key,
        seed: Some(seed),
    };
    Ok(Some(Suite2Status {
        short_fingerprint: AccountSuite2::derive(&secret)?
            .identity()
            .short_fingerprint(),
        recovery_nudge: store.meta(crate::store::SUITE2_RECOVERY_NUDGE)?.is_some(),
    }))
}

/// Hide the "make a new recovery key" suggestion (a new one was made, or the
/// user dismissed it).
pub fn dismiss_suite2_nudge(store: &Store) -> Result<()> {
    store.delete_meta(crate::store::SUITE2_RECOVERY_NUDGE)
}

async fn publish_suite2(
    api: &ApiClient,
    keks: &Keks,
    session: &Session,
    secret: &AccountSecret,
    added: bool,
) -> Result<()> {
    let suite2 = AccountSuite2::derive(secret)?;
    let identity = suite2.identity();
    match session.keys.suite2_fingerprint.as_deref() {
        Some(fp) if fp == identity.fingerprint_hex() => return Ok(()),
        Some(_) => {
            return Err(CoreError::Invalid(
                "the server has other suite 2 keys for this account".into(),
            ));
        }
        None => {}
    }
    let user_id = session.user.id.to_string();
    let signer = AccountSigner::derive(&secret.key_pair)?;
    api.put_signing_key(&labterm_proto::account::PublishSigningKeyRequest {
        sign_public: b64(&signer.identity().sign_public),
        proof: b64(&signer.binding_proof(&user_id)),
    })
    .await?;
    let proof = suite2.binding_proof(&user_id)?;
    // The new seed goes into every copy the server keeps: with a suite 2
    // password record that is both, and this client must hold both KEKs.
    let has_copy2 = session.keys.wrapped_private_key2.is_some();
    let wrap = |kek: Option<&SymmetricKey>| -> Result<String> {
        let kek = kek.ok_or_else(|| {
            CoreError::Invalid("can't re-wrap every copy of the account key here".into())
        })?;
        Ok(secret.wrap(kek, &Aad::account_private_key())?)
    };
    let (wrapped_private_key, wrapped_private_key2) = if added {
        (
            Some(wrap(keks.v1.as_ref())?),
            if has_copy2 {
                Some(wrap(keks.v2.as_ref())?)
            } else {
                None
            },
        )
    } else {
        (None, None)
    };
    api.put_suite2_keys(&labterm_proto::account::PublishSuite2KeysRequest {
        wrapped_private_key2,
        kem_public: b64(&identity.kem.to_bytes()),
        sign_public: b64(&identity.sign.to_bytes()),
        proof_ed25519: b64(&proof.ed25519),
        proof_ml_dsa: b64(&proof.ml_dsa),
        wrapped_private_key,
    })
    .await
}

async fn install_session(
    api: &ApiClient,
    store: &Store,
    session: &Session,
    secret: &mut AccountSecret,
    keks: &Keks,
) -> Result<SignedIn> {
    let private_key = &secret.key_pair;
    let account = StoredAccount {
        server_url: api.server_url().to_string(),
        user_id: session.user.id,
        email: session.user.email.clone(),
        display_name: session.user.display_name.clone(),
        avatar: session.user.avatar.clone(),
        is_admin: session.user.is_admin,
        device_id: session.device_id,
        public_key: session.keys.public_key.clone(),
        key_version: session.keys.key_version,
        history_cursor: 0,
        logs_cursor: 0,
        signed_in_at: OffsetDateTime::now_utc(),
    };
    // A different user than the one previously stored: drop their synced data.
    if let Some(prev) = store.account()?
        && prev.user_id != account.user_id
    {
        store.clear_account()?;
    }
    store.save_account(&account, &session.token, private_key)?;
    api.set_token(Some(session.token.clone()));
    if ensure_suite2(api, keks, session, secret).await {
        store.set_meta(crate::store::SUITE2_RECOVERY_NUDGE, "1")?;
    }
    store.set_account_suite2_seed(secret.seed.as_ref())?;
    let vaults = match refresh_vaults(api, store).await {
        Ok(v) => v,
        Err(e) => {
            // Roll back so a half-installed session cannot linger.
            let _ = sign_out_local(api, store);
            return Err(e);
        }
    };
    Ok(SignedIn {
        account,
        expires_at: Some(session.expires_at),
        vaults,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_crypto::aead;
    use labterm_proto::vault::{VaultKind, VaultRole};

    fn vault(id: Uuid, kind: VaultKind, sealed: Option<String>, kv: i32) -> Vault {
        Vault {
            id,
            kind,
            team_id: (kind == VaultKind::Team).then(Uuid::new_v4),
            name: "v".into(),
            created_at: OffsetDateTime::now_utc(),
            my_role: VaultRole::Editor,
            sealed_key: sealed,
            key_version: kv,
            session_logging: false,
            is_default: false,
            color: None,
            icon: None,
            suite: 1,
        }
    }

    fn acct(k: &KeyPair) -> AccountSecret {
        AccountSecret {
            key_pair: KeyPair::from_secret_bytes(&k.secret_bytes()).unwrap(),
            seed: None,
        }
    }

    #[test]
    fn suite2_vault_keys_open_and_bind_to_the_vault() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let mut me = acct(&KeyPair::generate());
        me.ensure_seed();
        let kem = me.seed.as_ref().unwrap().kem().unwrap().public();
        let (personal, team, moved) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let pk = SymmetricKey::generate();
        let tk = SymmetricKey::generate();
        let remote = vec![
            vault(
                personal,
                VaultKind::Personal,
                Some(sealed::seal_vault_key_self_v2(&me, &personal.to_string(), &pk).unwrap()),
                1,
            ),
            vault(
                team,
                VaultKind::Team,
                Some(sealed::seal_vault_key_v2(&kem, &team.to_string(), &tk).unwrap()),
                1,
            ),
            // A key sealed for `team`, offered by the server as another vault's.
            vault(
                moved,
                VaultKind::Team,
                Some(sealed::seal_vault_key_v2(&kem, &team.to_string(), &tk).unwrap()),
                1,
            ),
        ];
        let applied = apply_vault_list(&store, &me, &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal, team]);
        assert!(applied.reseal.is_empty());
        assert_eq!(store.vault_key(personal).unwrap().as_bytes(), pk.as_bytes());
        assert_eq!(store.vault_key(team).unwrap().as_bytes(), tk.as_bytes());

        // A suite 2 personal key in the anonymous (KEM) envelope is refused
        // on first use, like its suite 1 counterpart.
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key_v2(&kem, &personal.to_string(), &pk).unwrap()),
            1,
        )];
        assert!(
            apply_vault_list(&store, &me, &remote)
                .unwrap()
                .unlocked
                .is_empty()
        );
    }

    #[test]
    fn vault_list_is_mirrored_into_store() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let personal_key = SymmetricKey::generate();
        let team_key = SymmetricKey::generate();
        let personal = Uuid::new_v4();
        let team = Uuid::new_v4();
        let pending = Uuid::new_v4();
        let remote = vec![
            vault(
                team,
                VaultKind::Team,
                Some(sealed::seal_vault_key(me.public(), &team_key).unwrap()),
                1,
            ),
            vault(
                personal,
                VaultKind::Personal,
                Some(sealed::seal_vault_key(me.public(), &personal_key).unwrap()),
                1,
            ),
            vault(pending, VaultKind::Team, None, 1),
        ];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        // Anonymous personal envelope on first use: refused (the server could
        // have made it); the vault stays locked until it is self-sealed.
        assert_eq!(applied.unlocked, vec![team]);
        assert!(applied.reseal.is_empty());
        assert!(matches!(
            store.vault_key(personal),
            Err(CoreError::VaultLocked(_))
        ));
        let remote = vec![
            remote[0].clone(),
            vault(
                personal,
                VaultKind::Personal,
                Some(sealed::seal_vault_key_self(&me, &personal_key).unwrap()),
                1,
            ),
            remote[2].clone(),
        ];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert!(applied.reseal.is_empty());
        assert_eq!(applied.unlocked, vec![personal, team]);
        assert_eq!(
            store.vault_key(personal).unwrap().as_bytes(),
            personal_key.as_bytes()
        );
        assert!(matches!(
            store.vault_key(pending),
            Err(CoreError::VaultLocked(_))
        ));
        assert_eq!(store.vaults().unwrap().len(), 4); // + local

        // Lost access to the team vault, key rotated on the personal one.
        let host_id = Uuid::new_v4();
        store
            .put_raw(
                personal,
                "host",
                host_id,
                &serde_json::json!({"label": "a"}),
            )
            .unwrap();
        store.mark_pushed(host_id, 1, 1).unwrap();
        assert_eq!(store.pending_changes().unwrap(), 0);
        let new_personal = SymmetricKey::generate();
        store.set_vault_cursor(personal, 42).unwrap();
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key_self(&me, &new_personal).unwrap()),
            2,
        )];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        assert!(applied.reseal.is_empty());
        assert!(store.vault(team).is_err());
        let v = store.vault(personal).unwrap();
        assert_eq!((v.key_version, v.cursor), (2, 42));
        assert_eq!(
            store.vault_key(personal).unwrap().as_bytes(),
            new_personal.as_bytes()
        );
        // Entities were re-encrypted under the new key and queued for push.
        let row = store.row(host_id).unwrap().unwrap();
        assert!(row.dirty && row.key_version == 2);
        let listed = store
            .list_any(&crate::store::EntityFilter {
                vault_id: Some(personal),
                kind: None,
                include_deleted: false,
            })
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].data["label"], "a");
    }

    /// A server (or anyone who knows our public key) must not be able to swap
    /// the personal vault key for one it knows: at the same version the held
    /// key wins, at a newer version only a self-authenticated envelope counts,
    /// and the version never moves backwards.
    #[test]
    fn personal_key_is_not_replaced_by_server_supplied_envelopes() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let real = SymmetricKey::generate();
        let personal = Uuid::new_v4();
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key_self(&me, &real).unwrap()),
            1,
        )];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        assert!(applied.reseal.is_empty());
        let host_id = Uuid::new_v4();
        store
            .put_raw(
                personal,
                "host",
                host_id,
                &serde_json::json!({"label": "a"}),
            )
            .unwrap();
        store.mark_pushed(host_id, 1, 1).unwrap();

        let evil = SymmetricKey::generate();
        let holds_real = |store: &Store| {
            let v = store.vault(personal).unwrap();
            assert!(v.unlocked);
            assert_eq!(v.key_version, 1);
            assert_eq!(
                store.vault_key(personal).unwrap().as_bytes(),
                real.as_bytes()
            );
            let row = store.row(host_id).unwrap().unwrap();
            assert!(!row.dirty && row.key_version == 1);
        };

        // Same version, different key (anonymous envelope): ignored.
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key(me.public(), &evil).unwrap()),
            1,
        )];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        holds_real(&store);
        // ...and we would overwrite the server copy with our own key, not adopt theirs.
        assert_eq!(applied.reseal, vec![(personal, 1)]);

        // "Rotation" to a key the server made up (anonymous envelope): refused,
        // nothing is re-encrypted, local version stays.
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key(me.public(), &evil).unwrap()),
            2,
        )];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        assert!(applied.reseal.is_empty());
        holds_real(&store);

        // Version rollback with the (old) real key: refused too.
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key_self(&me, &real).unwrap()),
            0,
        )];
        apply_vault_list(&store, &acct(&me), &remote).unwrap();
        holds_real(&store);

        // Missing envelope keeps the held key.
        let remote = vec![vault(personal, VaultKind::Personal, None, 1)];
        let applied = apply_vault_list(&store, &acct(&me), &remote).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        holds_real(&store);

        // A genuine rotation from another of our devices is accepted.
        let rotated = SymmetricKey::generate();
        let remote = vec![vault(
            personal,
            VaultKind::Personal,
            Some(sealed::seal_vault_key_self(&me, &rotated).unwrap()),
            2,
        )];
        apply_vault_list(&store, &acct(&me), &remote).unwrap();
        let v = store.vault(personal).unwrap();
        assert_eq!(v.key_version, 2);
        assert_eq!(
            store.vault_key(personal).unwrap().as_bytes(),
            rotated.as_bytes()
        );
        let row = store.row(host_id).unwrap().unwrap();
        assert!(row.dirty && row.key_version == 2);
    }

    /// A server that leaves the personal vault out of the list must not wipe
    /// it (unpushed edits included); a new personal vault our account sealed
    /// (after starting over) replaces it.
    #[test]
    fn personal_vault_left_out_is_kept_until_a_new_one_opens() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let real = SymmetricKey::generate();
        let personal = Uuid::new_v4();
        let listed = |id, key: &SymmetricKey| {
            vault(
                id,
                VaultKind::Personal,
                Some(sealed::seal_vault_key_self(&me, key).unwrap()),
                1,
            )
        };
        apply_vault_list(&store, &acct(&me), &[listed(personal, &real)]).unwrap();
        let host_id = Uuid::new_v4();
        store
            .put_raw(
                personal,
                "host",
                host_id,
                &serde_json::json!({"label": "a"}),
            )
            .unwrap();

        // Left out: kept, still unlocked, the unpushed row too.
        let applied = apply_vault_list(&store, &acct(&me), &[]).unwrap();
        assert_eq!(applied.unlocked, vec![personal]);
        assert!(store.row(host_id).unwrap().unwrap().dirty);

        // Left out while the server offers a "personal" vault it made: kept.
        let fake = Uuid::new_v4();
        let mut forged = vault(
            fake,
            VaultKind::Personal,
            Some(sealed::seal_vault_key(me.public(), &SymmetricKey::generate()).unwrap()),
            1,
        );
        forged.team_id = None;
        apply_vault_list(&store, &acct(&me), &[forged]).unwrap();
        assert!(store.vault(personal).is_ok());

        // A new personal vault sealed by our account: the old one goes.
        let next = Uuid::new_v4();
        let applied = apply_vault_list(
            &store,
            &acct(&me),
            &[listed(next, &SymmetricKey::generate())],
        )
        .unwrap();
        assert_eq!(applied.unlocked, vec![next]);
        assert!(store.vault(personal).is_err());
    }

    /// The server says which vault is the personal one. Relabelling the
    /// personal vault as a team vault must not let an anonymous envelope
    /// (which the server can make) rotate its key: the local copy would be
    /// re-encrypted under the server's key and pushed back.
    #[test]
    fn personal_vault_relabelled_as_team_keeps_its_key() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let real = SymmetricKey::generate();
        let personal = Uuid::new_v4();
        apply_vault_list(
            &store,
            &acct(&me),
            &[vault(
                personal,
                VaultKind::Personal,
                Some(sealed::seal_vault_key_self(&me, &real).unwrap()),
                1,
            )],
        )
        .unwrap();
        let host_id = Uuid::new_v4();
        store
            .put_raw(
                personal,
                "host",
                host_id,
                &serde_json::json!({"label": "a"}),
            )
            .unwrap();
        store.mark_pushed(host_id, 1, 1).unwrap();

        // Same vault id, now called a team vault, "rotated" to a server key.
        let evil = SymmetricKey::generate();
        let mut relabelled = vault(
            personal,
            VaultKind::Team,
            Some(sealed::seal_vault_key(me.public(), &evil).unwrap()),
            2,
        );
        relabelled.team_id = Some(Uuid::new_v4());
        apply_vault_list(&store, &acct(&me), &[relabelled]).unwrap();

        assert_eq!(
            store.vault_key(personal).unwrap().as_bytes(),
            real.as_bytes(),
            "the personal vault key was replaced by a server-made key"
        );
        let row = store.row(host_id).unwrap().unwrap();
        assert!(!row.dirty && row.key_version == 1);
        assert_eq!(
            store.vault(personal).unwrap().kind,
            crate::store::LocalVaultKind::Personal
        );
        assert!(
            apply_vault_list(
                &store,
                &acct(&me),
                &[vault(personal, VaultKind::Team, None, 2)]
            )
            .unwrap()
            .unlocked
            .contains(&personal)
        );
    }

    /// The other way round: a team vault relabelled as personal stays a
    /// team vault, so its pins keep counting only for its own hosts.
    #[test]
    fn team_vault_relabelled_as_personal_stays_a_team_vault() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let k = SymmetricKey::generate();
        let team = Uuid::new_v4();
        let seal = Some(sealed::seal_vault_key(me.public(), &k).unwrap());
        apply_vault_list(
            &store,
            &acct(&me),
            &[vault(team, VaultKind::Team, seal.clone(), 1)],
        )
        .unwrap();
        let mut relabelled = vault(team, VaultKind::Personal, seal, 1);
        relabelled.team_id = None;
        apply_vault_list(&store, &acct(&me), &[relabelled]).unwrap();
        let v = store.vault(team).unwrap();
        assert_eq!(v.kind, crate::store::LocalVaultKind::Team);
        assert!(v.team_id.is_some());
        assert_eq!(store.vault_key(team).unwrap().as_bytes(), k.as_bytes());
    }

    /// Team keys are sealed by a manager (anonymous box), so a rotation is
    /// accepted, but the same-version and rollback rules still apply.
    #[test]
    fn team_key_same_version_and_rollback_are_ignored() {
        let store = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let me = KeyPair::generate();
        let k1 = SymmetricKey::generate();
        let k2 = SymmetricKey::generate();
        let team = Uuid::new_v4();
        let seal = |k: &SymmetricKey| Some(sealed::seal_vault_key(me.public(), k).unwrap());
        apply_vault_list(
            &store,
            &acct(&me),
            &[vault(team, VaultKind::Team, seal(&k1), 1)],
        )
        .unwrap();
        apply_vault_list(
            &store,
            &acct(&me),
            &[vault(team, VaultKind::Team, seal(&k2), 1)],
        )
        .unwrap();
        assert_eq!(store.vault_key(team).unwrap().as_bytes(), k1.as_bytes());
        let applied = apply_vault_list(
            &store,
            &acct(&me),
            &[vault(team, VaultKind::Team, seal(&k2), 2)],
        )
        .unwrap();
        assert!(applied.reseal.is_empty());
        assert_eq!(store.vault_key(team).unwrap().as_bytes(), k2.as_bytes());
        apply_vault_list(
            &store,
            &acct(&me),
            &[vault(team, VaultKind::Team, seal(&k1), 1)],
        )
        .unwrap();
        assert_eq!(store.vault(team).unwrap().key_version, 2);
        assert_eq!(store.vault_key(team).unwrap().as_bytes(), k2.as_bytes());
    }

    #[test]
    fn unlock_checks_public_key() {
        let export = [7u8; 64];
        let kek = derive_key(&export, Label::AccountKek).unwrap();
        let pair = KeyPair::generate();
        let wrapped = aead::wrap_key(
            &kek,
            &Aad::account_private_key(),
            &SymmetricKey::from_bytes(pair.secret_bytes()),
        )
        .unwrap();
        let mut session = Session {
            token: "t".into(),
            expires_at: OffsetDateTime::now_utc(),
            device_id: Uuid::new_v4(),
            user: labterm_proto::account::UserProfile {
                id: Uuid::new_v4(),
                email: "a@b".into(),
                email_verified: false,
                display_name: None,
                created_at: OffsetDateTime::now_utc(),
                is_admin: false,
                is_owner: false,
                mfa_enabled: false,
                reset_scheduled_for: None,
                presence_hidden: false,
                avatar: None,
                managed_by_team_id: None,
            },
            keys: labterm_proto::account::AccountKeys {
                wrapped_private_key2: None,
                public_key: pair.public_b64(),
                wrapped_private_key: wrapped,
                key_version: 1,
                suite2_fingerprint: None,
            },
        };
        let got = unlock_private_key(&export, &session).unwrap();
        assert_eq!(got.key_pair.public_bytes(), pair.public_bytes());
        assert!(got.seed.is_none());
        assert!(unlock_private_key(&[8u8; 64], &session).is_err());
        session.keys.public_key = KeyPair::generate().public_b64();
        assert!(unlock_private_key(&export, &session).is_err());
    }
}
