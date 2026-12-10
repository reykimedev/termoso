//! Browser bindings for `labterm-crypto`.
//!
//! Everything a Labterm web client needs to stay zero-knowledge runs here, in
//! Rust compiled to WebAssembly: OPAQUE, key derivation, key wrapping, sealed
//! boxes and entity encryption. JavaScript only moves opaque base64 strings
//! between this module and the HTTP API; it never implements crypto itself.
//!
//! Security boundary: values returned to JS (export key, account private key,
//! vault keys) live in JS memory for the duration of the session. The web
//! client must keep them in memory only (never `localStorage`) and drop them on
//! sign-out. Nothing in this crate logs or panics with secret material.

use labterm_crypto::aead::{self, Aad};
use labterm_crypto::encoding::{b64, unb64};
use labterm_crypto::kdf::{Label, derive_key};
use labterm_crypto::keys::{KeyPair, SymmetricKey, public_key_from_b64};
use labterm_crypto::opaque::{self, ClientLoginState, ClientRegistrationState};
use labterm_crypto::recovery::RecoveryKey;
use labterm_crypto::signing::AccountSigner;
use labterm_crypto::suite2::{AccountSecret, AccountSuite2};
use labterm_crypto::{CryptoError, sealed};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// Error surfaced to JavaScript as a plain `Error` with a short, secret-free message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmError(String);

impl WasmError {
    fn new(msg: &str) -> Self {
        Self(msg.to_owned())
    }
}

impl From<CryptoError> for WasmError {
    fn from(e: CryptoError) -> Self {
        Self(e.to_string())
    }
}

impl From<WasmError> for JsValue {
    fn from(e: WasmError) -> Self {
        js_sys::Error::new(&e.0).into()
    }
}

fn js_err(e: CryptoError) -> WasmError {
    e.into()
}

fn to_js<T: Serialize>(v: &T) -> Result<JsValue, WasmError> {
    serde_wasm_bindgen::to_value(v).map_err(|e| WasmError(e.to_string()))
}

fn symmetric(b64_key: &str) -> Result<SymmetricKey, WasmError> {
    SymmetricKey::from_b64(b64_key).map_err(js_err)
}

/// The account "private key" string JS holds is the whole account secret:
/// 32 bytes (X25519 only) or 64 (X25519 ‖ suite 2 seed), see [`AccountSecret`].
fn account_secret(private_b64: &str) -> Result<AccountSecret, WasmError> {
    let secret = Zeroizing::new(unb64(private_b64).map_err(js_err)?);
    AccountSecret::from_bytes(&secret).map_err(js_err)
}

fn secret_b64(secret: &AccountSecret) -> String {
    b64(&secret.to_bytes())
}

fn keypair(private_b64: &str) -> Result<KeyPair, WasmError> {
    Ok(account_secret(private_b64)?.key_pair)
}

fn account_kek(export_key_b64: &str) -> Result<SymmetricKey, WasmError> {
    let ikm = Zeroizing::new(unb64(export_key_b64).map_err(js_err)?);
    derive_key(&ikm, Label::AccountKek).map_err(js_err)
}

/// Suite 2 account KEK: HKDF-SHA-384 of a suite 2 export key.
fn account_kek2(export_key_b64: &str) -> Result<SymmetricKey, WasmError> {
    let ikm = Zeroizing::new(unb64(export_key_b64).map_err(js_err)?);
    labterm_crypto::opaque2::account_kek(&ikm).map_err(js_err)
}

/// Protocol version string embedded in every AAD label.
#[wasm_bindgen]
pub fn protocol_version() -> String {
    labterm_crypto::PROTOCOL_VERSION.to_string()
}

// ───────────────────────────── OPAQUE ─────────────────────────────

/// Result of the final OPAQUE registration step.
#[wasm_bindgen(getter_with_clone)]
pub struct RegistrationResult {
    /// `RegistrationUpload`, base64 — send to `/auth/register/finish`.
    pub upload: String,
    /// Export key, base64 — feed to [`create_account_keys`] / [`unlock_account`]. Never send.
    pub export_key: String,
}

/// OPAQUE registration (or password change) in progress. Create it, POST
/// `request` to the server, then call `finish` with the server's response.
#[wasm_bindgen]
pub struct OpaqueRegistration {
    state: Option<ClientRegistrationState>,
    request: String,
}

#[wasm_bindgen]
impl OpaqueRegistration {
    /// Step 1: derive the blinded registration request.
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<OpaqueRegistration, WasmError> {
        let (request, state) =
            opaque::client_registration_start(password.as_bytes()).map_err(js_err)?;
        Ok(Self {
            state: Some(state),
            request,
        })
    }

    /// Base64 `RegistrationRequest` for the server.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Step 3: consume the server's `RegistrationResponse`. `user_id` is the
    /// lower-cased email. Consumes the state: call once.
    pub fn finish(
        &mut self,
        password: &str,
        user_id: &str,
        response: &str,
    ) -> Result<RegistrationResult, WasmError> {
        let state = self
            .state
            .take()
            .ok_or_else(|| WasmError::new("registration already finished"))?;
        let out = opaque::client_registration_finish(state, password.as_bytes(), user_id, response)
            .map_err(js_err)?;
        Ok(RegistrationResult {
            upload: out.upload_b64,
            export_key: b64(&out.export_key),
        })
    }
}

/// Result of the final OPAQUE login step.
#[wasm_bindgen(getter_with_clone)]
pub struct LoginResult {
    /// `CredentialFinalization`, base64 — send to `/auth/login/finish`.
    pub finalization: String,
    /// Export key, base64 — same value as at registration for this password.
    pub export_key: String,
}

/// OPAQUE login in progress.
#[wasm_bindgen]
pub struct OpaqueLogin {
    state: Option<ClientLoginState>,
    request: String,
}

#[wasm_bindgen]
impl OpaqueLogin {
    /// Step 1.
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<OpaqueLogin, WasmError> {
        let (request, state) = opaque::client_login_start(password.as_bytes()).map_err(js_err)?;
        Ok(Self {
            state: Some(state),
            request,
        })
    }

    /// Base64 `CredentialRequest` for the server.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Step 3. Fails with "opaque protocol error" when the password is wrong —
    /// the server cannot tell, only the client can.
    pub fn finish(
        &mut self,
        password: &str,
        user_id: &str,
        response: &str,
    ) -> Result<LoginResult, WasmError> {
        let state = self
            .state
            .take()
            .ok_or_else(|| WasmError::new("login already finished"))?;
        let out = opaque::client_login_finish(state, password.as_bytes(), user_id, response)
            .map_err(js_err)?;
        Ok(LoginResult {
            finalization: out.finalization_b64,
            export_key: b64(&out.export_key),
        })
    }
}

/// OPAQUE suite 2 (P-384) registration, same steps as [`OpaqueRegistration`].
/// Its export key derives the suite 2 account KEK (`unlock_account2`,
/// `rewrap_private_key2`).
#[wasm_bindgen]
pub struct OpaqueRegistration2 {
    state: Option<labterm_crypto::opaque2::ClientRegistrationState>,
    request: String,
}

#[wasm_bindgen]
impl OpaqueRegistration2 {
    /// Step 1.
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<OpaqueRegistration2, WasmError> {
        let (request, state) =
            labterm_crypto::opaque2::client_registration_start(password.as_bytes())
                .map_err(js_err)?;
        Ok(Self {
            state: Some(state),
            request,
        })
    }

    /// Base64 suite 2 `RegistrationRequest` (`opaque_request_v2`).
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Step 3, with the server's `opaque_response_v2`. Consumes the state.
    pub fn finish(
        &mut self,
        password: &str,
        user_id: &str,
        response: &str,
    ) -> Result<RegistrationResult, WasmError> {
        let state = self
            .state
            .take()
            .ok_or_else(|| WasmError::new("registration already finished"))?;
        let out = labterm_crypto::opaque2::client_registration_finish(
            state,
            password.as_bytes(),
            user_id,
            response,
        )
        .map_err(js_err)?;
        Ok(RegistrationResult {
            upload: out.upload_b64,
            export_key: b64(&out.export_key),
        })
    }
}

/// OPAQUE suite 2 (P-384) login, same steps as [`OpaqueLogin`]. Send its
/// request as `opaque_request_v2` next to the suite 1 one and finish with the
/// state of the suite the server names in `opaque_suite`.
#[wasm_bindgen]
pub struct OpaqueLogin2 {
    state: Option<labterm_crypto::opaque2::ClientLoginState>,
    request: String,
}

#[wasm_bindgen]
impl OpaqueLogin2 {
    /// Step 1.
    #[wasm_bindgen(constructor)]
    pub fn new(password: &str) -> Result<OpaqueLogin2, WasmError> {
        let (request, state) =
            labterm_crypto::opaque2::client_login_start(password.as_bytes()).map_err(js_err)?;
        Ok(Self {
            state: Some(state),
            request,
        })
    }

    /// Base64 suite 2 `CredentialRequest`.
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Step 3. Fails with "opaque protocol error" when the password is wrong.
    pub fn finish(
        &mut self,
        password: &str,
        user_id: &str,
        response: &str,
    ) -> Result<LoginResult, WasmError> {
        let state = self
            .state
            .take()
            .ok_or_else(|| WasmError::new("login already finished"))?;
        let out = labterm_crypto::opaque2::client_login_finish(
            state,
            password.as_bytes(),
            user_id,
            response,
        )
        .map_err(js_err)?;
        Ok(LoginResult {
            finalization: out.finalization_b64,
            export_key: b64(&out.export_key),
        })
    }
}

// ───────────────────────────── account keys ─────────────────────────────

/// Everything produced when an account is created. The `*_upload` fields go to
/// the server verbatim; `private_key`, `personal_vault_key` and
/// `recovery_phrase` must stay on the client.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccountKeys {
    /// X25519 public key, base64.
    pub public_key: String,
    /// Private key wrapped with the account KEK.
    pub wrapped_private_key: String,
    /// Private key wrapped with the recovery KEK.
    pub recovery_wrapped_private_key: String,
    /// Recovery verifier, base64.
    pub recovery_verifier: String,
    /// Personal vault key sealed to the account's own suite 2 seed, bound to
    /// `personal_vault_id` (see `labterm_crypto::sealed::seal_vault_key_self_v2`).
    pub personal_vault_sealed_key: String,
    /// Id of the new personal vault (client-chosen: the sealed key names it).
    pub personal_vault_id: String,
    /// 24-word recovery phrase — show once, never store.
    pub recovery_phrase: String,
    /// Account private key, base64 (session memory only).
    pub private_key: String,
    /// Personal vault key, base64 (session memory only).
    pub personal_vault_key: String,
}

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &str = r#"
export interface NewAccountKeys {
  publicKey: string;
  wrappedPrivateKey: string;
  recoveryWrappedPrivateKey: string;
  recoveryVerifier: string;
  personalVaultSealedKey: string;
  personalVaultId: string;
  recoveryPhrase: string;
  privateKey: string;
  personalVaultKey: string;
}
export interface RecoveryRotation {
  recoveryPhrase: string;
  recoveryWrappedPrivateKey: string;
  recoveryVerifier: string;
}
export interface GeneratedKemKeyPair {
  kemSeed: string;
  kemPublicKey: string;
}
export interface GeneratedKeyPair {
  privateKey: string;
  publicKey: string;
}
"#;

/// Generate a fresh account key set from the OPAQUE export key, with a
/// suite 2 personal vault `personal_vault_id` (a fresh UUID the caller
/// picks, e.g. `crypto.randomUUID()`).
#[wasm_bindgen(unchecked_return_type = "NewAccountKeys")]
pub fn create_account_keys(
    export_key: &str,
    personal_vault_id: &str,
) -> Result<JsValue, WasmError> {
    // The sealed key is bound to the id as the server spells it.
    let canonical = personal_vault_id.len() == 36
        && personal_vault_id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('a'..='f').contains(&c),
        });
    if !canonical {
        return Err(WasmError::new("personal_vault_id must be a lowercase UUID"));
    }
    let kek = account_kek(export_key)?;
    let mut secret = AccountSecret {
        key_pair: KeyPair::generate(),
        seed: None,
    };
    secret.ensure_seed();
    let recovery = RecoveryKey::generate();
    let recovery_kek = recovery.kek().map_err(js_err)?;
    let vault_key = SymmetricKey::generate();

    let keys = NewAccountKeys {
        public_key: secret.key_pair.public_b64(),
        wrapped_private_key: secret
            .wrap(&kek, &Aad::account_private_key())
            .map_err(js_err)?,
        recovery_wrapped_private_key: secret
            .wrap(&recovery_kek, &Aad::recovery_private_key())
            .map_err(js_err)?,
        recovery_verifier: recovery.verifier_b64().map_err(js_err)?,
        personal_vault_sealed_key: sealed::seal_vault_key_self_v2(
            &secret,
            personal_vault_id,
            &vault_key,
        )
        .map_err(js_err)?,
        personal_vault_id: personal_vault_id.to_owned(),
        recovery_phrase: recovery.phrase(),
        private_key: secret_b64(&secret),
        personal_vault_key: vault_key.to_b64(),
    };
    to_js(&keys)
}

/// Unwrap the account private key after login. Verifies it matches
/// `public_key` so a tampered blob is rejected. Returns base64 private key.
#[wasm_bindgen]
pub fn unlock_account(
    export_key: &str,
    wrapped_private_key: &str,
    public_key: &str,
) -> Result<String, WasmError> {
    let kek = account_kek(export_key)?;
    let secret = AccountSecret::unwrap(&kek, &Aad::account_private_key(), wrapped_private_key)
        .map_err(js_err)?;
    check_public(&secret, public_key)?;
    Ok(secret_b64(&secret))
}

/// Unwrap the account private key with the recovery phrase (password reset).
#[wasm_bindgen]
pub fn unlock_with_recovery(
    recovery_phrase: &str,
    recovery_wrapped_private_key: &str,
    public_key: &str,
) -> Result<String, WasmError> {
    let recovery = RecoveryKey::parse(recovery_phrase).map_err(js_err)?;
    // Suite 1 or suite 2 copy: the envelope version picks the KEK.
    let secret = recovery
        .unwrap_account(recovery_wrapped_private_key)
        .map_err(js_err)?;
    check_public(&secret, public_key)?;
    Ok(secret_b64(&secret))
}

/// Unwrap the account private key after a suite 2 sign-in, from
/// `wrapped_private_key2`. Verifies it matches `public_key`.
#[wasm_bindgen]
pub fn unlock_account2(
    export_key2: &str,
    wrapped_private_key2: &str,
    public_key: &str,
) -> Result<String, WasmError> {
    let kek = account_kek2(export_key2)?;
    let secret = AccountSecret::unwrap(&kek, &Aad::account_private_key(), wrapped_private_key2)
        .map_err(js_err)?;
    check_public(&secret, public_key)?;
    Ok(secret_b64(&secret))
}

/// Wrap the private key under the suite 2 KEK of `export_key2`
/// (`wrapped_private_key2`).
#[wasm_bindgen]
pub fn rewrap_private_key2(private_key: &str, export_key2: &str) -> Result<String, WasmError> {
    let kek = account_kek2(export_key2)?;
    account_secret(private_key)?
        .wrap(&kek, &Aad::account_private_key())
        .map_err(js_err)
}

fn check_public(secret: &AccountSecret, public_key: &str) -> Result<(), WasmError> {
    if secret.key_pair.public_b64() != public_key {
        return Err(WasmError::new("account key does not match public key"));
    }
    Ok(())
}

/// Re-wrap the private key with a KEK derived from a *new* export key
/// (password change / recovery). Returns the new `wrapped_private_key`.
#[wasm_bindgen]
pub fn rewrap_private_key(private_key: &str, new_export_key: &str) -> Result<String, WasmError> {
    let kek = account_kek(new_export_key)?;
    account_secret(private_key)?
        .wrap(&kek, &Aad::account_private_key())
        .map_err(js_err)
}

/// A freshly generated recovery key bound to the account private key.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryRotation {
    /// Show once.
    pub recovery_phrase: String,
    /// Private key wrapped with the new recovery KEK.
    pub recovery_wrapped_private_key: String,
    /// New verifier, base64.
    pub recovery_verifier: String,
}

/// Generate a new recovery phrase for an existing account.
#[wasm_bindgen(unchecked_return_type = "RecoveryRotation")]
pub fn rotate_recovery(private_key: &str) -> Result<JsValue, WasmError> {
    let secret = account_secret(private_key)?;
    let recovery = RecoveryKey::generate();
    let kek = recovery.kek().map_err(js_err)?;
    to_js(&RecoveryRotation {
        recovery_phrase: recovery.phrase(),
        recovery_wrapped_private_key: secret
            .wrap(&kek, &Aad::recovery_private_key())
            .map_err(js_err)?,
        recovery_verifier: recovery.verifier_b64().map_err(js_err)?,
    })
}

/// Verifier for `/auth/recovery/start`, derived from a typed phrase.
#[wasm_bindgen]
pub fn recovery_verifier(recovery_phrase: &str) -> Result<String, WasmError> {
    RecoveryKey::parse(recovery_phrase)
        .and_then(|r| r.verifier_b64())
        .map_err(js_err)
}

/// Normalize a typed phrase into its 24 words; errors if invalid.
#[wasm_bindgen]
pub fn recovery_words(recovery_phrase: &str) -> Result<Vec<String>, WasmError> {
    let r = RecoveryKey::parse(recovery_phrase).map_err(js_err)?;
    Ok(r.words().into_iter().map(str::to_owned).collect())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedKeyPair {
    /// X25519 secret, base64. Handed to a bridge or device once, never stored server-side.
    pub private_key: String,
    /// Matching public key, base64.
    pub public_key: String,
}

/// Fresh X25519 key pair for a recipient other than the account (API bridge).
#[wasm_bindgen(unchecked_return_type = "GeneratedKeyPair")]
pub fn generate_key_pair() -> Result<JsValue, WasmError> {
    let pair = KeyPair::generate();
    to_js(&GeneratedKeyPair {
        private_key: SymmetricKey::from_bytes(pair.secret_bytes()).to_b64(),
        public_key: pair.public_b64(),
    })
}

/// A `labterm keyd` device key pair: ML-KEM-1024, both halves base64. The
/// seed only ever goes into the enrolment file.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedKemKeyPair {
    /// ML-KEM-1024 seed (64 bytes), base64: the device's private key.
    pub kem_seed: String,
    /// Encapsulation key, base64.
    pub kem_public_key: String,
}

/// Fresh ML-KEM-1024 key pair for a `labterm keyd` device.
#[wasm_bindgen(unchecked_return_type = "GeneratedKemKeyPair")]
pub fn generate_kem_key_pair() -> Result<JsValue, WasmError> {
    let pair = labterm_crypto::suite2::KemKeyPair::generate();
    to_js(&GeneratedKemKeyPair {
        kem_seed: b64(pair.seed()),
        kem_public_key: b64(&pair.public().to_bytes()),
    })
}

/// Commitment to a vault key for a keyd enrolment file
/// (`labterm_crypto::sealed::vault_key_commitment`).
#[wasm_bindgen]
pub fn vault_key_commitment(
    vault_id: &str,
    key_version: u32,
    vault_key: &str,
) -> Result<String, WasmError> {
    let key = symmetric(vault_key)?;
    Ok(sealed::vault_key_commitment(
        vault_id,
        u64::from(key_version),
        &key,
    ))
}

/// Public key (base64) for a base64 private key.
#[wasm_bindgen]
pub fn public_key_of(private_key: &str) -> Result<String, WasmError> {
    Ok(keypair(private_key)?.public_b64())
}

// ───────────────────────────── suite 2 (CNSA 2.0) ─────────────────────────────

#[wasm_bindgen(typescript_custom_section)]
const SUITE2_TS: &'static str = r#"
export interface AccountSuite2Keys {
  privateKey: string;
  added: boolean;
  fingerprint: string;
  shortFingerprint: string;
  signingKey: { sign_public: string; proof: string };
  suite2: {
    kem_public: string;
    sign_public: string;
    proof_ed25519: string;
    proof_ml_dsa: string;
    wrapped_private_key?: string;
    wrapped_private_key2?: string;
  };
}
"#;

#[derive(Serialize)]
struct SigningKeyRequest {
    sign_public: String,
    proof: String,
}

#[derive(Serialize)]
struct Suite2KeysRequest {
    kem_public: String,
    sign_public: String,
    proof_ed25519: String,
    proof_ml_dsa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_private_key2: Option<String>,
}

/// An account's suite 2 keys, ready to publish.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSuite2Keys {
    /// The account secret, now with a seed (base64, 64 bytes).
    pub private_key: String,
    /// Whether the seed was made just now. The account then needs its
    /// wrapped copy replaced, and its recovery copy still lacks the seed.
    pub added: bool,
    /// Account fingerprint v2 (SHA-384, hex).
    pub fingerprint: String,
    /// Short form for people to compare.
    pub short_fingerprint: String,
    signing_key: SigningKeyRequest,
    suite2: Suite2KeysRequest,
}

/// Suite 2 keys for `private_key` and the requests that publish them
/// (`PUT /account/signing-key`, then `PUT /account/suite2-keys`).
///
/// An account without a seed gets a fresh one (`added`). With `export_key`
/// the seeded secret is also wrapped for `wrapped_private_key` (sign-in
/// upgrade), and with `export_key2` (a suite 2 export key) for
/// `wrapped_private_key2`; without, the caller wraps it itself (recovery
/// reset). An account with a suite 2 password needs both copies.
#[wasm_bindgen(unchecked_return_type = "AccountSuite2Keys")]
pub fn account_suite2_keys(
    private_key: &str,
    user_id: &str,
    export_key: Option<String>,
    export_key2: Option<String>,
) -> Result<JsValue, WasmError> {
    to_js(&suite2_keys(
        private_key,
        user_id,
        export_key.as_deref(),
        export_key2.as_deref(),
    )?)
}

fn suite2_keys(
    private_key: &str,
    user_id: &str,
    export_key: Option<&str>,
    export_key2: Option<&str>,
) -> Result<AccountSuite2Keys, WasmError> {
    let mut secret = account_secret(private_key)?;
    let added = secret.ensure_seed();
    let suite2 = AccountSuite2::derive(&secret).map_err(js_err)?;
    let identity = suite2.identity();
    let signer = AccountSigner::derive(&secret.key_pair).map_err(js_err)?;
    let proof = suite2.binding_proof(user_id).map_err(js_err)?;
    let wrapped_private_key = match (export_key, added) {
        (Some(k), true) => Some(
            secret
                .wrap(&account_kek(k)?, &Aad::account_private_key())
                .map_err(js_err)?,
        ),
        _ => None,
    };
    let wrapped_private_key2 = match (export_key2, added) {
        (Some(k), true) => Some(
            secret
                .wrap(&account_kek2(k)?, &Aad::account_private_key())
                .map_err(js_err)?,
        ),
        _ => None,
    };
    Ok(AccountSuite2Keys {
        private_key: secret_b64(&secret),
        added,
        fingerprint: identity.fingerprint_hex(),
        short_fingerprint: identity.short_fingerprint(),
        signing_key: SigningKeyRequest {
            sign_public: b64(&signer.identity().sign_public),
            proof: b64(&signer.binding_proof(user_id)),
        },
        suite2: Suite2KeysRequest {
            kem_public: b64(&identity.kem.to_bytes()),
            sign_public: b64(&identity.sign.to_bytes()),
            proof_ed25519: b64(&proof.ed25519),
            proof_ml_dsa: b64(&proof.ml_dsa),
            wrapped_private_key,
            wrapped_private_key2,
        },
    })
}

/// Whether the account secret already holds a suite 2 seed.
#[wasm_bindgen]
pub fn has_suite2_seed(private_key: &str) -> Result<bool, WasmError> {
    Ok(account_secret(private_key)?.seed.is_some())
}

// ───────────────────────────── vault keys ─────────────────────────────

/// Fresh 256-bit vault key, base64.
#[wasm_bindgen]
pub fn generate_vault_key() -> String {
    SymmetricKey::generate().to_b64()
}

/// Seal a vault key to a member's public key.
#[wasm_bindgen]
pub fn seal_vault_key(recipient_public_key: &str, vault_key: &str) -> Result<String, WasmError> {
    let pk = public_key_from_b64(recipient_public_key).map_err(js_err)?;
    let key = symmetric(vault_key)?;
    sealed::seal_vault_key(&pk, &key).map_err(js_err)
}

/// Seal a vault key to ourselves in the self-authenticated envelope used for
/// the personal vault: only the holder of `private_key` can produce it, so a
/// server cannot substitute the key.
#[wasm_bindgen]
pub fn seal_vault_key_self(private_key: &str, vault_key: &str) -> Result<String, WasmError> {
    let pair = keypair(private_key)?;
    let key = symmetric(vault_key)?;
    sealed::seal_vault_key_self(&pair, &key).map_err(js_err)
}

/// Seal a vault key to a member in the vault's key `suite` (1: X25519
/// sealed box; 2: ML-KEM-1024 bound to `vault_id`, needs
/// `kem_public_key`). See `labterm_crypto::sealed::seal_vault_key_to`.
#[wasm_bindgen]
pub fn seal_vault_key_to(
    public_key: &str,
    kem_public_key: Option<String>,
    vault_id: &str,
    suite: u8,
    vault_key: &str,
) -> Result<String, WasmError> {
    let key = symmetric(vault_key)?;
    sealed::seal_vault_key_to(
        sealed::MemberKeys {
            public_key,
            kem_public_key: kem_public_key.as_deref(),
        },
        vault_id,
        suite,
        &key,
    )
    .map_err(|e| match e {
        CryptoError::Key if suite >= 2 => WasmError::new(
            "this member needs an updated Labterm app before they can get this vault's key",
        ),
        e => js_err(e),
    })
}

/// Seal a vault key to ourselves (personal vault): suite 2 when the account
/// secret holds the seed, else the suite 1 self-authenticated box.
#[wasm_bindgen]
pub fn seal_vault_key_self_for(
    private_key: &str,
    vault_id: &str,
    vault_key: &str,
) -> Result<String, WasmError> {
    let me = account_secret(private_key)?;
    let key = symmetric(vault_key)?;
    sealed::seal_vault_key_self_any(&me, vault_id, &key).map_err(js_err)
}

/// Our ML-KEM-1024 public key (base64), or `undefined` before the account
/// has its suite 2 seed.
#[wasm_bindgen]
pub fn own_kem_public_key(private_key: &str) -> Result<Option<String>, WasmError> {
    let me = account_secret(private_key)?;
    match &me.seed {
        Some(seed) => Ok(Some(b64(&seed.kem().map_err(js_err)?.public().to_bytes()))),
        None => Ok(None),
    }
}

/// Open a vault key sealed to us in any format (suite 1, or suite 2 bound
/// to `vault_id`). Returns the base64 key.
#[wasm_bindgen]
pub fn open_vault_key(
    private_key: &str,
    vault_id: &str,
    sealed_key: &str,
) -> Result<String, WasmError> {
    let me = account_secret(private_key)?;
    Ok(sealed::open_vault_key_for(&me, vault_id, sealed_key)
        .map_err(js_err)?
        .0
        .to_b64())
}

/// `true` when the envelope opens and was produced with our own account key
/// (personal vault format, suite 1 or 2); `false` for an anonymous sealed
/// key. Errors when it does not open.
#[wasm_bindgen]
pub fn sealed_key_is_self(
    private_key: &str,
    vault_id: &str,
    sealed_key: &str,
) -> Result<bool, WasmError> {
    let me = account_secret(private_key)?;
    let (_, format) = sealed::open_vault_key_for(&me, vault_id, sealed_key).map_err(js_err)?;
    Ok(format.origin() == sealed::SealedKeyOrigin::SelfAuthenticated)
}

// ───────────────────────────── entity encryption ─────────────────────────────

/// Encrypt a UTF-8 string bound to `termoso/v1/entity/<kind>/<id>/<field>`.
#[wasm_bindgen]
pub fn encrypt_field(
    key: &str,
    kind: &str,
    entity_id: &str,
    field: &str,
    plaintext: &str,
) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    aead::encrypt_str(&k, &Aad::entity_field(kind, entity_id, field), plaintext).map_err(js_err)
}

/// Inverse of [`encrypt_field`].
#[wasm_bindgen]
pub fn decrypt_field(
    key: &str,
    kind: &str,
    entity_id: &str,
    field: &str,
    envelope: &str,
) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    aead::decrypt_str(&k, &Aad::entity_field(kind, entity_id, field), envelope).map_err(js_err)
}

/// Encrypt a whole entity payload (JSON string) bound to `termoso/v1/entity/<kind>/<id>`.
#[wasm_bindgen]
pub fn encrypt_entity(
    key: &str,
    kind: &str,
    entity_id: &str,
    json: &str,
) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    aead::encrypt_str(&k, &Aad::entity(kind, entity_id), json).map_err(js_err)
}

/// Inverse of [`encrypt_entity`].
#[wasm_bindgen]
pub fn decrypt_entity(
    key: &str,
    kind: &str,
    entity_id: &str,
    envelope: &str,
) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    aead::decrypt_str(&k, &Aad::entity(kind, entity_id), envelope).map_err(js_err)
}

/// Encrypt under an arbitrary label path (`termoso/v1/<parts...>`), e.g.
/// `["settings"]` for the account settings blob.
#[wasm_bindgen]
pub fn encrypt_labeled(
    key: &str,
    label: Vec<String>,
    plaintext: &str,
) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    let parts: Vec<&str> = label.iter().map(String::as_str).collect();
    aead::encrypt_str(&k, &Aad::label(&parts), plaintext).map_err(js_err)
}

/// Inverse of [`encrypt_labeled`].
#[wasm_bindgen]
pub fn decrypt_labeled(key: &str, label: Vec<String>, envelope: &str) -> Result<String, WasmError> {
    let k = symmetric(key)?;
    let parts: Vec<&str> = label.iter().map(String::as_str).collect();
    aead::decrypt_str(&k, &Aad::label(&parts), envelope).map_err(js_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_roundtrip_native() {
        // Exercise the non-wasm parts of the pipeline with a fake export key.
        let export = b64(&[7u8; 64]);
        let kek = account_kek(&export).unwrap();
        let pair = KeyPair::generate();
        let secret = SymmetricKey::from_bytes(pair.secret_bytes());
        let wrapped = aead::wrap_key(&kek, &Aad::account_private_key(), &secret).unwrap();
        let unwrapped = unlock_account(&export, &wrapped, &pair.public_b64()).unwrap();
        assert_eq!(unwrapped, secret.to_b64());
        assert!(unlock_account(&export, &wrapped, &KeyPair::generate().public_b64()).is_err());

        let vk = generate_vault_key();
        let sealed = seal_vault_key(&pair.public_b64(), &vk).unwrap();
        assert_eq!(open_vault_key(&unwrapped, "v", &sealed).unwrap(), vk);

        let ct = encrypt_field(&vk, "host", "id", "address", "10.0.0.1").unwrap();
        assert_eq!(
            decrypt_field(&vk, "host", "id", "address", &ct).unwrap(),
            "10.0.0.1"
        );
        assert!(decrypt_field(&vk, "host", "id", "label", &ct).is_err());
    }

    #[test]
    fn recovery_roundtrip_native() {
        let pair = KeyPair::generate();
        let secret = SymmetricKey::from_bytes(pair.secret_bytes());
        let recovery = RecoveryKey::generate();
        let wrapped = aead::wrap_key(
            &recovery.kek().unwrap(),
            &Aad::recovery_private_key(),
            &secret,
        )
        .unwrap();
        let phrase = recovery.phrase();
        assert_eq!(recovery_words(&phrase).unwrap().len(), 24);
        assert_eq!(
            recovery_verifier(&phrase).unwrap(),
            recovery.verifier_b64().unwrap()
        );
        let got =
            unlock_with_recovery(&phrase.to_uppercase(), &wrapped, &pair.public_b64()).unwrap();
        assert_eq!(got, secret.to_b64());
        assert!(recovery_verifier("not a phrase").is_err());
    }

    #[test]
    fn suite2_password_copies_native() {
        let export = b64(&[7u8; 64]);
        let export2 = b64(&[9u8; 48]);
        let pair = KeyPair::generate();
        let legacy = SymmetricKey::from_bytes(pair.secret_bytes());
        let wrapped = aead::wrap_key(
            &account_kek(&export).unwrap(),
            &Aad::account_private_key(),
            &legacy,
        )
        .unwrap();
        let old = unlock_account(&export, &wrapped, &pair.public_b64()).unwrap();

        // Adding the seed with both export keys fills both copies.
        let up = suite2_keys(&old, "user-1", Some(&export), Some(&export2)).unwrap();
        let copy1 = up.suite2.wrapped_private_key.as_deref().unwrap();
        let copy2 = up.suite2.wrapped_private_key2.as_deref().unwrap();
        assert_eq!(
            unlock_account(&export, copy1, &pair.public_b64()).unwrap(),
            up.private_key
        );
        assert_eq!(
            unlock_account2(&export2, copy2, &pair.public_b64()).unwrap(),
            up.private_key
        );
        // The two KEKs differ, so neither copy opens with the other's key.
        assert!(unlock_account(&export2, copy2, &pair.public_b64()).is_err());
        assert!(unlock_account2(&export, copy1, &pair.public_b64()).is_err());

        let rewrapped = rewrap_private_key2(&up.private_key, &export2).unwrap();
        assert_eq!(
            unlock_account2(&export2, &rewrapped, &pair.public_b64()).unwrap(),
            up.private_key
        );
        let other = KeyPair::generate();
        assert!(unlock_account2(&export2, &rewrapped, &other.public_b64()).is_err());
    }

    #[test]
    fn suite2_upgrade_native() {
        use labterm_crypto::suite2::{AccountIdentity2, BindingProof, KemPublicKey, VerifyingKey};
        let export = b64(&[7u8; 64]);
        let kek = account_kek(&export).unwrap();
        let pair = KeyPair::generate();
        let legacy = SymmetricKey::from_bytes(pair.secret_bytes());
        let wrapped = aead::wrap_key(&kek, &Aad::account_private_key(), &legacy).unwrap();
        let old = unlock_account(&export, &wrapped, &pair.public_b64()).unwrap();
        assert!(!has_suite2_seed(&old).unwrap());

        let up = suite2_keys(&old, "user-1", Some(&export), None).unwrap();
        assert!(up.added);
        assert!(has_suite2_seed(&up.private_key).unwrap());
        // The new wrapped copy holds the seed; unlocking it gives the same keys.
        let rewrapped = up.suite2.wrapped_private_key.as_deref().unwrap();
        let again = unlock_account(&export, rewrapped, &pair.public_b64()).unwrap();
        assert_eq!(again, up.private_key);
        let same = suite2_keys(&again, "user-1", Some(&export), None).unwrap();
        assert!(!same.added);
        assert!(same.suite2.wrapped_private_key.is_none());
        assert_eq!(same.fingerprint, up.fingerprint);

        // The published proof verifies against the published keys.
        let signer = AccountSigner::derive(&pair).unwrap();
        let id = AccountIdentity2 {
            suite1: *signer.identity(),
            kem: KemPublicKey::from_bytes(&unb64(&up.suite2.kem_public).unwrap()).unwrap(),
            sign: VerifyingKey::from_bytes(&unb64(&up.suite2.sign_public).unwrap()).unwrap(),
        };
        let proof = BindingProof {
            ed25519: unb64(&up.suite2.proof_ed25519).unwrap().try_into().unwrap(),
            ml_dsa: unb64(&up.suite2.proof_ml_dsa).unwrap(),
        };
        id.verify_binding("user-1", &proof).unwrap();
        assert!(id.verify_binding("user-2", &proof).is_err());
        assert_eq!(id.fingerprint_hex(), up.fingerprint);

        // Old suite 1 calls keep working on a seeded secret.
        let vk = generate_vault_key();
        let sealed = seal_vault_key_self(&up.private_key, &vk).unwrap();
        assert_eq!(open_vault_key(&up.private_key, "v", &sealed).unwrap(), vk);
        assert!(sealed_key_is_self(&up.private_key, "v", &sealed).unwrap());
        assert_eq!(public_key_of(&up.private_key).unwrap(), pair.public_b64());
        let new_export = b64(&[9u8; 64]);
        let w2 = rewrap_private_key(&up.private_key, &new_export).unwrap();
        assert_eq!(
            unlock_account(&new_export, &w2, &pair.public_b64()).unwrap(),
            up.private_key
        );
    }
}
