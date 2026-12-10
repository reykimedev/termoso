//! Suite 2 (CNSA 2.0) account keys: `PUT /account/suite2-keys` and the
//! recovery reset that may replace them (docs/CNSA2.md).

mod common;
use common::*;
use labterm_crypto::aead::{self, Aad};
use labterm_crypto::encoding::b64;
use labterm_crypto::kdf::{Label, derive_key};
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::opaque;
use labterm_crypto::signing::AccountSigner;
use labterm_crypto::suite2::{AccountSecret, AccountSuite2};
use labterm_proto::account::{PublishSigningKeyRequest, PublishSuite2KeysRequest};
use labterm_proto::auth::{
    AuthResponse, PasswordSetupFinishRequest, PasswordSetupStartRequest,
    PasswordSetupStartResponse, RecoveryRotate, RecoveryStartRequest, RecoveryStartResponse,
};
use reqwest::{Method, StatusCode};

fn secret(u: &User) -> AccountSecret {
    AccountSecret::from_bytes(&u.keypair.secret_bytes()).unwrap()
}

fn seeded(u: &User) -> AccountSecret {
    let mut s = secret(u);
    s.ensure_seed();
    s
}

fn request(u: &User, s: &AccountSecret, wrapped: Option<String>) -> PublishSuite2KeysRequest {
    let a = AccountSuite2::derive(s).unwrap();
    let id = a.identity();
    let proof = a.binding_proof(&u.id().to_string()).unwrap();
    PublishSuite2KeysRequest {
        wrapped_private_key2: None,
        kem_public: b64(&id.kem.to_bytes()),
        sign_public: b64(&id.sign.to_bytes()),
        proof_ed25519: b64(&proof.ed25519),
        proof_ml_dsa: b64(&proof.ml_dsa),
        wrapped_private_key: wrapped,
    }
}

fn fingerprint(s: &AccountSecret) -> String {
    AccountSuite2::derive(s)
        .unwrap()
        .identity()
        .fingerprint_hex()
}

async fn publish_signing_key(s: &TestServer, u: &User) {
    let signer = AccountSigner::derive(&u.keypair).unwrap();
    s.expect_status(
        Method::PUT,
        "/account/signing-key",
        Some(u.token()),
        Some(&PublishSigningKeyRequest {
            sign_public: b64(&signer.identity().sign_public),
            proof: b64(&signer.binding_proof(&u.id().to_string())),
        }),
        StatusCode::NO_CONTENT,
    )
    .await;
}

async fn put(s: &TestServer, u: &User, req: &PublishSuite2KeysRequest, want: StatusCode) {
    s.expect_status(
        Method::PUT,
        "/account/suite2-keys",
        Some(u.token()),
        Some(req),
        want,
    )
    .await;
}

fn session_keys(resp: AuthResponse) -> labterm_proto::account::AccountKeys {
    match resp {
        AuthResponse::Authenticated(s) => s.keys,
        other => panic!("expected a session, got {other:?}"),
    }
}

#[tokio::test]
async fn publish_needs_signing_key_and_valid_proof_and_is_set_once() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s2pub"), "pw-suite2-123456").await;
    let other = register(s, &unique_email("s2other"), "pw-suite2-654321").await;
    let mine = seeded(&u);
    let req = request(&u, &mine, None);

    // The Ed25519 half of the proof needs a published signing key.
    put(s, &u, &req, StatusCode::CONFLICT).await;
    publish_signing_key(s, &u).await;

    // A proof made for another account, or with a key swapped in, fails.
    put(
        s,
        &u,
        &request(&other, &mine, None),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let mut swapped = req.clone();
    swapped.kem_public = request(&u, &seeded(&u), None).kem_public;
    put(s, &u, &swapped, StatusCode::BAD_REQUEST).await;
    let mut short = req.clone();
    short.proof_ml_dsa = b64(&[0; 10]);
    put(s, &u, &short, StatusCode::BAD_REQUEST).await;

    put(s, &u, &req, StatusCode::NO_CONTENT).await;
    let keys = session_keys(login(s, &u.email, &u.password).await);
    assert_eq!(
        keys.suite2_fingerprint.as_deref(),
        Some(&*fingerprint(&mine))
    );

    // Publishing the same keys again is fine; different ones are refused.
    put(s, &u, &req, StatusCode::NO_CONTENT).await;
    put(s, &u, &request(&u, &seeded(&u), None), StatusCode::CONFLICT).await;
}

#[tokio::test]
async fn upgrade_stores_the_seeded_wrapped_secret_with_the_keys() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s2up"), "pw-suite2-upgrade1").await;
    publish_signing_key(s, &u).await;
    let mine = seeded(&u);
    let kek = SymmetricKey::generate();

    // A wrapped copy without the seed is refused.
    let legacy = secret(&u).wrap(&kek, &Aad::account_private_key()).unwrap();
    put(
        s,
        &u,
        &request(&u, &mine, Some(legacy)),
        StatusCode::BAD_REQUEST,
    )
    .await;

    let wrapped = mine.wrap(&kek, &Aad::account_private_key()).unwrap();
    put(
        s,
        &u,
        &request(&u, &mine, Some(wrapped.clone())),
        StatusCode::NO_CONTENT,
    )
    .await;
    let keys = session_keys(login(s, &u.email, &u.password).await);
    assert_eq!(keys.wrapped_private_key, wrapped);
    assert!(keys.suite2_fingerprint.is_some());
}

async fn new_password(
    s: &TestServer,
    email: &str,
    password: &str,
    recovery_token: &str,
) -> (String, Vec<u8>) {
    let (request, state) = opaque::client_registration_start(password.as_bytes()).unwrap();
    let start: PasswordSetupStartResponse = s
        .json(
            Method::POST,
            "/auth/password/start",
            None,
            Some(&PasswordSetupStartRequest {
                opaque_request_v2: None,
                recovery_token: Some(recovery_token.into()),
                opaque_request: request,
            }),
        )
        .await;
    let out = opaque::client_registration_finish(
        state,
        password.as_bytes(),
        &email.to_lowercase(),
        &start.opaque_response,
    )
    .unwrap();
    (out.upload_b64, out.export_key.to_vec())
}

#[tokio::test]
async fn recovery_reset_may_replace_suite2_keys() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s2rec"), "pw-suite2-recover").await;
    publish_signing_key(s, &u).await;
    let before = seeded(&u);
    put(s, &u, &request(&u, &before, None), StatusCode::NO_CONTENT).await;

    // The recovery copy predates the seed: the client makes a new one.
    let start: RecoveryStartResponse = s
        .json(
            Method::POST,
            "/auth/recovery/start",
            None,
            Some(&RecoveryStartRequest {
                email: u.email.clone(),
                recovery_verifier: u.recovery.verifier_b64().unwrap(),
                turnstile_token: None,
            }),
        )
        .await;
    assert_eq!(
        start.suite2_fingerprint.as_deref(),
        Some(&*fingerprint(&before))
    );
    assert_eq!(start.user_id, u.id());
    let mut restored = AccountSecret::unwrap(
        &u.recovery.kek().unwrap(),
        &Aad::recovery_private_key(),
        &start.recovery_wrapped_private_key,
    )
    .unwrap();
    assert!(restored.seed.is_none());
    restored.ensure_seed();
    let password = "pw-suite2-recovered";
    let (upload, export) = new_password(s, &u.email, password, &start.recovery_token).await;
    let kek = derive_key(&export, Label::AccountKek).unwrap();
    let recovery = labterm_crypto::recovery::RecoveryKey::generate();
    let finish = |suite2| PasswordSetupFinishRequest {
        opaque_upload_v2: None,
        wrapped_private_key2: None,
        recovery_token: Some(start.recovery_token.clone()),
        opaque_upload: upload.clone(),
        wrapped_private_key: restored.wrap(&kek, &Aad::account_private_key()).unwrap(),
        new_recovery: Some(RecoveryRotate {
            recovery_wrapped_private_key: restored
                .wrap(&recovery.kek().unwrap(), &Aad::recovery_private_key())
                .unwrap(),
            recovery_verifier: recovery.verifier_b64().unwrap(),
        }),
        revoke_other_sessions: true,
        device: Some(device("recovered")),
        suite2,
    };

    // A bad proof stops the whole reset.
    let other = register(s, &unique_email("s2rec-o"), "pw-suite2-other12").await;
    s.expect_status(
        Method::POST,
        "/auth/password/finish",
        None,
        Some(&finish(Some(request(&other, &restored, None)))),
        StatusCode::BAD_REQUEST,
    )
    .await;

    let resp: AuthResponse = s
        .json(
            Method::POST,
            "/auth/password/finish",
            None,
            Some(&finish(Some(request(&u, &restored, None)))),
        )
        .await;
    let keys = session_keys(resp);
    assert_eq!(
        keys.suite2_fingerprint.as_deref(),
        Some(&*fingerprint(&restored))
    );
    assert_ne!(fingerprint(&restored), fingerprint(&before));
    let back = AccountSecret::unwrap(&kek, &Aad::account_private_key(), &keys.wrapped_private_key)
        .unwrap();
    assert!(back.seed.is_some());
}

#[tokio::test]
async fn recovery_without_signing_key_skips_suite2() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s2rec0"), "pw-suite2-nosign1").await;
    let start: RecoveryStartResponse = s
        .json(
            Method::POST,
            "/auth/recovery/start",
            None,
            Some(&RecoveryStartRequest {
                email: u.email.clone(),
                recovery_verifier: u.recovery.verifier_b64().unwrap(),
                turnstile_token: None,
            }),
        )
        .await;
    let restored = seeded(&u);
    let (upload, export) =
        new_password(s, &u.email, "pw-suite2-nosign2", &start.recovery_token).await;
    let kek = derive_key(&export, Label::AccountKek).unwrap();
    let resp: AuthResponse = s
        .json(
            Method::POST,
            "/auth/password/finish",
            None,
            Some(&PasswordSetupFinishRequest {
                opaque_upload_v2: None,
                wrapped_private_key2: None,
                recovery_token: Some(start.recovery_token.clone()),
                opaque_upload: upload,
                wrapped_private_key: restored.wrap(&kek, &Aad::account_private_key()).unwrap(),
                new_recovery: None,
                revoke_other_sessions: true,
                device: Some(device("recovered")),
                suite2: Some(request(&u, &restored, None)),
            }),
        )
        .await;
    // Nothing to replace; the client publishes after sign-in.
    assert_eq!(session_keys(resp).suite2_fingerprint, None);
}

#[tokio::test]
async fn authenticated_password_change_cannot_replace_suite2_keys() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s2chg"), "pw-suite2-change1").await;
    publish_signing_key(s, &u).await;
    let req = PasswordSetupFinishRequest {
        opaque_upload_v2: None,
        wrapped_private_key2: None,
        recovery_token: None,
        opaque_upload: String::new(),
        wrapped_private_key: aead::wrap_key(
            &SymmetricKey::generate(),
            &Aad::account_private_key(),
            &SymmetricKey::generate(),
        )
        .unwrap(),
        new_recovery: None,
        revoke_other_sessions: true,
        device: None,
        suite2: Some(request(&u, &seeded(&u), None)),
    };
    s.expect_status(
        Method::POST,
        "/auth/password/finish",
        Some(u.token()),
        Some(&req),
        StatusCode::BAD_REQUEST,
    )
    .await;
}
