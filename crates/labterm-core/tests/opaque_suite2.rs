//! OPAQUE suite 2 (P-384) from the client core against the real server
//! (decision 0003, #391): new accounts register both suites, existing ones
//! move after a suite 1 sign-in, and later sign-ins and step-ups use suite 2.

mod common;

use common::{login, register, unique_email};
use labterm_core::account::{ReauthFlow, ReauthStep};
use labterm_crypto::aead::{self, Aad};
use labterm_crypto::kdf::{Label, derive_key};
use labterm_crypto::keys::{KeyPair, SymmetricKey};
use labterm_crypto::recovery::RecoveryKey;
use labterm_crypto::sealed;
use labterm_crypto::suite2::AccountSecret;
use labterm_crypto::{opaque, opaque2};
use labterm_proto::auth::{
    AccountKeysUpload, LoginStartRequest, RegisterFinishRequest, RegisterStartRequest,
};

const PASSWORD: &str = "correct horse battery staple 43";

/// The suite the server answers a sign-in in when the client offers both.
async fn offered_suite(s: &common::TestServer, email: &str) -> u8 {
    let api = s.api();
    let store = s.store();
    let (request, _) = opaque::client_login_start(PASSWORD.as_bytes()).unwrap();
    let (request_v2, _) = opaque2::client_login_start(PASSWORD.as_bytes()).unwrap();
    api.login_start(&LoginStartRequest {
        email: email.into(),
        opaque_request: request,
        opaque_request_v2: Some(request_v2),
        device: common::device("probe", &store),
        sso_session: None,
        turnstile_token: None,
    })
    .await
    .unwrap()
    .opaque_suite
    .unwrap_or(1)
}

/// An account the way clients made them before suite 2: suite 1 only, a
/// 32-byte secret without the suite 2 seed. Returns the suite 1 KEK.
async fn register_old(s: &common::TestServer, email: &str) -> (KeyPair, SymmetricKey) {
    let api = s.api();
    let (request, state) = opaque::client_registration_start(PASSWORD.as_bytes()).unwrap();
    let start = api
        .register_start(&RegisterStartRequest {
            email: email.into(),
            opaque_request: request,
            opaque_request_v2: None,
            turnstile_token: None,
        })
        .await
        .unwrap();
    assert!(start.opaque_response_v2.is_none());
    let out = opaque::client_registration_finish(
        state,
        PASSWORD.as_bytes(),
        email,
        &start.opaque_response,
    )
    .unwrap();
    let kek = derive_key(&out.export_key, Label::AccountKek).unwrap();
    let pair = KeyPair::generate();
    let secret = SymmetricKey::from_bytes(pair.secret_bytes());
    let recovery = RecoveryKey::generate();
    let store = s.store();
    api.register_finish(&RegisterFinishRequest {
        email: email.into(),
        opaque_upload: out.upload_b64,
        opaque_upload_v2: None,
        display_name: None,
        device: common::device("old client", &store),
        keys: AccountKeysUpload {
            public_key: pair.public_b64(),
            wrapped_private_key: aead::wrap_key(&kek, &Aad::account_private_key(), &secret)
                .unwrap(),
            wrapped_private_key2: None,
            recovery_wrapped_private_key: aead::wrap_key(
                &recovery.kek().unwrap(),
                &Aad::recovery_private_key(),
                &secret,
            )
            .unwrap(),
            recovery_verifier: recovery.verifier_b64().unwrap(),
            personal_vault_sealed_key: sealed::seal_vault_key_self(
                &pair,
                &SymmetricKey::generate(),
            )
            .unwrap(),
            personal_vault_id: None,
        },
        invite_token: None,
        sso_session: None,
    })
    .await
    .unwrap();
    (pair, kek)
}

#[tokio::test]
async fn new_accounts_register_both_suites() {
    let s = server_or_skip!();
    let email = unique_email("o2new");
    let (first, _) = register(s, &email, PASSWORD).await;
    let keys = first.api.account().await.unwrap().keys;
    assert!(keys.wrapped_private_key2.is_some());
    assert_v2_envelope(keys.wrapped_private_key2.as_deref());
    assert_eq!(offered_suite(s, &email).await, 2);

    // A suite 2 sign-in opens the same secret, seed included.
    let again = login(s, &email, PASSWORD).await;
    let a = first.store.account_secrets().unwrap();
    let b = again.store.account_secrets().unwrap();
    assert_eq!(a.private_key.public_bytes(), b.private_key.public_bytes());
    assert_eq!(
        a.suite2_seed.unwrap().as_bytes(),
        b.suite2_seed.unwrap().as_bytes()
    );
}

#[tokio::test]
async fn existing_accounts_move_after_a_suite1_sign_in() {
    let s = server_or_skip!();
    let email = unique_email("o2old");
    let (pair, kek) = register_old(s, &email).await;
    assert_eq!(offered_suite(s, &email).await, 1);

    // The first sign-in is suite 1: it adds the seed, then moves the account.
    let d = login(s, &email, PASSWORD).await;
    let keys = d.api.account().await.unwrap().keys;
    assert!(keys.wrapped_private_key2.is_some(), "account was not moved");
    assert_v2_envelope(keys.wrapped_private_key2.as_deref());
    assert!(keys.suite2_fingerprint.is_some());
    assert_eq!(offered_suite(s, &email).await, 2);

    // The suite 1 copy still opens, with the seed the device stored.
    let copy1 = AccountSecret::unwrap(&kek, &Aad::account_private_key(), &keys.wrapped_private_key)
        .unwrap();
    let local = d.store.account_secrets().unwrap();
    assert_eq!(copy1.key_pair.public_bytes(), pair.public_bytes());
    let seed = local.suite2_seed.unwrap();
    assert_eq!(copy1.seed.as_ref().unwrap().as_bytes(), seed.as_bytes());

    // The next sign-in runs in suite 2 and opens the same secret from the
    // suite 2 copy; nothing is re-wrapped.
    let again = login(s, &email, PASSWORD).await;
    let b = again.store.account_secrets().unwrap();
    assert_eq!(b.private_key.public_bytes(), pair.public_bytes());
    assert_eq!(b.suite2_seed.unwrap().as_bytes(), seed.as_bytes());
    let after = again.api.account().await.unwrap().keys;
    assert_eq!(after.wrapped_private_key, keys.wrapped_private_key);
    assert_eq!(after.wrapped_private_key2, keys.wrapped_private_key2);

    // Step-up uses suite 2 too.
    let (_, step) = ReauthFlow::start(again.api.clone(), &email, PASSWORD)
        .await
        .unwrap();
    assert!(matches!(step, ReauthStep::Done { .. }), "{step:?}");
    let wrong = ReauthFlow::start(again.api.clone(), &email, "wrong password").await;
    assert!(wrong.is_err());
}

/// The suite 2 copy is an AES-256-GCM (v2) envelope, never the suite 1 cipher.
fn assert_v2_envelope(wrapped: Option<&str>) {
    let bytes = labterm_crypto::encoding::unb64(wrapped.expect("copy 2")).expect("base64");
    assert_eq!(bytes.first(), Some(&labterm_crypto::suite2::ENVELOPE_V2));
}
