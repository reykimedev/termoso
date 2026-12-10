//! OPAQUE suite 2 (P-384) next to suite 1 (decision 0003, #391): the server
//! keeps both records, answers in suite 2 when the account has one and the
//! client asks for it, and never lets the two wrapped copies of the account
//! secret drift apart.

mod common;

use common::*;
use labterm_crypto::aead::{self, Aad, ENVELOPE_V1};
use labterm_crypto::encoding::b64;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::{opaque, opaque2, suite2};
use labterm_proto::account::{
    AccountKeys, OpaqueSuite2FinishRequest, OpaqueSuite2StartRequest, OpaqueSuite2StartResponse,
    PublishSuite2KeysRequest,
};
use labterm_proto::admin::AdminStats;
use labterm_proto::auth::{
    AuthResponse, LoginFinishRequest, LoginStartRequest, LoginStartResponse,
    PasswordSetupFinishRequest, PasswordSetupStartRequest, PasswordSetupStartResponse,
    ReauthFinishRequest, ReauthStartRequest, ReauthStartResponse,
};
use labterm_proto::error::codes;
use reqwest::{Method, StatusCode};

#[derive(serde::Deserialize)]
struct AccountResponse {
    keys: AccountKeys,
}

async fn account_keys(s: &TestServer, token: &str) -> AccountKeys {
    let a: AccountResponse = s.json(Method::GET, "/account", Some(token), NOBODY).await;
    a.keys
}

/// The account secret wrapped under the suite 2 KEK of `export_key`.
fn wrap2(u: &User, export_key: &[u8]) -> String {
    let kek = opaque2::account_kek(export_key).expect("kek");
    b64(
        &suite2::encrypt(&kek, &Aad::account_private_key(), &u.keypair.secret_bytes())
            .expect("wrap"),
    )
}

/// Move `u` to suite 2 with its current password. Returns the wrapped copy.
async fn move_to_suite2(s: &TestServer, u: &User) -> String {
    let keys = account_keys(s, u.token()).await;
    let (req, st) = opaque2::client_registration_start(u.password.as_bytes()).expect("start");
    let start: OpaqueSuite2StartResponse = s
        .json(
            Method::POST,
            "/account/opaque-suite2/start",
            Some(u.token()),
            Some(&OpaqueSuite2StartRequest {
                opaque_request: req,
            }),
        )
        .await;
    let out = opaque2::client_registration_finish(
        st,
        u.password.as_bytes(),
        &u.email.to_lowercase(),
        &start.opaque_response,
    )
    .expect("finish");
    let wrapped2 = wrap2(u, &out.export_key);
    s.expect_status(
        Method::POST,
        "/account/opaque-suite2/finish",
        Some(u.token()),
        Some(&OpaqueSuite2FinishRequest {
            opaque_upload: out.upload_b64,
            wrapped_private_key2: wrapped2.clone(),
            wrapped_private_key: keys.wrapped_private_key,
        }),
        StatusCode::NO_CONTENT,
    )
    .await;
    wrapped2
}

/// What a suite-2-aware client does: offer both suites, finish in the one the
/// server picked. Returns the suite and the session.
async fn login_both(
    s: &TestServer,
    email: &str,
    password: &str,
) -> (u8, Result<AuthResponse, StatusCode>) {
    let (req1, st1) = opaque::client_login_start(password.as_bytes()).expect("start");
    let (req2, st2) = opaque2::client_login_start(password.as_bytes()).expect("start");
    let start: LoginStartResponse = s
        .json(
            Method::POST,
            "/auth/login/start",
            None,
            Some(&LoginStartRequest {
                email: email.into(),
                opaque_request: req1,
                opaque_request_v2: Some(req2),
                device: device("suite 2 client"),
                sso_session: None,
                turnstile_token: None,
            }),
        )
        .await;
    let suite = start.opaque_suite.unwrap_or(1);
    let id = email.to_lowercase();
    let fin = match suite {
        2 => opaque2::client_login_finish(st2, password.as_bytes(), &id, &start.opaque_response)
            .map(|f| (f.finalization_b64, f.export_key.to_vec())),
        _ => opaque::client_login_finish(st1, password.as_bytes(), &id, &start.opaque_response)
            .map(|f| (f.finalization_b64, f.export_key.to_vec())),
    };
    let finalization = fin.map(|f| f.0).unwrap_or_else(|_| "AAAA".into());
    let resp = s
        .call(
            Method::POST,
            "/auth/login/finish",
            None,
            Some(&LoginFinishRequest {
                login_id: start.login_id,
                opaque_finalization: finalization,
            }),
        )
        .await;
    let status = resp.status();
    if !status.is_success() {
        return (suite, Err(status));
    }
    let resp: AuthResponse = resp.json().await.expect("json");
    (suite, Ok(approve_device(s, email, resp).await))
}

fn authenticated(r: Result<AuthResponse, StatusCode>) -> String {
    match r {
        Ok(AuthResponse::Authenticated(sess)) => sess.token,
        other => panic!("expected a session, got {other:?}"),
    }
}

#[tokio::test]
async fn suite1_and_suite2_clients_sign_in_before_and_after_the_move() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-move");
    let u = register(s, &email, "correct horse battery").await;

    // Before the move: a suite 2 client is answered in suite 1.
    let (suite, r) = login_both(s, &email, &u.password).await;
    assert_eq!(suite, 1);
    authenticated(r);
    assert_eq!(account_keys(s, u.token()).await.wrapped_private_key2, None);

    let wrapped2 = move_to_suite2(s, &u).await;

    // Old client (suite 1 only) still signs in.
    let r = login(s, &email, &u.password).await;
    assert!(matches!(r, AuthResponse::Authenticated(_)), "{r:?}");

    // New client is answered in suite 2 and gets both copies.
    let (suite, r) = login_both(s, &email, &u.password).await;
    assert_eq!(suite, 2);
    let token = authenticated(r);
    let keys = account_keys(s, &token).await;
    assert_eq!(
        keys.wrapped_private_key2.as_deref(),
        Some(wrapped2.as_str())
    );

    // Wrong password in suite 2 fails like in suite 1.
    let (suite, r) = login_both(s, &email, "wrong password").await;
    assert_eq!(suite, 2);
    assert_eq!(r.unwrap_err(), StatusCode::UNAUTHORIZED);

    let stats: AdminStats = s
        .json(
            Method::GET,
            "/admin/stats",
            Some(&admin_token(s).await),
            NOBODY,
        )
        .await;
    assert!(stats.password_suite1_only >= 0);
}

#[tokio::test]
async fn fake_suite_for_an_unknown_email_stays_the_same() {
    let Some(s) = server().await else { return };
    let mut seen = std::collections::HashSet::new();
    for i in 0..12 {
        let email = format!("nobody-{i}-fixed@example.com");
        let first = login_both(s, &email, "pw").await;
        let again = login_both(s, &email, "pw").await;
        assert_eq!(first.0, again.0, "{email}");
        assert_eq!(first.1.unwrap_err(), StatusCode::UNAUTHORIZED);
        seen.insert(first.0);
    }
    // Both answers occur, so neither one means "has an account".
    assert_eq!(seen.len(), 2, "{seen:?}");
}

#[tokio::test]
async fn moving_needs_a_session_and_a_fresh_step_up() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-stepup");
    let u = register(s, &email, "pw-stepup-1").await;
    let (req, _) = opaque2::client_registration_start(b"pw-stepup-1").expect("start");
    let body = OpaqueSuite2StartRequest {
        opaque_request: req,
    };
    s.expect_status(
        Method::POST,
        "/account/opaque-suite2/start",
        None,
        Some(&body),
        StatusCode::UNAUTHORIZED,
    )
    .await;
    s.age_step_up(u.token()).await;
    let v: serde_json::Value = s
        .expect_status(
            Method::POST,
            "/account/opaque-suite2/start",
            Some(u.token()),
            Some(&body),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(v["code"], codes::REAUTH_REQUIRED, "{v}");
    let fin = OpaqueSuite2FinishRequest {
        opaque_upload: "AAAA".into(),
        wrapped_private_key2: "AAAA".into(),
        wrapped_private_key: "AAAA".into(),
    };
    let v: serde_json::Value = s
        .expect_status(
            Method::POST,
            "/account/opaque-suite2/finish",
            Some(u.token()),
            Some(&fin),
            StatusCode::FORBIDDEN,
        )
        .await;
    assert_eq!(v["code"], codes::REAUTH_REQUIRED, "{v}");
}

#[tokio::test]
async fn step_up_answers_in_suite2_after_the_move() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-reauth");
    let u = register(s, &email, "pw-reauth-2").await;
    move_to_suite2(s, &u).await;
    s.age_step_up(u.token()).await;

    let (req1, _) = opaque::client_login_start(u.password.as_bytes()).expect("start");
    let (req2, st2) = opaque2::client_login_start(u.password.as_bytes()).expect("start");
    let start: ReauthStartResponse = s
        .json(
            Method::POST,
            "/auth/reauth/start",
            Some(u.token()),
            Some(&ReauthStartRequest {
                opaque_request: Some(req1),
                opaque_request_v2: Some(req2),
            }),
        )
        .await;
    assert_eq!(start.opaque_suite, Some(2));
    let fin = opaque2::client_login_finish(
        st2,
        u.password.as_bytes(),
        &email.to_lowercase(),
        start.opaque_response.as_deref().expect("response"),
    )
    .expect("finish");
    let r: AuthResponse = s
        .json(
            Method::POST,
            "/auth/reauth/finish",
            Some(u.token()),
            Some(&ReauthFinishRequest {
                reauth_id: start.reauth_id,
                opaque_finalization: Some(fin.finalization_b64),
                code: None,
            }),
        )
        .await;
    assert!(matches!(r, AuthResponse::Reauthenticated { .. }), "{r:?}");
}

/// A v1 envelope of the right size for an account secret with its seed.
fn seeded_wrap_shape() -> String {
    let mut b = vec![0u8; 105];
    b[0] = ENVELOPE_V1;
    b64(&b)
}

/// A v2 envelope of the right size for the suite 2 copy with its seed.
fn seeded_wrap2_shape() -> String {
    let mut b = vec![0u8; 113];
    b[0] = suite2::ENVELOPE_V2;
    b64(&b)
}

fn keys_request(wrapped: Option<String>, wrapped2: Option<String>) -> PublishSuite2KeysRequest {
    PublishSuite2KeysRequest {
        kem_public: "AAAA".into(),
        sign_public: "AAAA".into(),
        proof_ed25519: "AAAA".into(),
        proof_ml_dsa: "AAAA".into(),
        wrapped_private_key: wrapped,
        wrapped_private_key2: wrapped2,
    }
}

#[tokio::test]
async fn one_copy_wrapped_key_updates_are_refused() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-copies");
    let u = register(s, &email, "pw-copies-3").await;

    // No suite 2 record yet: a suite 2 copy has nothing to belong to.
    s.expect_status(
        Method::PUT,
        "/account/suite2-keys",
        Some(u.token()),
        Some(&keys_request(None, Some(seeded_wrap2_shape()))),
        StatusCode::BAD_REQUEST,
    )
    .await;

    move_to_suite2(s, &u).await;
    // The suite 2 copy is never a suite 1 (XChaCha20-Poly1305) envelope.
    s.expect_status(
        Method::PUT,
        "/account/suite2-keys",
        Some(u.token()),
        Some(&keys_request(
            Some(seeded_wrap_shape()),
            Some(seeded_wrap_shape()),
        )),
        StatusCode::BAD_REQUEST,
    )
    .await;
    for req in [
        keys_request(Some(seeded_wrap_shape()), None),
        keys_request(None, Some(seeded_wrap2_shape())),
    ] {
        s.expect_status(
            Method::PUT,
            "/account/suite2-keys",
            Some(u.token()),
            Some(&req),
            StatusCode::CONFLICT,
        )
        .await;
    }
    // Both copies together get past the rule (and then fail on the fake keys).
    let resp = s
        .call(
            Method::PUT,
            "/account/suite2-keys",
            Some(u.token()),
            Some(&keys_request(
                Some(seeded_wrap_shape()),
                Some(seeded_wrap2_shape()),
            )),
        )
        .await;
    assert!(!resp.status().is_success());
    let text = resp.text().await.expect("body");
    assert!(!text.contains("together"), "{text}");

    // A suite 2 move against a stale suite 1 copy is refused.
    let (req, st) = opaque2::client_registration_start(u.password.as_bytes()).expect("start");
    let start: OpaqueSuite2StartResponse = s
        .json(
            Method::POST,
            "/account/opaque-suite2/start",
            Some(u.token()),
            Some(&OpaqueSuite2StartRequest {
                opaque_request: req,
            }),
        )
        .await;
    let out = opaque2::client_registration_finish(
        st,
        u.password.as_bytes(),
        &email.to_lowercase(),
        &start.opaque_response,
    )
    .expect("finish");
    s.expect_status(
        Method::POST,
        "/account/opaque-suite2/finish",
        Some(u.token()),
        Some(&OpaqueSuite2FinishRequest {
            opaque_upload: out.upload_b64,
            wrapped_private_key2: wrap2(&u, &out.export_key),
            wrapped_private_key: seeded_wrap_shape(),
        }),
        StatusCode::CONFLICT,
    )
    .await;
}

/// Change the password with a suite 1 only client or a client that sends both.
async fn change_password(s: &TestServer, u: &User, new_password: &str, both: bool) -> String {
    let (req1, st1) = opaque::client_registration_start(new_password.as_bytes()).expect("start");
    let (req2, st2) = opaque2::client_registration_start(new_password.as_bytes()).expect("start");
    let start: PasswordSetupStartResponse = s
        .json(
            Method::POST,
            "/auth/password/start",
            Some(u.token()),
            Some(&PasswordSetupStartRequest {
                recovery_token: None,
                opaque_request: req1,
                opaque_request_v2: both.then_some(req2),
            }),
        )
        .await;
    assert_eq!(start.opaque_response_v2.is_some(), both);
    let id = u.email.to_lowercase();
    let out1 = opaque::client_registration_finish(
        st1,
        new_password.as_bytes(),
        &id,
        &start.opaque_response,
    )
    .expect("finish");
    let kek1 =
        labterm_crypto::kdf::derive_key(&out1.export_key, labterm_crypto::kdf::Label::AccountKek)
            .expect("kek");
    let secret = SymmetricKey::from_bytes(u.keypair.secret_bytes());
    let wrapped1 = aead::wrap_key(&kek1, &Aad::account_private_key(), &secret).expect("wrap");
    let (upload2, wrapped2) = match &start.opaque_response_v2 {
        Some(r) => {
            let out2 = opaque2::client_registration_finish(st2, new_password.as_bytes(), &id, r)
                .expect("finish");
            (
                Some(out2.upload_b64.clone()),
                Some(wrap2(u, &out2.export_key)),
            )
        }
        None => (None, None),
    };
    let r: AuthResponse = s
        .json(
            Method::POST,
            "/auth/password/finish",
            Some(u.token()),
            Some(&PasswordSetupFinishRequest {
                recovery_token: None,
                opaque_upload: out1.upload_b64,
                wrapped_private_key: wrapped1,
                opaque_upload_v2: upload2,
                wrapped_private_key2: wrapped2,
                new_recovery: None,
                revoke_other_sessions: true,
                device: None,
                suite2: None,
            }),
        )
        .await;
    let AuthResponse::Authenticated(sess) = r else {
        panic!("expected a session, got {r:?}");
    };
    sess.token
}

#[tokio::test]
async fn a_password_change_without_suite2_drops_the_old_suite2_record() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-change");
    let mut u = register(s, &email, "pw-old-4").await;
    move_to_suite2(s, &u).await;

    // An old client changes the password: the suite 2 record of the old
    // password must not keep working.
    let token = change_password(s, &u, "pw-new-4", false).await;
    u.session.token = token;
    u.password = "pw-new-4".into();
    let (suite, r) = login_both(s, &email, "pw-old-4").await;
    assert_eq!(suite, 1);
    assert_eq!(r.unwrap_err(), StatusCode::UNAUTHORIZED);
    let (suite, r) = login_both(s, &email, "pw-new-4").await;
    assert_eq!(suite, 1);
    authenticated(r);
    assert_eq!(account_keys(s, u.token()).await.wrapped_private_key2, None);

    // A new client writes both suites at once.
    let token = change_password(s, &u, "pw-newer-4", true).await;
    u.session.token = token;
    let (suite, r) = login_both(s, &email, "pw-newer-4").await;
    assert_eq!(suite, 2);
    authenticated(r);
    assert!(
        account_keys(s, u.token())
            .await
            .wrapped_private_key2
            .is_some()
    );
    let r = login(s, &email, "pw-newer-4").await;
    assert!(matches!(r, AuthResponse::Authenticated(_)), "{r:?}");
}

#[tokio::test]
async fn a_suite2_upload_needs_its_wrapped_copy() {
    let Some(s) = server().await else { return };
    let email = unique_email("opaque2-pair");
    let u = register(s, &email, "pw-pair-5").await;
    let (req1, st1) = opaque::client_registration_start(b"pw-pair-new").expect("start");
    let (req2, st2) = opaque2::client_registration_start(b"pw-pair-new").expect("start");
    let start: PasswordSetupStartResponse = s
        .json(
            Method::POST,
            "/auth/password/start",
            Some(u.token()),
            Some(&PasswordSetupStartRequest {
                recovery_token: None,
                opaque_request: req1,
                opaque_request_v2: Some(req2),
            }),
        )
        .await;
    let id = email.to_lowercase();
    let out1 = opaque::client_registration_finish(st1, b"pw-pair-new", &id, &start.opaque_response)
        .expect("finish");
    let out2 = opaque2::client_registration_finish(
        st2,
        b"pw-pair-new",
        &id,
        start.opaque_response_v2.as_deref().expect("v2"),
    )
    .expect("finish");
    s.expect_status(
        Method::POST,
        "/auth/password/finish",
        Some(u.token()),
        Some(&PasswordSetupFinishRequest {
            recovery_token: None,
            opaque_upload: out1.upload_b64,
            wrapped_private_key: seeded_wrap_shape(),
            opaque_upload_v2: Some(out2.upload_b64),
            wrapped_private_key2: None,
            new_recovery: None,
            revoke_other_sessions: true,
            device: None,
            suite2: None,
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;
}
