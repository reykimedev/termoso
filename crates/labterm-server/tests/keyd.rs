//! `labterm keyd` devices (docs/KEYD.md): a bridge row of kind `keyd` that
//! reads exactly one suite 2 team vault, never writes and never acts as a
//! gateway.

mod common;

use common::*;
use labterm_cli::keyd::KeySource;
use labterm_cli::vault::VaultSource;
use labterm_crypto::keys::{KeyPair, SymmetricKey};
use labterm_crypto::sealed;
use labterm_crypto::suite2::{AccountSecret, KemKeyPair, KemPublicKey};
use labterm_proto::bridge::*;
use labterm_proto::sync::{EntityChange, PullRequest, PullResponse, PushRequest, PushResponse};
use labterm_proto::vault::{CreateVaultRequest, Vault, VaultList, VaultMemberUpsert, VaultRole};
use reqwest::{Method, StatusCode};
use time::OffsetDateTime;
use uuid::Uuid;

fn kem_of(u: &User) -> KemPublicKey {
    let mut me = AccountSecret {
        key_pair: KeyPair::from_secret_bytes(&u.keypair.secret_bytes()).unwrap(),
        seed: None,
    };
    me.ensure_seed();
    me.seed.as_ref().unwrap().kem().unwrap().public()
}

/// A suite 2 team vault managed by `owner`, with its key.
async fn suite2_vault(s: &TestServer, owner: &User) -> (Uuid, SymmetricKey) {
    let team: serde_json::Value = s
        .json(
            Method::POST,
            "/teams",
            Some(owner.token()),
            Some(&serde_json::json!({ "name": "Automation" })),
        )
        .await;
    let team_id: Uuid = team["id"].as_str().unwrap().parse().unwrap();
    let key = SymmetricKey::generate();
    let id = Uuid::new_v4();
    let vault: Vault = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                id: Some(id),
                name: "automation".into(),
                members: vec![VaultMemberUpsert {
                    user_id: owner.id(),
                    role: VaultRole::Manager,
                    sealed_key: sealed::seal_vault_key_v2(&kem_of(owner), &id.to_string(), &key)
                        .unwrap(),
                }],
            }),
        )
        .await;
    assert_eq!(vault.suite, 2);
    (id, key)
}

fn request(public_key: String, vaults: Vec<BridgeVaultKey>) -> CreateBridgeRequest {
    CreateBridgeRequest {
        kind: BridgeKind::Keyd,
        name: "auto-01".into(),
        public_key,
        kem_public_key: None,
        vaults,
    }
}

#[tokio::test]
async fn keyd_reads_one_suite2_vault_and_nothing_else() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("keyd-owner"), "pw-owner-1234567").await;
    let (vault_id, key) = suite2_vault(s, &owner).await;
    let device = KemKeyPair::generate();
    let public_key = labterm_crypto::encoding::b64(&device.public().to_bytes());
    let sealed_key =
        sealed::seal_vault_key_v2(&device.public(), &vault_id.to_string(), &key).unwrap();

    let created: CreateBridgeResponse = s
        .json(
            Method::POST,
            "/account/bridges",
            Some(owner.token()),
            Some(&request(
                public_key.clone(),
                vec![BridgeVaultKey {
                    vault_id,
                    sealed_key,
                }],
            )),
        )
        .await;
    assert_eq!(created.bridge.kind, BridgeKind::Keyd);
    assert_eq!(created.bridge.public_key, public_key);
    let token = created.token.as_str();

    // It learns its vault and can open the key with its own ML-KEM key.
    let me: BridgeSelf = s
        .json::<(), _>(Method::GET, "/bridge/me", Some(token), None)
        .await;
    assert_eq!(me.kind, BridgeKind::Keyd);
    let [v] = me.vaults.as_slice() else {
        panic!("one vault")
    };
    let opened = sealed::open_vault_key_v2_with(
        &device,
        &vault_id.to_string(),
        v.sealed_key.as_deref().unwrap(),
    )
    .unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());

    // Pull works; push and everything else are refused.
    let _: PullResponse = s
        .json(
            Method::POST,
            "/sync/pull",
            Some(token),
            Some(&PullRequest {
                protocol: labterm_proto::sync::SYNC_PROTOCOL,
                cursors: cursors(&[(vault_id, 0)]),
                limit: None,
            }),
        )
        .await;
    s.expect_status(
        Method::POST,
        "/sync/push",
        Some(token),
        Some(&PushRequest {
            changes: vec![],
            deletes: vec![],
            protocol: labterm_proto::sync::SYNC_PROTOCOL,
        }),
        StatusCode::FORBIDDEN,
    )
    .await;
    s.expect_status::<()>(
        Method::GET,
        "/vaults",
        Some(token),
        None,
        StatusCode::FORBIDDEN,
    )
    .await;

    // The vault set is fixed: a new key means a new enrolment.
    s.expect_status(
        Method::PUT,
        &format!("/account/bridges/{}/vaults", created.bridge.id),
        Some(owner.token()),
        Some(&Vec::<BridgeVaultKey>::new()),
        StatusCode::CONFLICT,
    )
    .await;

    // Revoking kills the token.
    s.expect_status::<()>(
        Method::DELETE,
        &format!("/account/bridges/{}", created.bridge.id),
        Some(owner.token()),
        None,
        StatusCode::NO_CONTENT,
    )
    .await;
    s.expect_status::<()>(
        Method::GET,
        "/bridge/me",
        Some(token),
        None,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

#[tokio::test]
async fn keyd_refuses_anything_but_one_suite2_team_vault() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("keyd-rules"), "pw-owner-1234567").await;
    let (vault_id, key) = suite2_vault(s, &owner).await;
    let device = KemKeyPair::generate();
    let public_key = labterm_crypto::encoding::b64(&device.public().to_bytes());
    let good = BridgeVaultKey {
        vault_id,
        sealed_key: sealed::seal_vault_key_v2(&device.public(), &vault_id.to_string(), &key)
            .unwrap(),
    };
    let bad = |req: CreateBridgeRequest| {
        let token = owner.token();
        async move {
            s.expect_status(
                Method::POST,
                "/account/bridges",
                Some(token),
                Some(&req),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
    };

    // An X25519 key is not a keyd key.
    let x = KeyPair::generate();
    bad(request(x.public_b64(), vec![good.clone()])).await;
    // No vault, or two.
    bad(request(public_key.clone(), vec![])).await;
    bad(request(
        public_key.clone(),
        vec![good.clone(), good.clone()],
    ))
    .await;
    // A suite 1 sealed key.
    bad(request(
        public_key.clone(),
        vec![BridgeVaultKey {
            vault_id,
            sealed_key: sealed::seal_vault_key(x.public(), &key).unwrap(),
        }],
    ))
    .await;
    // The personal vault (suite 1, not a team vault).
    let vaults: VaultList = s
        .json::<(), _>(Method::GET, "/vaults", Some(owner.token()), None)
        .await;
    let personal = vaults.vaults.iter().find(|v| v.id != vault_id).unwrap().id;
    bad(request(
        public_key.clone(),
        vec![BridgeVaultKey {
            vault_id: personal,
            sealed_key: sealed::seal_vault_key_v2(&device.public(), &personal.to_string(), &key)
                .unwrap(),
        }],
    ))
    .await;

    // Someone who isn't in the vault doesn't even learn it exists.
    let other = register(s, &unique_email("keyd-other"), "pw-other-1234567").await;
    s.expect_status(
        Method::POST,
        "/account/bridges",
        Some(other.token()),
        Some(&request(public_key, vec![good])),
        StatusCode::NOT_FOUND,
    )
    .await;
}

/// The keyd side end to end: enrol from what the cabinet would write, pull
/// the vault, serve its key and pins; refuse a key the cabinet didn't commit
/// to.
#[tokio::test]
async fn keyd_serves_the_vault_keys_and_pins_it_was_enrolled_for() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("keyd-e2e"), "pw-owner-1234567").await;
    let (vault_id, key) = suite2_vault(s, &owner).await;

    // The owner puts an automation key and a host pin into the vault.
    let user_key = russh::keys::PrivateKey::random(
        &mut rand::rng(),
        russh::keys::Algorithm::Ecdsa {
            curve: russh::keys::EcdsaCurve::NistP384,
        },
    )
    .unwrap();
    let host_key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let host_line = host_key.public_key().to_openssh().unwrap();
    let (host_type, host_b64) = host_line.split_once(' ').unwrap();
    let pem = user_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let item = |kind: &str, json: serde_json::Value| {
        let id = Uuid::new_v4();
        EntityChange {
            secret_rotated_at: None,
            id,
            kind: kind.into(),
            vault_id,
            base_version: None,
            key_version: 1,
            data: owner.encrypt_entity(&key, kind, id, &json.to_string()),
            updated_at: OffsetDateTime::now_utc(),
        }
    };
    let pushed: PushResponse = s
        .json(
            Method::POST,
            "/sync/push",
            Some(owner.token()),
            Some(&PushRequest {
                protocol: labterm_proto::sync::SYNC_PROTOCOL,
                changes: vec![
                    item(
                        "ssh_key",
                        serde_json::json!({ "label": "automation-ecdsa-p384", "private_key": pem, "key_type": "ecdsa" }),
                    ),
                    item(
                        "known_host",
                        serde_json::json!({ "hostname": "db.example.com", "key_type": host_type, "public_key": host_b64 }),
                    ),
                    item(
                        "secret",
                        serde_json::json!({ "name": "gitsync-token", "value": "example-token", "expires_on": "2099-01-31" }),
                    ),
                ],
                deletes: vec![],
            }),
        )
        .await;
    assert_eq!(pushed.results.len(), 3);

    // What the cabinet does: device key, sealed key, commitment.
    let device = KemKeyPair::generate();
    let created: CreateBridgeResponse = s
        .json(
            Method::POST,
            "/account/bridges",
            Some(owner.token()),
            Some(&request(
                labterm_crypto::encoding::b64(&device.public().to_bytes()),
                vec![BridgeVaultKey {
                    vault_id,
                    sealed_key: sealed::seal_vault_key_v2(
                        &device.public(),
                        &vault_id.to_string(),
                        &key,
                    )
                    .unwrap(),
                }],
            )),
        )
        .await;
    let enrolment = |commitment: String| KeydEnrolment {
        version: KEYD_ENROLMENT_VERSION,
        server: format!("http://{}", s.addr),
        keyd_id: created.bridge.id,
        token: created.token.clone(),
        kem_seed: labterm_crypto::encoding::b64(device.seed()),
        vault_id,
        key_version: 1,
        key_commitment: commitment,
    };
    let good = sealed::vault_key_commitment(&vault_id.to_string(), 1, &key);
    // The file round-trips through the same checks `labterm keyd enrol` runs.
    let parsed = labterm_cli::enrol::parse(&serde_json::to_vec(&enrolment(good)).unwrap()).unwrap();

    let loaded = VaultSource::new(parsed).unwrap().load().await.unwrap();
    assert_eq!(loaded.keys.len(), 1);
    assert_eq!(loaded.keys[0].label, "automation-ecdsa-p384");
    assert_eq!(loaded.keys[0].public(), user_key.public_key());
    assert_eq!(loaded.pins.len(), 1);
    assert_eq!(loaded.pins[0].key_data(), host_key.public_key().key_data());
    assert_eq!(loaded.secrets.len(), 1);
    assert_eq!(loaded.secrets[0].name, "gitsync-token");
    assert_eq!(
        loaded.secrets[0]
            .expires_on
            .map(|d| d.to_string())
            .as_deref(),
        Some("2099-01-31")
    );

    // A commitment to another key: keyd refuses what the server hands it.
    let wrong = sealed::vault_key_commitment(&vault_id.to_string(), 1, &SymmetricKey::generate());
    let err = VaultSource::new(enrolment(wrong))
        .unwrap()
        .load()
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
}
