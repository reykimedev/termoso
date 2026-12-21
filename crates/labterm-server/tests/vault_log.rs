//! Signed membership logs of team vaults (docs/decisions/0004-team-vault-key-log.md):
//! adopt, append, rotate, and what the server refuses.

mod common;

use common::*;
use labterm_crypto::encoding::b64;
use labterm_crypto::grant::{KeyScope, seal_scoped_key};
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::memberlog::{LogBody, LogEntry, LogState, Mode};
use labterm_crypto::sealed;
use labterm_crypto::signing::AccountSigner;
use labterm_proto::account::PublishSigningKeyRequest;
use labterm_proto::collection::{KeyGrant, MyCollectionKeys};
use labterm_proto::vault::{
    CreateVaultRequest, RotateVaultKeyRequest, RotateVaultKeyResponse, SealedKeyFor, Vault,
    VaultList, VaultMemberUpsert, VaultRole,
};
use labterm_proto::vault_log::*;
use reqwest::{Method, StatusCode};
use uuid::Uuid;

macro_rules! server {
    () => {
        match server().await {
            Some(s) => s,
            None => return,
        }
    };
}

fn signer(u: &User) -> AccountSigner {
    AccountSigner::derive(&u.keypair).unwrap()
}

fn json(e: &LogEntry) -> serde_json::Value {
    serde_json::to_value(e).unwrap()
}

async fn publish(s: &TestServer, u: &User) {
    let signer = signer(u);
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

async fn join_team(s: &TestServer, owner: &User, team_id: Uuid, u: &User) {
    let invite: serde_json::Value = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/invites"),
            Some(owner.token()),
            Some(&serde_json::json!({ "email": u.email, "role": "member", "vault_ids": [] })),
        )
        .await;
    let token = invite["url"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let _: serde_json::Value = s
        .json(
            Method::POST,
            &format!("/invites/{token}/accept"),
            Some(u.token()),
            NOBODY,
        )
        .await;
}

struct Setup {
    owner: User,
    bob: User,
    vault: Vault,
    key: SymmetricKey,
}

/// A suite 1 team vault with owner (manager) and bob (editor), both with
/// published signing keys.
async fn setup(s: &TestServer) -> Setup {
    let owner = register(s, &unique_email("vlog-owner"), "pw-owner-1234567").await;
    let bob = register(s, &unique_email("vlog-bob"), "pw-bob-123456789").await;
    let team: serde_json::Value = s
        .json(
            Method::POST,
            "/teams",
            Some(owner.token()),
            Some(&serde_json::json!({ "name": "Corp" })),
        )
        .await;
    let team_id: Uuid = team["id"].as_str().unwrap().parse().unwrap();
    join_team(s, &owner, team_id, &bob).await;
    publish(s, &owner).await;
    publish(s, &bob).await;
    let key = SymmetricKey::generate();
    let upsert = |u: &User, role| VaultMemberUpsert {
        user_id: u.id(),
        role,
        sealed_key: sealed::seal_vault_key(u.keypair.public(), &key).unwrap(),
    };
    let vault: Vault = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                id: None,
                name: "Ops".into(),
                members: vec![
                    upsert(&owner, VaultRole::Manager),
                    upsert(&bob, VaultRole::Editor),
                ],
            }),
        )
        .await;
    Setup {
        owner,
        bob,
        vault,
        key,
    }
}

fn scope(x: &Setup) -> KeyScope {
    KeyScope::vault(x.vault.id.to_string())
}

fn grant(x: &Setup, to: &User, version: i32, key: &SymmetricKey) -> KeyGrant {
    KeyGrant {
        user_id: to.id(),
        version,
        envelope: seal_scoped_key(
            &x.owner.keypair,
            to.keypair.public(),
            &scope(x),
            version as u64,
            key,
        )
        .unwrap(),
    }
}

fn anonymous(members: &[&User], key: &SymmetricKey, base: i32) -> RotateVaultKeyRequest {
    RotateVaultKeyRequest {
        base_key_version: base,
        members: members
            .iter()
            .map(|u| SealedKeyFor {
                user_id: u.id(),
                sealed_key: sealed::seal_vault_key(u.keypair.public(), key).unwrap(),
            })
            .collect(),
    }
}

/// The owner's log for the vault: create, add bob, rotate to version 2.
fn adoption_log(x: &Setup) -> (Vec<LogEntry>, LogState) {
    let owner_id = x.owner.id().to_string();
    let (e0, mut st) = LogState::create(scope(x), &owner_id, &signer(&x.owner)).unwrap();
    let mut log = vec![e0];
    log.push(
        st.append(
            &owner_id,
            &signer(&x.owner),
            LogBody::AddMember {
                user_id: x.bob.id().to_string(),
                identity: *signer(&x.bob).identity(),
                mode: Mode::Edit,
            },
        )
        .unwrap(),
    );
    log.push(
        st.append(
            &owner_id,
            &signer(&x.owner),
            LogBody::Rotate {
                version: 2,
                rows: vec![],
            },
        )
        .unwrap(),
    );
    (log, st)
}

fn adopt_request(x: &Setup, log: &[LogEntry], new_key: &SymmetricKey) -> AdoptVaultRequest {
    AdoptVaultRequest {
        entries: log.iter().map(json).collect(),
        proof_keys: vec![grant(x, &x.owner, 1, &x.key), grant(x, &x.bob, 1, &x.key)],
        keys: vec![grant(x, &x.owner, 2, new_key), grant(x, &x.bob, 2, new_key)],
        rotation: anonymous(&[&x.owner, &x.bob], new_key, x.vault.key_version),
    }
}

#[tokio::test]
async fn adopt_then_rotate_through_the_log() {
    let s = server!();
    let x = setup(s).await;
    let path = format!("/vaults/{}/adopt", x.vault.id);

    // No log yet.
    s.expect_status(
        Method::GET,
        &format!("/vaults/{}/member-log", x.vault.id),
        Some(x.owner.token()),
        NOBODY,
        StatusCode::NOT_FOUND,
    )
    .await;

    let (log, mut st) = adoption_log(&x);
    let new_key = SymmetricKey::generate();
    // bob is only an editor: he can't adopt.
    s.expect_status(
        Method::POST,
        &path,
        Some(x.bob.token()),
        Some(&adopt_request(&x, &log, &new_key)),
        StatusCode::FORBIDDEN,
    )
    .await;

    let r: RotateVaultKeyResponse = s
        .json(
            Method::POST,
            &path,
            Some(x.owner.token()),
            Some(&adopt_request(&x, &log, &new_key)),
        )
        .await;
    assert_eq!(r.key_version, x.vault.key_version + 1);

    // Twice is refused.
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&adopt_request(&x, &log, &new_key)),
        StatusCode::CONFLICT,
    )
    .await;

    // bob sees the log, the proof and the new key.
    let got: VaultMemberLog = s
        .json(
            Method::GET,
            &format!("/vaults/{}/member-log", x.vault.id),
            Some(x.bob.token()),
            NOBODY,
        )
        .await;
    assert_eq!(got.entries.len(), 3);
    assert_eq!(got.base + 2, r.key_version);
    let keys: MyCollectionKeys = s
        .json(
            Method::GET,
            &format!("/vaults/{}/member-log/keys", x.vault.id),
            Some(x.bob.token()),
            NOBODY,
        )
        .await;
    assert_eq!(
        keys.keys.iter().map(|k| k.version).collect::<Vec<_>>(),
        vec![2, 1]
    );
    let heads: VaultLogHeads = s
        .json(
            Method::GET,
            "/vault-member-logs",
            Some(x.bob.token()),
            NOBODY,
        )
        .await;
    assert!(
        heads
            .logs
            .iter()
            .any(|h| h.vault_id == x.vault.id && h.head_seq == 2)
    );
    // Older clients still get an anonymous copy of the new key.
    let vaults: VaultList = s
        .json(Method::GET, "/vaults", Some(x.bob.token()), NOBODY)
        .await;
    let v = vaults.vaults.iter().find(|v| v.id == x.vault.id).unwrap();
    assert_eq!(v.key_version, r.key_version);
    let opened = sealed::open_vault_key(&x.bob.keypair, v.sealed_key.as_deref().unwrap()).unwrap();
    assert_eq!(opened.as_bytes(), new_key.as_bytes());

    // The plain rotation is closed for a vault with a log.
    let newer = SymmetricKey::generate();
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/rotate-key", x.vault.id),
        Some(x.owner.token()),
        Some(&anonymous(&[&x.owner, &x.bob], &newer, r.key_version)),
        StatusCode::CONFLICT,
    )
    .await;

    // Rotating through the log: signed entry, envelopes for both, older ones dropped.
    let entry = st
        .append(
            &x.owner.id().to_string(),
            &signer(&x.owner),
            LogBody::Rotate {
                version: 3,
                rows: vec![],
            },
        )
        .unwrap();
    let rotate = |keys: Vec<KeyGrant>| RotateVaultLogRequest {
        entry: json(&entry),
        keys,
        rotation: anonymous(&[&x.owner, &x.bob], &newer, r.key_version),
    };
    let rpath = format!("/vaults/{}/member-log/rotate", x.vault.id);
    // Missing bob's signed envelope.
    s.expect_status(
        Method::POST,
        &rpath,
        Some(x.owner.token()),
        Some(&rotate(vec![grant(&x, &x.owner, 3, &newer)])),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let r2: RotateVaultKeyResponse = s
        .json(
            Method::POST,
            &rpath,
            Some(x.owner.token()),
            Some(&rotate(vec![
                grant(&x, &x.owner, 3, &newer),
                grant(&x, &x.bob, 3, &newer),
            ])),
        )
        .await;
    assert_eq!(r2.key_version, r.key_version + 1);
    let keys: MyCollectionKeys = s
        .json(
            Method::GET,
            &format!("/vaults/{}/member-log/keys", x.vault.id),
            Some(x.bob.token()),
            NOBODY,
        )
        .await;
    assert_eq!(
        keys.keys.iter().map(|k| k.version).collect::<Vec<_>>(),
        vec![3]
    );
}

#[tokio::test]
async fn adopt_refuses_what_a_client_would_reject() {
    let s = server!();
    let x = setup(s).await;
    let path = format!("/vaults/{}/adopt", x.vault.id);
    let (log, _) = adoption_log(&x);
    let new_key = SymmetricKey::generate();

    // bob left out of the envelopes.
    let mut r = adopt_request(&x, &log, &new_key);
    r.keys.pop();
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&r),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // No rotation at the end.
    let mut r = adopt_request(&x, &log[..2], &new_key);
    r.keys.clear();
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&r),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // A tampered entry.
    let mut tampered = log.clone();
    if let LogBody::AddMember { mode, .. } = &mut tampered[1].body {
        *mode = Mode::Read;
    }
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&adopt_request(&x, &tampered, &new_key)),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // An anonymous sealed box where a manager envelope belongs.
    let mut r = adopt_request(&x, &log, &new_key);
    r.keys[1].envelope = sealed::seal_vault_key(x.bob.keypair.public(), &new_key).unwrap();
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&r),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // A log someone else signed, sent by the owner.
    let bob_id = x.bob.id().to_string();
    let (e0, mut st) = LogState::create(scope(&x), &bob_id, &signer(&x.bob)).unwrap();
    let forged = vec![
        e0,
        st.append(
            &bob_id,
            &signer(&x.bob),
            LogBody::AddMember {
                user_id: x.owner.id().to_string(),
                identity: *signer(&x.owner).identity(),
                mode: Mode::Edit,
            },
        )
        .unwrap(),
        st.append(
            &bob_id,
            &signer(&x.bob),
            LogBody::Rotate {
                version: 2,
                rows: vec![],
            },
        )
        .unwrap(),
    ];
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&adopt_request(&x, &forged, &new_key)),
        StatusCode::FORBIDDEN,
    )
    .await;

    // Nothing stuck: the vault still has no log and its old key version.
    s.expect_status(
        Method::GET,
        &format!("/vaults/{}/member-log", x.vault.id),
        Some(x.owner.token()),
        NOBODY,
        StatusCode::NOT_FOUND,
    )
    .await;
    let vaults: VaultList = s
        .json(Method::GET, "/vaults", Some(x.owner.token()), NOBODY)
        .await;
    let v = vaults.vaults.iter().find(|v| v.id == x.vault.id).unwrap();
    assert_eq!(v.key_version, x.vault.key_version);
}

#[tokio::test]
async fn append_takes_only_manager_entries_and_no_rotation() {
    let s = server!();
    let x = setup(s).await;
    let (log, mut st) = adoption_log(&x);
    let new_key = SymmetricKey::generate();
    let _: RotateVaultKeyResponse = s
        .json(
            Method::POST,
            &format!("/vaults/{}/adopt", x.vault.id),
            Some(x.owner.token()),
            Some(&adopt_request(&x, &log, &new_key)),
        )
        .await;
    let path = format!("/vaults/{}/member-log", x.vault.id);
    let owner_id = x.owner.id().to_string();

    // A rotation here is refused.
    let mut probe = st.clone();
    let rot = probe
        .append(
            &owner_id,
            &signer(&x.owner),
            LogBody::Rotate {
                version: 3,
                rows: vec![],
            },
        )
        .unwrap();
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&AppendVaultLogRequest {
            entries: vec![json(&rot)],
            keys: vec![],
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // The owner makes bob a manager.
    let e = st
        .append(
            &owner_id,
            &signer(&x.owner),
            LogBody::AddManager {
                user_id: x.bob.id().to_string(),
            },
        )
        .unwrap();
    let got: VaultMemberLog = s
        .json(
            Method::POST,
            &path,
            Some(x.owner.token()),
            Some(&AppendVaultLogRequest {
                entries: vec![json(&e)],
                keys: vec![],
            }),
        )
        .await;
    assert_eq!(got.entries.len(), 4);

    // Replaying the same entry again doesn't follow the head.
    s.expect_status(
        Method::POST,
        &path,
        Some(x.owner.token()),
        Some(&AppendVaultLogRequest {
            entries: vec![json(&e)],
            keys: vec![],
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // Only vault managers append: bob is a log manager now but an editor in the vault.
    let e2 = st
        .append(
            &x.bob.id().to_string(),
            &signer(&x.bob),
            LogBody::ChangeMode {
                user_id: owner_id.clone(),
                mode: Mode::Edit,
            },
        )
        .unwrap();
    s.expect_status(
        Method::POST,
        &path,
        Some(x.bob.token()),
        Some(&AppendVaultLogRequest {
            entries: vec![json(&e2)],
            keys: vec![],
        }),
        StatusCode::FORBIDDEN,
    )
    .await;
}
