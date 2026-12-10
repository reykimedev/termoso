//! SSH login grants: the signed log, key list upload, host enrollment and
//! the host's answer, checked the way `labterm-keys` will check it.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use labterm_crypto::encoding::b64;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::loginlog::{
    Answer, Checkpoint, DEFAULT_MAX_CHECKPOINT_AGE, Deny, Grant, KeyList, KeyOptions, Login,
    LoginBody, LoginEntry, LoginState, Pin, SshKey, Target, UnixUser, Who, authorized_keys,
};
use labterm_crypto::sealed;
use labterm_crypto::signing::AccountSigner;
use labterm_proto::account::{PublishSigningKeyRequest, PublishSuite2KeysRequest};
use labterm_proto::login::*;
use labterm_proto::sshid::*;
use labterm_proto::vault::{CreateVaultRequest, Vault, VaultMemberUpsert, VaultRole};
use reqwest::{Method, StatusCode};
use time::OffsetDateTime;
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

fn now() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp() as u64
}

fn fake_key(t: SshIdKeyType, seed: u8) -> String {
    let alg = t.wire_name();
    let mut blob = Vec::new();
    blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    blob.extend_from_slice(alg.as_bytes());
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&[seed; 32]);
    format!("{alg} {}", b64(&blob))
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

struct Setup {
    owner: User,
    bob: User,
    outsider: User,
    vault: Vault,
    bob_key: String,
}

/// A team vault with owner (manager) and bob; everyone published a signing
/// key; bob has an SSH ID with one device key.
async fn setup(s: &TestServer) -> Setup {
    let owner = register(s, &unique_email("lg-owner"), "pw-owner-1234567").await;
    let bob = register(s, &unique_email("lg-bob"), "pw-bob-123456789").await;
    let outsider = register(s, &unique_email("lg-out"), "pw-out-123456789").await;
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
    for u in [&owner, &bob, &outsider] {
        publish(s, u).await;
    }
    let handle = format!("lg{}", &Uuid::new_v4().simple().to_string()[..12]);
    let _: SshIdProfile = s
        .json(
            Method::POST,
            "/account/sshid",
            Some(bob.token()),
            Some(&CreateSshIdRequest { handle }),
        )
        .await;
    let bob_key = fake_key(SshIdKeyType::Ed25519, rand_seed());
    let _: SshIdProfile = s
        .json(
            Method::PUT,
            "/account/sshid/keys/device",
            Some(bob.token()),
            Some(&PutDeviceKeysRequest {
                keys: vec![DeviceKeyUpload {
                    key_type: SshIdKeyType::Ed25519,
                    public_key: bob_key.clone(),
                }],
            }),
        )
        .await;
    Setup {
        owner,
        bob,
        outsider,
        vault,
        bob_key,
    }
}

/// Keys must be unique across the whole test database.
fn rand_seed() -> u8 {
    Uuid::new_v4().as_bytes()[0]
}

fn key_list(u: &User, keys: &[&str], version: u64) -> serde_json::Value {
    let keys: Vec<SshKey> = keys.iter().map(|k| SshKey::parse(k).unwrap()).collect();
    let l = KeyList::sign(
        &u.id().to_string(),
        &keys,
        version,
        now(),
        7 * 86_400,
        &signer(u),
    )
    .unwrap();
    serde_json::to_value(l).unwrap()
}

fn append_req(entries: &[LoginEntry]) -> AppendLoginLogRequest {
    AppendLoginLogRequest {
        entries: entries
            .iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .collect(),
    }
}

async fn append(s: &TestServer, x: &Setup, by: &User, entries: &[LoginEntry], want: StatusCode) {
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/login-log", x.vault.id),
        Some(by.token()),
        Some(&append_req(entries)),
        want,
    )
    .await;
}

fn grant(id: &str, host_tag: &str, login: &str) -> Grant {
    Grant {
        id: id.into(),
        targets: vec![Target::Tag {
            tag: host_tag.into(),
        }],
        login: Login::Named { name: login.into() },
        who: vec![Who::Group {
            group_id: "ops".into(),
        }],
        until: None,
        options: KeyOptions::default(),
        security_keys_only: false,
        on_request: None,
    }
}

async fn host_answer(s: &TestServer, host_id: Uuid, token: &str, user: &str) -> reqwest::Response {
    s.http()
        .get(s.url(&format!("/hosts/{host_id}/keys?user={user}")))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
}

/// Verify an answer as the host does, from the pin it got at setup.
fn host_check(pin: &Pin, r: &HostKeysResponse, host_id: Uuid, user: &str) -> Vec<String> {
    let entries: Vec<LoginEntry> = r
        .entries
        .iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect();
    let st = LoginState::replay(pin, &entries).unwrap();
    let cps: Vec<Checkpoint> = r
        .checkpoints
        .iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect();
    st.freshness(&cps, now(), DEFAULT_MAX_CHECKPOINT_AGE)
        .unwrap();
    let key_lists: BTreeMap<String, KeyList> = r
        .key_lists
        .iter()
        .map(|v| {
            let l: KeyList = serde_json::from_value(v.clone()).unwrap();
            (l.user_id.clone(), l)
        })
        .collect();
    let answer = Answer {
        key_lists,
        live: r.live.iter().cloned().collect::<BTreeSet<_>>(),
        seen_versions: BTreeMap::new(),
    };
    authorized_keys(
        &st,
        &host_id.to_string(),
        UnixUser {
            name: user,
            personal_ok: true,
        },
        &answer,
        &Deny::default(),
        now(),
    )
}

#[tokio::test]
async fn enrolled_host_gets_a_verifiable_answer() {
    let s = server!();
    let x = setup(s).await;
    let vault = x.vault.id.to_string();
    let (owner_id, bob_id) = (x.owner.id().to_string(), x.bob.id().to_string());

    // Bob signs and uploads his key list.
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&PutKeyListRequest {
            key_list: key_list(&x.bob, &[&x.bob_key], 2),
        }),
        StatusCode::NO_CONTENT,
    )
    .await;

    // The owner starts the log and signs bob in.
    let os = signer(&x.owner);
    let (e0, mut st) = LoginState::create(&vault, &owner_id, &os).unwrap();
    let e1 = st
        .append(
            &owner_id,
            &os,
            LoginBody::AddMember {
                user_id: bob_id.clone(),
                identity: *signer(&x.bob).identity(),
            },
        )
        .unwrap();
    let e2 = st
        .append(
            &owner_id,
            &os,
            LoginBody::AddToGroup {
                group_id: "ops".into(),
                user_id: bob_id.clone(),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[e0, e1, e2], StatusCode::OK).await;

    // Enroll a host, label it and grant deploy to Ops on prod.
    let enrolled: EnrollHostResponse = s
        .json(
            Method::POST,
            &format!("/vaults/{}/hosts/enroll", x.vault.id),
            Some(x.owner.token()),
            NOBODY,
        )
        .await;
    let host_id = enrolled.host_id;
    let e3 = st
        .append(
            &owner_id,
            &os,
            LoginBody::SetHostLabels {
                host_id: host_id.to_string(),
                groups: vec![],
                tags: vec!["prod.web".into()],
            },
        )
        .unwrap();
    let e4 = st
        .append(
            &owner_id,
            &os,
            LoginBody::PutGrant {
                grant: grant("g1", "prod", "deploy"),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[e3, e4], StatusCode::OK).await;
    let pin = st.pin();
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/login-log/checkpoints", x.vault.id),
        Some(x.owner.token()),
        Some(&PutCheckpointRequest {
            checkpoint: serde_json::to_value(Checkpoint::sign(&st, &owner_id, &os, now())).unwrap(),
        }),
        StatusCode::NO_CONTENT,
    )
    .await;

    // The host redeems its code once.
    let redeemed: RedeemEnrollmentResponse = s
        .json(
            Method::POST,
            "/hosts/enroll/redeem",
            None,
            Some(&RedeemEnrollmentRequest {
                code: enrolled.code.clone(),
            }),
        )
        .await;
    assert_eq!(redeemed.host_id, host_id);
    assert_eq!(redeemed.vault_id, x.vault.id);
    s.expect_status(
        Method::POST,
        "/hosts/enroll/redeem",
        None,
        Some(&RedeemEnrollmentRequest {
            code: enrolled.code,
        }),
        StatusCode::FORBIDDEN,
    )
    .await;

    // The answer verifies on the host and lets bob in as deploy only.
    let resp = host_answer(s, host_id, &redeemed.token, "deploy").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let r: HostKeysResponse = resp.json().await.unwrap();
    let lines = host_check(&pin, &r, host_id, "deploy");
    assert_eq!(lines, vec![format!("{} labterm:{bob_id}", x.bob_key)]);
    assert!(host_check(&pin, &r, host_id, "root").is_empty());

    // A wrong token, or none, gets nothing.
    let resp = host_answer(s, host_id, "not-the-token", "deploy").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Bob leaves the vault: the server drops him from the answer at once,
    // before any manager signs his removal.
    s.expect_status(
        Method::DELETE,
        &format!("/vaults/{}/members/{}", x.vault.id, x.bob.id()),
        Some(x.owner.token()),
        NOBODY,
        StatusCode::NO_CONTENT,
    )
    .await;
    let r: HostKeysResponse = host_answer(s, host_id, &redeemed.token, "deploy")
        .await
        .json()
        .await
        .unwrap();
    assert!(r.key_lists.is_empty() && r.live.is_empty());
    assert!(host_check(&pin, &r, host_id, "deploy").is_empty());

    // A revoked host's token stops working.
    s.expect_status(
        Method::DELETE,
        &format!("/enrolled-hosts/{host_id}"),
        Some(x.owner.token()),
        NOBODY,
        StatusCode::NO_CONTENT,
    )
    .await;
    let resp = host_answer(s, host_id, &redeemed.token, "deploy").await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn log_appends_are_checked() {
    let s = server!();
    let x = setup(s).await;
    let vault = x.vault.id.to_string();
    let (owner_id, bob_id) = (x.owner.id().to_string(), x.bob.id().to_string());
    let os = signer(&x.owner);
    let (e0, mut st) = LoginState::create(&vault, &owner_id, &os).unwrap();

    // Nobody outside the vault reads or writes it.
    s.expect_status(
        Method::GET,
        &format!("/vaults/{}/login-log", x.vault.id),
        Some(x.outsider.token()),
        NOBODY,
        StatusCode::NOT_FOUND,
    )
    .await;
    // Bob can't post the owner's genesis as his own call.
    append(
        s,
        &x,
        &x.bob,
        std::slice::from_ref(&e0),
        StatusCode::FORBIDDEN,
    )
    .await;
    append(s, &x, &x.owner, &[e0], StatusCode::OK).await;

    // Signing in someone outside the vault is refused.
    let mut try_st = st.clone();
    let out = try_st
        .append(
            &owner_id,
            &os,
            LoginBody::AddMember {
                user_id: x.outsider.id().to_string(),
                identity: *signer(&x.outsider).identity(),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[out], StatusCode::BAD_REQUEST).await;

    // An identity that isn't bob's registered one is refused.
    let mut try_st = st.clone();
    let wrong = try_st
        .append(
            &owner_id,
            &os,
            LoginBody::AddMember {
                user_id: bob_id.clone(),
                identity: *signer(&x.outsider).identity(),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[wrong], StatusCode::BAD_REQUEST).await;

    let e1 = st
        .append(
            &owner_id,
            &os,
            LoginBody::AddMember {
                user_id: bob_id.clone(),
                identity: *signer(&x.bob).identity(),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[e1], StatusCode::OK).await;

    // Bob is a member, not a manager: his entries fail the replay.
    let mut try_st = st.clone();
    let forged = LoginEntry {
        author: bob_id.clone(),
        ..try_st
            .append(
                &owner_id,
                &os,
                LoginBody::AddManager {
                    user_id: bob_id.clone(),
                },
            )
            .unwrap()
    };
    append(s, &x, &x.bob, &[forged], StatusCode::BAD_REQUEST).await;
    // Nor can he enroll hosts or sign checkpoints.
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/hosts/enroll", x.vault.id),
        Some(x.bob.token()),
        NOBODY,
        StatusCode::FORBIDDEN,
    )
    .await;
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/login-log/checkpoints", x.vault.id),
        Some(x.bob.token()),
        Some(&PutCheckpointRequest {
            checkpoint: serde_json::to_value(Checkpoint::sign(
                &st,
                &bob_id,
                &signer(&x.bob),
                now(),
            ))
            .unwrap(),
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // The stored log replays to the same state.
    let log: LoginLog = s
        .json(
            Method::GET,
            &format!("/vaults/{}/login-log", x.vault.id),
            Some(x.bob.token()),
            NOBODY,
        )
        .await;
    let entries: Vec<LoginEntry> = log
        .entries
        .iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect();
    assert_eq!(LoginState::replay(&st.pin(), &entries).unwrap(), st);
}

#[tokio::test]
async fn key_lists_hold_only_published_keys_and_only_move_forward() {
    let s = server!();
    let x = setup(s).await;
    let put = |list| PutKeyListRequest { key_list: list };
    // A key the account doesn't publish. The seed is one byte, so a fresh one matches
    // bob's own key 1 time in 256: draw until it differs.
    let stranger = std::iter::repeat_with(|| fake_key(SshIdKeyType::Ed25519, rand_seed()))
        .find(|k| *k != x.bob_key)
        .unwrap();
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&put(key_list(&x.bob, &[&x.bob_key, &stranger], 1))),
        StatusCode::BAD_REQUEST,
    )
    .await;
    // Signed by someone else.
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&put(key_list(&x.owner, &[&x.bob_key], 1))),
        StatusCode::BAD_REQUEST,
    )
    .await;
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&put(key_list(&x.bob, &[&x.bob_key], 5))),
        StatusCode::NO_CONTENT,
    )
    .await;
    // Older or equal versions don't replace it.
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&put(key_list(&x.bob, &[&x.bob_key], 5))),
        StatusCode::CONFLICT,
    )
    .await;
}

/// The account's suite 2 keys from a fresh seed, published with their proof.
async fn publish_suite2(s: &TestServer, u: &User) -> labterm_crypto::suite2::AccountSuite2 {
    use labterm_crypto::suite2::{AccountSecret, AccountSuite2};
    let mut secret = AccountSecret::from_bytes(&u.keypair.secret_bytes()).unwrap();
    secret.ensure_seed();
    let a = AccountSuite2::derive(&secret).unwrap();
    let id = a.identity();
    let proof = a.binding_proof(&u.id().to_string()).unwrap();
    s.expect_status(
        Method::PUT,
        "/account/suite2-keys",
        Some(u.token()),
        Some(&PublishSuite2KeysRequest {
            wrapped_private_key2: None,
            kem_public: b64(&id.kem.to_bytes()),
            sign_public: b64(&id.sign.to_bytes()),
            proof_ed25519: b64(&proof.ed25519),
            proof_ml_dsa: b64(&proof.ml_dsa),
            wrapped_private_key: None,
        }),
        StatusCode::NO_CONTENT,
    )
    .await;
    a
}

#[tokio::test]
async fn a_switched_log_takes_only_ml_dsa_signatures() {
    use labterm_crypto::memberlog::{LogSigner, Suite2Keys};
    let s = server!();
    let x = setup(s).await;
    let vault = x.vault.id.to_string();
    let (owner_id, bob_id) = (x.owner.id().to_string(), x.bob.id().to_string());
    let (os, bs) = (signer(&x.owner), signer(&x.bob));
    let owner2 = publish_suite2(s, &x.owner).await;
    let bob2 = publish_suite2(s, &x.bob).await;
    let osig = LogSigner {
        suite1: &os,
        suite2: Some(&owner2.signing),
    };
    let bsig = LogSigner {
        suite1: &bs,
        suite2: Some(&bob2.signing),
    };

    // With suite 2 keys published, a key list needs the ML-DSA-87 signature too.
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&PutKeyListRequest {
            key_list: key_list(&x.bob, &[&x.bob_key], 1),
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let key = SshKey::parse(&x.bob_key).unwrap();
    let both = KeyList::sign_with(&bob_id, &[key], 2, now(), 7 * 86_400, bsig).unwrap();
    s.expect_status(
        Method::PUT,
        "/account/sshid/key-list",
        Some(x.bob.token()),
        Some(&PutKeyListRequest {
            key_list: serde_json::to_value(&both).unwrap(),
        }),
        StatusCode::NO_CONTENT,
    )
    .await;

    // The owner starts the log, signs bob in and switches it.
    let (e0, mut st) = LoginState::create(&vault, &owner_id, &os).unwrap();
    let mut entries = vec![e0];
    for body in [
        LoginBody::AddMember {
            user_id: bob_id.clone(),
            identity: *bs.identity(),
        },
        LoginBody::AddToGroup {
            group_id: "ops".into(),
            user_id: bob_id.clone(),
        },
    ] {
        entries.push(st.append(&owner_id, &os, body).unwrap());
    }
    append(s, &x, &x.owner, &entries, StatusCode::OK).await;

    // Keys that aren't bob's registered ones are refused.
    let mut wrong = st.clone();
    let sw = wrong
        .switch_to_suite2(&owner_id, osig, &owner2.identity())
        .unwrap();
    let bad = wrong
        .append_with(
            &owner_id,
            osig,
            LoginBody::SetSuite2Keys {
                user_id: bob_id.clone(),
                keys: Suite2Keys::of(&owner2.identity()),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[sw, bad], StatusCode::BAD_REQUEST).await;

    let sw = st
        .switch_to_suite2(&owner_id, osig, &owner2.identity())
        .unwrap();
    let set = st
        .append_with(
            &owner_id,
            osig,
            LoginBody::SetSuite2Keys {
                user_id: bob_id.clone(),
                keys: Suite2Keys::of(&bob2.identity()),
            },
        )
        .unwrap();
    append(s, &x, &x.owner, &[sw, set], StatusCode::OK).await;

    // An Ed25519-only entry after the switch is refused by the server.
    let mut ed = st.clone();
    ed.switch_to_suite2(&owner_id, osig, &owner2.identity())
        .unwrap_err();
    let forged = {
        let mut copy = st.clone();
        copy.append_with(
            &owner_id,
            osig,
            LoginBody::RemoveFromGroup {
                group_id: "ops".into(),
                user_id: bob_id.clone(),
            },
        )
        .unwrap()
    };
    let mut forged_ed = forged.clone();
    forged_ed.pq_signature = None;
    forged_ed.signature = os.sign(&forged_ed.signed_bytes());
    append(s, &x, &x.owner, &[forged_ed], StatusCode::BAD_REQUEST).await;

    // Enroll a host, label it, grant, and sign an ML-DSA-87 checkpoint.
    let enrolled: EnrollHostResponse = s
        .json(
            Method::POST,
            &format!("/vaults/{}/hosts/enroll", x.vault.id),
            Some(x.owner.token()),
            NOBODY,
        )
        .await;
    let host_id = enrolled.host_id;
    let more = [
        LoginBody::SetHostLabels {
            host_id: host_id.to_string(),
            groups: vec![],
            tags: vec!["prod".into()],
        },
        LoginBody::PutGrant {
            grant: grant("g1", "prod", "deploy"),
        },
    ]
    .into_iter()
    .map(|b| st.append_with(&owner_id, osig, b).unwrap())
    .collect::<Vec<_>>();
    append(s, &x, &x.owner, &more, StatusCode::OK).await;
    // An Ed25519 checkpoint of a switched log is refused.
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/login-log/checkpoints", x.vault.id),
        Some(x.owner.token()),
        Some(&PutCheckpointRequest {
            checkpoint: serde_json::to_value(Checkpoint::sign(&st, &owner_id, &os, now())).unwrap(),
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let cp = Checkpoint::sign_with(&st, &owner_id, osig, now()).unwrap();
    s.expect_status(
        Method::POST,
        &format!("/vaults/{}/login-log/checkpoints", x.vault.id),
        Some(x.owner.token()),
        Some(&PutCheckpointRequest {
            checkpoint: serde_json::to_value(cp).unwrap(),
        }),
        StatusCode::NO_CONTENT,
    )
    .await;

    // The host, pinned before the switch, verifies the answer and lets bob in.
    let pin = Pin {
        vault_id: vault.clone(),
        genesis: entries[0].hash(),
        head: labterm_crypto::memberlog::LogHead {
            seq: 0,
            hash: entries[0].hash(),
        },
    };
    let redeemed: RedeemEnrollmentResponse = s
        .json(
            Method::POST,
            "/hosts/enroll/redeem",
            None,
            Some(&RedeemEnrollmentRequest {
                code: enrolled.code,
            }),
        )
        .await;
    let r: HostKeysResponse = host_answer(s, host_id, &redeemed.token, "deploy")
        .await
        .json()
        .await
        .unwrap();
    let lines = host_check(&pin, &r, host_id, "deploy");
    assert_eq!(lines, vec![format!("{} labterm:{bob_id}", x.bob_key)]);
}
