//! Suite 2 (CNSA 2.0) account keys from the client core against the real
//! server: new accounts get them at registration, existing accounts at their
//! next sign-in (docs/CNSA2.md).

mod common;

use common::{login, register, unique_email};
use labterm_core::account;
use labterm_crypto::aead::{self, Aad};
use labterm_crypto::kdf::{Label, derive_key};
use labterm_crypto::keys::{KeyPair, SymmetricKey};
use labterm_crypto::opaque;
use labterm_crypto::recovery::RecoveryKey;
use labterm_crypto::sealed;
use labterm_crypto::suite2::{AccountSecret, AccountSuite2};
use labterm_proto::auth::{AccountKeysUpload, RegisterFinishRequest, RegisterStartRequest};

const PASSWORD: &str = "correct horse battery staple 42";

/// The suite 2 fingerprint the device's stored secret gives.
fn local_fingerprint(d: &common::Device) -> String {
    let s = d.store.account_secrets().unwrap();
    let secret = AccountSecret {
        key_pair: s.private_key,
        seed: s.suite2_seed,
    };
    AccountSuite2::derive(&secret)
        .unwrap()
        .identity()
        .fingerprint_hex()
}

#[tokio::test]
async fn new_accounts_get_suite2_keys_in_both_copies() {
    let s = server_or_skip!();
    let email = unique_email("s2new");
    let (first, phrase) = register(s, &email, PASSWORD).await;

    let keys = first.api.account().await.unwrap().keys;
    let fp = local_fingerprint(&first);
    assert_eq!(keys.suite2_fingerprint.as_deref(), Some(&*fp));
    let status = labterm_core::account::suite2_status(&first.store)
        .unwrap()
        .unwrap();
    assert!(
        !status.recovery_nudge,
        "a new recovery key already holds the seed"
    );
    assert_eq!(status.short_fingerprint.len(), 49);

    // The recovery copy carries the seed too.
    let recovery = RecoveryKey::parse(&phrase).unwrap();
    let url = format!(
        "{}/api/v1/auth/recovery/start",
        first.api.server_url().as_str().trim_end_matches('/')
    );
    let start: labterm_proto::auth::RecoveryStartResponse = reqwest::Client::new()
        .post(url)
        .json(&labterm_proto::auth::RecoveryStartRequest {
            email: email.clone(),
            recovery_verifier: recovery.verifier_b64().unwrap(),
            turnstile_token: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let restored = AccountSecret::unwrap(
        &recovery.kek().unwrap(),
        &Aad::recovery_private_key(),
        &start.recovery_wrapped_private_key,
    )
    .unwrap();
    let local = first.store.account_secrets().unwrap();
    assert_eq!(
        restored.seed.unwrap().as_bytes(),
        local.suite2_seed.unwrap().as_bytes()
    );

    // Another device derives the same keys from the wrapped secret.
    let second = login(s, &email, PASSWORD).await;
    assert_eq!(local_fingerprint(&second), fp);
}

/// Register the way clients did before suite 2: a 32-byte secret, a
/// suite 1 personal vault. Returns the account KEK, the key pair and the
/// old client's signed-in API (which never adds suite 2 keys).
async fn register_old_client(
    s: &common::TestServer,
    email: &str,
) -> (
    SymmetricKey,
    KeyPair,
    std::sync::Arc<labterm_core::api::ApiClient>,
) {
    let api = s.api();
    let (request, state) = opaque::client_registration_start(PASSWORD.as_bytes()).unwrap();
    let start = api
        .register_start(&RegisterStartRequest {
            opaque_request_v2: None,
            email: email.to_owned(),
            opaque_request: request,
            turnstile_token: None,
        })
        .await
        .unwrap();
    let out = opaque::client_registration_finish(
        state,
        PASSWORD.as_bytes(),
        email,
        &start.opaque_response,
    )
    .unwrap();
    let export = out.export_key.to_vec();
    let kek = derive_key(&export, Label::AccountKek).unwrap();
    let pair = KeyPair::generate();
    let secret = SymmetricKey::from_bytes(pair.secret_bytes());
    let recovery = RecoveryKey::generate();
    let store = s.store();
    let resp = api
        .register_finish(&RegisterFinishRequest {
            opaque_upload_v2: None,
            email: email.to_owned(),
            opaque_upload: out.upload_b64,
            display_name: None,
            device: common::device("old client", &store),
            keys: AccountKeysUpload {
                wrapped_private_key2: None,
                public_key: pair.public_b64(),
                wrapped_private_key: aead::wrap_key(&kek, &Aad::account_private_key(), &secret)
                    .unwrap(),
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
    let labterm_proto::auth::AuthResponse::Authenticated(session) = resp else {
        panic!("registration did not sign in");
    };
    api.set_token(Some(session.token));
    (kek, pair, api)
}

#[tokio::test]
async fn existing_accounts_get_suite2_keys_at_next_sign_in() {
    let s = server_or_skip!();
    let email = unique_email("s2old");

    let (kek, pair, _) = register_old_client(s, &email).await;

    // The next sign-in adds the seed, re-wraps and publishes.
    let d = login(s, &email, PASSWORD).await;
    let keys = d.api.account().await.unwrap().keys;
    let fp = local_fingerprint(&d);
    assert_eq!(keys.suite2_fingerprint.as_deref(), Some(&*fp));
    let status = labterm_core::account::suite2_status(&d.store)
        .unwrap()
        .unwrap();
    assert!(status.recovery_nudge, "the old recovery key lacks the seed");
    labterm_core::account::dismiss_suite2_nudge(&d.store).unwrap();
    assert!(
        !labterm_core::account::suite2_status(&d.store)
            .unwrap()
            .unwrap()
            .recovery_nudge
    );
    let server_copy =
        AccountSecret::unwrap(&kek, &Aad::account_private_key(), &keys.wrapped_private_key)
            .unwrap();
    assert_eq!(server_copy.key_pair.public_bytes(), pair.public_bytes());
    assert_eq!(
        server_copy.seed.unwrap().as_bytes(),
        d.store
            .account_secrets()
            .unwrap()
            .suite2_seed
            .unwrap()
            .as_bytes()
    );

    // Later sign-ins find the keys and change nothing.
    let again = login(s, &email, PASSWORD).await;
    assert_eq!(local_fingerprint(&again), fp);
    assert_eq!(
        again.api.account().await.unwrap().keys.wrapped_private_key,
        keys.wrapped_private_key
    );
}

/// CNSA 2.0 step 4: a team vault made by the core starts in suite 2 when
/// every member has suite 2 keys; members open it, and a rotation keeps it
/// in suite 2.
#[tokio::test]
async fn team_vaults_start_in_suite2() {
    use labterm_core::vault_seal;
    use labterm_proto::team::{CreateInviteRequest, CreateTeamRequest, TeamRole};
    use labterm_proto::vault::VaultRole;

    let s = server_or_skip!();
    let alice_email = unique_email("s2-team-a");
    let bob_email = unique_email("s2-team-b");
    let (a, _) = register(s, &alice_email, PASSWORD).await;
    let (b, _) = register(s, &bob_email, PASSWORD).await;
    for (email, d) in [(&alice_email, &a), (&bob_email, &b)] {
        s.verify_email_if_mail(email, &d.store.account_secrets().unwrap().token)
            .await;
    }
    let alice = a.store.account().unwrap().unwrap();
    let bob = b.store.account().unwrap().unwrap();
    let team = a
        .api
        .create_team(&CreateTeamRequest { name: "PQ".into() })
        .await
        .unwrap();
    let invite = a
        .api
        .create_invite(
            team.id,
            &CreateInviteRequest {
                email: bob_email.clone(),
                role: TeamRole::Member,
                role_id: None,
                vault_ids: vec![],
            },
        )
        .await
        .unwrap();
    b.api
        .accept_invite(invite.url.rsplit('/').next().unwrap())
        .await
        .unwrap();

    let keys = vault_seal::team_keys(&a.api, team.id).await.unwrap();
    assert!(
        keys.values().all(|k| k.kem_public_key.is_some()),
        "both accounts publish suite 2 keys at sign-up"
    );
    let me = vault_seal::account_secret(&a.store).unwrap();
    let req = vault_seal::new_team_vault(
        &me,
        alice.user_id,
        "Post-quantum".into(),
        &[(bob.user_id, VaultRole::Editor, keys[&bob.user_id].clone())],
    )
    .unwrap();
    let vault = a.api.create_team_vault(team.id, &req).await.unwrap();
    assert_eq!(vault.suite, 2);
    assert_eq!(Some(vault.id), req.id);

    for d in [&a, &b] {
        let unlocked = account::refresh_vaults(&d.api, &d.store).await.unwrap();
        assert!(unlocked.contains(&vault.id));
    }
    assert_eq!(
        a.store.vault_key(vault.id).unwrap().as_bytes(),
        b.store.vault_key(vault.id).unwrap().as_bytes()
    );

    // A rotation stays in suite 2 and reaches both members.
    let rot = vault_seal::rotation(&a.api, &a.store, vault.id)
        .await
        .unwrap();
    assert!(
        rot.members
            .iter()
            .all(|m| sealed_len(&m.sealed_key) == 1617)
    );
    a.api.rotate_vault_key(vault.id, &rot).await.unwrap();
    for d in [&a, &b] {
        account::refresh_vaults(&d.api, &d.store).await.unwrap();
        assert_eq!(d.store.vault(vault.id).unwrap().key_version, 2);
    }
    assert_eq!(
        a.store.vault_key(vault.id).unwrap().as_bytes(),
        b.store.vault_key(vault.id).unwrap().as_bytes()
    );
    assert_eq!(a.api.vault(vault.id).await.unwrap().suite, 2);
}

fn sealed_len(b64: &str) -> usize {
    labterm_crypto::encoding::unb64(b64).unwrap().len()
}

/// CNSA 2.0 step 4c: a new account's personal vault is suite 2 from the
/// start (its key self-sealed under the seed, bound to a client-chosen id).
#[tokio::test]
async fn new_accounts_get_a_suite2_personal_vault() {
    let s = server_or_skip!();
    let (d, _) = register(s, &unique_email("s2-personal"), PASSWORD).await;
    let id = d.personal_vault();
    let v = d.api.vault(id).await.unwrap();
    assert_eq!(v.suite, 2);
    assert_eq!(sealed_len(v.sealed_key.as_deref().unwrap()), 81);
    assert!(d.store.vault(id).unwrap().unlocked);
    assert!(
        labterm_core::vault_seal::upgrades(&d.api, &d.store)
            .await
            .unwrap()
            .is_empty(),
        "nothing left to upgrade"
    );
}

/// CNSA 2.0 step 4c: an old suite 1 personal vault is listed for upgrade
/// once the account has its seed; the upgrade moves it to suite 2 with a new
/// key, and every item is re-encrypted under it (envelope v2) and pushed,
/// so another device reads it.
#[tokio::test]
async fn old_personal_vaults_upgrade_to_suite2() {
    use labterm_core::model::Host;
    use labterm_core::store::EntityFilter;
    use labterm_core::sync::{SyncEngine, SyncOptions};
    use labterm_core::vault_seal;

    let s = server_or_skip!();
    let email = unique_email("s2-upgrade");
    register_old_client(s, &email).await;
    let d = login(s, &email, PASSWORD).await;
    let id = d.personal_vault();
    assert_eq!(d.api.vault(id).await.unwrap().suite, 1);

    let host = d
        .store
        .insert(
            id,
            &Host {
                label: "web".into(),
                address: "web.example.com".into(),
                ..Host::default()
            },
        )
        .unwrap();
    let engine = SyncEngine::new(d.api.clone(), d.store.clone(), SyncOptions::default());
    engine.sync_once().await.unwrap();

    let ups = vault_seal::upgrades(&d.api, &d.store).await.unwrap();
    assert_eq!(ups.len(), 1);
    assert!(ups[0].personal && ups[0].ready() && ups[0].vault_id == id);

    vault_seal::upgrade(&d.api, &d.store, id).await.unwrap();
    account::refresh_vaults(&d.api, &d.store).await.unwrap();
    let v = d.api.vault(id).await.unwrap();
    assert_eq!((v.suite, v.key_version), (2, 2));
    assert_eq!(sealed_len(v.sealed_key.as_deref().unwrap()), 81);

    let row = d
        .store
        .rows(&EntityFilter {
            vault_id: Some(id),
            kind: None,
            include_deleted: false,
        })
        .unwrap()
        .into_iter()
        .find(|r| r.id == host)
        .unwrap();
    assert_eq!(row.key_version, 2);
    assert_eq!(
        labterm_crypto::encoding::unb64(&row.data).unwrap()[0],
        0x02,
        "re-encrypted in envelope v2"
    );
    engine.sync_once().await.unwrap();
    assert!(
        vault_seal::upgrades(&d.api, &d.store)
            .await
            .unwrap()
            .is_empty()
    );

    // Another device gets the suite 2 key and reads the re-encrypted item.
    let other = login(s, &email, PASSWORD).await;
    SyncEngine::new(
        other.api.clone(),
        other.store.clone(),
        SyncOptions::default(),
    )
    .sync_once()
    .await
    .unwrap();
    let hosts = other.store.list::<Host>(Some(id)).unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].data.label, "web");
}

/// A team vault waits for members who have no suite 2 keys yet.
#[tokio::test]
async fn team_vault_upgrade_waits_for_old_clients() {
    use labterm_core::vault_seal;
    use labterm_proto::team::{CreateInviteRequest, CreateTeamRequest, TeamRole};
    use labterm_proto::vault::{CreateVaultRequest, VaultMemberUpsert, VaultRole};

    let s = server_or_skip!();
    let alice_email = unique_email("s2-wait-a");
    let bob_email = unique_email("s2-wait-b");
    let (a, _) = register(s, &alice_email, PASSWORD).await;
    let (_, bob_pair, bob) = register_old_client(s, &bob_email).await;
    s.verify_email_if_mail(&alice_email, &a.store.account_secrets().unwrap().token)
        .await;
    s.verify_email_if_mail(&bob_email, bob.token().as_deref().unwrap())
        .await;
    let alice = a.store.account().unwrap().unwrap();
    let team = a
        .api
        .create_team(&CreateTeamRequest {
            name: "Mixed".into(),
        })
        .await
        .unwrap();
    let invite = a
        .api
        .create_invite(
            team.id,
            &CreateInviteRequest {
                email: bob_email.clone(),
                role: TeamRole::Member,
                role_id: None,
                vault_ids: vec![],
            },
        )
        .await
        .unwrap();
    // Bob accepts from his old client, so he still has no suite 2 keys.
    bob.accept_invite(invite.url.rsplit('/').next().unwrap())
        .await
        .unwrap();
    let bob_id = bob.account().await.unwrap().user.id;

    // A suite 1 team vault, as made before step 4b.
    let key = SymmetricKey::generate();
    let vault = a
        .api
        .create_team_vault(
            team.id,
            &CreateVaultRequest {
                id: None,
                name: "Old".into(),
                members: vec![
                    VaultMemberUpsert {
                        user_id: alice.user_id,
                        role: VaultRole::Manager,
                        sealed_key: sealed::seal_vault_key(
                            a.store.account_secrets().unwrap().private_key.public(),
                            &key,
                        )
                        .unwrap(),
                    },
                    VaultMemberUpsert {
                        user_id: bob_id,
                        role: VaultRole::Editor,
                        sealed_key: sealed::seal_vault_key(bob_pair.public(), &key).unwrap(),
                    },
                ],
            },
        )
        .await
        .unwrap();
    assert_eq!(vault.suite, 1);
    account::refresh_vaults(&a.api, &a.store).await.unwrap();

    let ups = vault_seal::upgrades(&a.api, &a.store).await.unwrap();
    let up = ups.iter().find(|u| u.vault_id == vault.id).unwrap();
    assert_eq!(up.waiting_for, vec![bob_email.clone()]);
    assert!(!up.ready());
    let err = vault_seal::upgrade(&a.api, &a.store, vault.id).await;
    assert!(err.is_err(), "no suite 2 key for Bob yet");
    assert_eq!(a.api.vault(vault.id).await.unwrap().suite, 1);

    // Bob signs in with an updated app: the vault can move.
    login(s, &bob_email, PASSWORD).await;
    let ups = vault_seal::upgrades(&a.api, &a.store).await.unwrap();
    assert!(ups.iter().find(|u| u.vault_id == vault.id).unwrap().ready());
    vault_seal::upgrade(&a.api, &a.store, vault.id)
        .await
        .unwrap();
    assert_eq!(a.api.vault(vault.id).await.unwrap().suite, 2);
}

#[tokio::test]
async fn restricted_group_log_switches_once_every_member_has_suite2_keys() {
    use labterm_core::sync::{SyncEngine, SyncOptions};
    use labterm_crypto::grant::is_scoped_key_v2;
    use labterm_crypto::memberlog::Mode;
    use labterm_crypto::signing::AccountSigner;
    use labterm_proto::team::{CreateInviteRequest, CreateTeamRequest, TeamRole};
    use labterm_proto::vault::{CreateVaultRequest, VaultMemberUpsert, VaultRole};

    let s = server_or_skip!();
    let alice_email = unique_email("s2-log-a");
    let bob_email = unique_email("s2-log-b");
    let (a, _) = register(s, &alice_email, PASSWORD).await;
    let (_, bob_pair, bob) = register_old_client(s, &bob_email).await;
    s.verify_email_if_mail(&alice_email, &a.store.account_secrets().unwrap().token)
        .await;
    s.verify_email_if_mail(&bob_email, bob.token().as_deref().unwrap())
        .await;
    let alice = a.store.account().unwrap().unwrap();
    let team = a
        .api
        .create_team(&CreateTeamRequest {
            name: "Groups".into(),
        })
        .await
        .unwrap();
    let invite = a
        .api
        .create_invite(
            team.id,
            &CreateInviteRequest {
                email: bob_email.clone(),
                role: TeamRole::Member,
                role_id: None,
                vault_ids: vec![],
            },
        )
        .await
        .unwrap();
    bob.accept_invite(invite.url.rsplit('/').next().unwrap())
        .await
        .unwrap();
    let bob_id = bob.account().await.unwrap().user.id;
    // Bob's old app published its Ed25519 signing key, but has no suite 2 keys.
    let bob_signer = AccountSigner::derive(&bob_pair).unwrap();
    bob.put_signing_key(&labterm_proto::account::PublishSigningKeyRequest {
        sign_public: labterm_crypto::encoding::b64(&bob_signer.identity().sign_public),
        proof: labterm_crypto::encoding::b64(&bob_signer.binding_proof(&bob_id.to_string())),
    })
    .await
    .unwrap();

    let key = SymmetricKey::generate();
    let vault = a
        .api
        .create_team_vault(
            team.id,
            &CreateVaultRequest {
                id: None,
                name: "Mixed".into(),
                members: vec![
                    VaultMemberUpsert {
                        user_id: alice.user_id,
                        role: VaultRole::Manager,
                        sealed_key: sealed::seal_vault_key(
                            a.store.account_secrets().unwrap().private_key.public(),
                            &key,
                        )
                        .unwrap(),
                    },
                    VaultMemberUpsert {
                        user_id: bob_id,
                        role: VaultRole::Editor,
                        sealed_key: sealed::seal_vault_key(bob_pair.public(), &key).unwrap(),
                    },
                ],
            },
        )
        .await
        .unwrap()
        .id;
    account::refresh_vaults(&a.api, &a.store).await.unwrap();
    let ea = SyncEngine::new(a.api.clone(), a.store.clone(), SyncOptions::default());
    let coll = ea.create_collection(vault, "Prod").await.unwrap();
    let bob_fp = bob_signer.identity().short_fingerprint();
    ea.add_collection_member(vault, coll, bob_id, Mode::Read, &bob_fp)
        .await
        .unwrap();

    // Bob has no suite 2 keys: the log waits, without an error.
    let r = ea.sync_once().await.unwrap();
    assert!(r.errors.is_empty(), "{r:?}");
    let state = a.store.collection_log(coll).unwrap().unwrap();
    assert!(!state.is_suite2());

    // Bob signs in with an updated app, which publishes his suite 2 keys.
    let b = login(s, &bob_email, PASSWORD).await;
    account::refresh_vaults(&b.api, &b.store).await.unwrap();

    // Alice's next sync switches the log, confirms Bob's keys and hands out
    // the key again in suite 2 envelopes; the switch owes a rotation.
    let r = ea.sync_once().await.unwrap();
    assert!(r.errors.is_empty(), "{r:?}");
    let state = a.store.collection_log(coll).unwrap().unwrap();
    assert!(state.is_suite2() && state.rotation_owed());
    assert!(state.members().values().all(|m| m.suite2.is_some()));
    let envelope = |d: &common::Device| {
        let api = d.api.clone();
        async move {
            api.collection_keys(coll)
                .await
                .unwrap()
                .keys
                .into_iter()
                .map(|k| k.envelope)
                .collect::<Vec<_>>()
        }
    };
    assert!(envelope(&a).await.iter().all(|e| is_scoped_key_v2(e)));

    // Bob's updated app opens it.
    let eb = SyncEngine::new(b.api.clone(), b.store.clone(), SyncOptions::default());
    let r = eb.sync_once().await.unwrap();
    assert!(r.errors.is_empty(), "{r:?}");
    assert!(b.store.collections(vault).unwrap()[0].unlocked);

    // Alice rotates: key 2 goes out in suite 2 envelopes only, and Bob's
    // app takes it.
    ea.rotate_collection(vault, coll).await.unwrap();
    assert!(
        !a.store
            .collection_log(coll)
            .unwrap()
            .unwrap()
            .rotation_owed()
    );
    let r = eb.sync_once().await.unwrap();
    assert!(r.errors.is_empty(), "{r:?}");
    let info = &b.store.collections(vault).unwrap()[0];
    assert!(info.unlocked && info.version == 2);
    let bob_keys = envelope(&b).await;
    assert!(!bob_keys.is_empty() && bob_keys.iter().all(|e| is_scoped_key_v2(e)));
}
