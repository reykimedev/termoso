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

#[tokio::test]
async fn existing_accounts_get_suite2_keys_at_next_sign_in() {
    let s = server_or_skip!();
    let email = unique_email("s2old");

    // Register the way clients did before suite 2: 32-byte secrets.
    let api = s.api();
    let (request, state) = opaque::client_registration_start(PASSWORD.as_bytes()).unwrap();
    let start = api
        .register_start(&RegisterStartRequest {
            opaque_request_v2: None,
            email: email.clone(),
            opaque_request: request,
            turnstile_token: None,
        })
        .await
        .unwrap();
    let out = opaque::client_registration_finish(
        state,
        PASSWORD.as_bytes(),
        &email,
        &start.opaque_response,
    )
    .unwrap();
    let export = out.export_key.to_vec();
    let kek = derive_key(&export, Label::AccountKek).unwrap();
    let pair = KeyPair::generate();
    let secret = SymmetricKey::from_bytes(pair.secret_bytes());
    let recovery = RecoveryKey::generate();
    let store = s.store();
    api.register_finish(&RegisterFinishRequest {
        opaque_upload_v2: None,
        email: email.clone(),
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
        },
        invite_token: None,
        sso_session: None,
    })
    .await
    .unwrap();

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
