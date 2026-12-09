//! CNSA 2.0 step 4 (docs/CNSA2.md): vaults carry a key suite. Suite 2
//! vaults hold only ML-KEM-1024 sealed keys bound to a client-chosen id,
//! and a rotation may move a suite 1 vault to suite 2, never back.

mod common;

use common::*;
use labterm_crypto::keys::{KeyPair, SymmetricKey};
use labterm_crypto::sealed;
use labterm_crypto::suite2::{AccountSecret, KemPublicKey};
use labterm_proto::vault::{
    CreateVaultRequest, RotateVaultKeyRequest, SealedKeyFor, Vault, VaultList, VaultMemberUpsert,
    VaultRole,
};
use reqwest::{Method, StatusCode};
use uuid::Uuid;

fn secret_of(u: &User) -> AccountSecret {
    let mut me = AccountSecret {
        key_pair: KeyPair::from_secret_bytes(&u.keypair.secret_bytes()).unwrap(),
        seed: None,
    };
    me.ensure_seed();
    me
}

fn kem(me: &AccountSecret) -> KemPublicKey {
    me.seed.as_ref().unwrap().kem().unwrap().public()
}

async fn team(s: &TestServer, owner: &User) -> Uuid {
    let team: serde_json::Value = s
        .json(
            Method::POST,
            "/teams",
            Some(owner.token()),
            Some(&serde_json::json!({ "name": "Suite 2" })),
        )
        .await;
    team["id"].as_str().unwrap().parse().unwrap()
}

async fn listed(s: &TestServer, u: &User, id: Uuid) -> Vault {
    let list: VaultList = s
        .json::<(), _>(Method::GET, "/vaults", Some(u.token()), None)
        .await;
    list.vaults.into_iter().find(|v| v.id == id).unwrap()
}

#[tokio::test]
async fn suite2_vaults_hold_only_suite2_keys() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("s2-owner"), "pw-owner-1234567").await;
    let team_id = team(s, &owner).await;
    let me = secret_of(&owner);
    let key = SymmetricKey::generate();
    let id = Uuid::new_v4();
    let sealed_key = sealed::seal_vault_key_v2(&kem(&me), &id.to_string(), &key).unwrap();
    let member = |sealed_key: String| VaultMemberUpsert {
        user_id: owner.id(),
        role: VaultRole::Manager,
        sealed_key,
    };

    // A suite 2 vault needs its id from the client.
    s.expect_status(
        Method::POST,
        &format!("/teams/{team_id}/vaults"),
        Some(owner.token()),
        Some(&CreateVaultRequest {
            id: None,
            name: "PQ".into(),
            members: vec![member(sealed_key.clone())],
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let vault: Vault = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                id: Some(id),
                name: "PQ".into(),
                members: vec![member(sealed_key.clone())],
            }),
        )
        .await;
    assert_eq!((vault.id, vault.suite), (id, 2));
    let got = listed(s, &owner, id).await;
    assert_eq!(got.suite, 2);
    assert_eq!(got.sealed_key.as_deref(), Some(sealed_key.as_str()));
    let (opened, format) = sealed::open_vault_key_for(&me, &id.to_string(), &sealed_key).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    assert!(format.is_suite2());

    // The same id again is a conflict, not a second vault.
    s.expect_status(
        Method::POST,
        &format!("/teams/{team_id}/vaults"),
        Some(owner.token()),
        Some(&CreateVaultRequest {
            id: Some(id),
            name: "Again".into(),
            members: vec![member(sealed_key.clone())],
        }),
        StatusCode::CONFLICT,
    )
    .await;

    // A suite 1 copy is refused in a suite 2 vault, also as my own reseal.
    let v1 = sealed::seal_vault_key(owner.keypair.public(), &key).unwrap();
    s.expect_status(
        Method::PUT,
        &format!("/vaults/{id}/my-key"),
        Some(owner.token()),
        Some(&serde_json::json!({ "key_version": 1, "sealed_key": v1 })),
        StatusCode::BAD_REQUEST,
    )
    .await;
    // So is a rotation back to suite 1.
    s.expect_status(
        Method::POST,
        &format!("/vaults/{id}/rotate-key"),
        Some(owner.token()),
        Some(&RotateVaultKeyRequest {
            base_key_version: 1,
            members: vec![SealedKeyFor {
                user_id: owner.id(),
                sealed_key: v1,
            }],
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;

    // Mixed suites in one request are refused; bogus lengths still are.
    for sealed in [
        labterm_crypto::encoding::b64(&[7u8; 1000]),
        sealed::seal_vault_key(owner.keypair.public(), &key).unwrap(),
    ] {
        s.expect_status(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                id: Some(Uuid::new_v4()),
                name: "Mixed".into(),
                members: vec![member(sealed), {
                    let mut m = member(sealed_key.clone());
                    m.user_id = Uuid::new_v4();
                    m
                }],
            }),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
}

#[tokio::test]
async fn rotation_moves_a_vault_to_suite2() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("s2-rot"), "pw-owner-1234567").await;
    let team_id = team(s, &owner).await;
    let me = secret_of(&owner);
    let key = SymmetricKey::generate();
    let vault: Vault = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                id: None,
                name: "Old".into(),
                members: vec![VaultMemberUpsert {
                    user_id: owner.id(),
                    role: VaultRole::Manager,
                    sealed_key: sealed::seal_vault_key(owner.keypair.public(), &key).unwrap(),
                }],
            }),
        )
        .await;
    assert_eq!(vault.suite, 1);
    let new_key = SymmetricKey::generate();
    let _: serde_json::Value = s
        .json(
            Method::POST,
            &format!("/vaults/{}/rotate-key", vault.id),
            Some(owner.token()),
            Some(&RotateVaultKeyRequest {
                base_key_version: 1,
                members: vec![SealedKeyFor {
                    user_id: owner.id(),
                    sealed_key: sealed::seal_vault_key_v2(
                        &kem(&me),
                        &vault.id.to_string(),
                        &new_key,
                    )
                    .unwrap(),
                }],
            }),
        )
        .await;
    let got = listed(s, &owner, vault.id).await;
    assert_eq!((got.suite, got.key_version), (2, 2));
    let (k, _) = sealed::open_vault_key_for(
        &me,
        &vault.id.to_string(),
        got.sealed_key.as_deref().unwrap(),
    )
    .unwrap();
    assert_eq!(k.as_bytes(), new_key.as_bytes());
}
