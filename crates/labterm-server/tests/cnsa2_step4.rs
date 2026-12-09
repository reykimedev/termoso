//! CNSA 2.0 step 4a (docs/CNSA2.md): the server stores suite 2 sealed vault
//! keys (ML-KEM-1024, 1617 bytes) next to suite 1 ones.

mod common;

use common::*;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::sealed;
use labterm_crypto::suite2::AccountSecret;
use labterm_proto::vault::{CreateVaultRequest, Vault, VaultMemberUpsert, VaultRole};
use reqwest::{Method, StatusCode};
use uuid::Uuid;

#[tokio::test]
async fn suite2_sealed_vault_keys_are_stored() {
    let Some(s) = server().await else { return };
    let owner = register(s, &unique_email("s2-owner"), "pw-owner-1234567").await;
    let team: serde_json::Value = s
        .json(
            Method::POST,
            "/teams",
            Some(owner.token()),
            Some(&serde_json::json!({ "name": "Suite 2" })),
        )
        .await;
    let team_id: Uuid = team["id"].as_str().unwrap().parse().unwrap();

    let mut me = AccountSecret {
        key_pair: labterm_crypto::keys::KeyPair::from_secret_bytes(&owner.keypair.secret_bytes())
            .unwrap(),
        seed: None,
    };
    me.ensure_seed();
    let kem = me.seed.as_ref().unwrap().kem().unwrap().public();
    let key = SymmetricKey::generate();
    // The vault id is assigned by the server, so the test seals to a key
    // bound to a placeholder first and only checks storage; binding is
    // covered in labterm-crypto and labterm-core.
    let sealed_key = sealed::seal_vault_key_v2(&kem, "placeholder", &key).unwrap();
    let vault: Vault = s
        .json(
            Method::POST,
            &format!("/teams/{team_id}/vaults"),
            Some(owner.token()),
            Some(&CreateVaultRequest {
                name: "PQ".into(),
                members: vec![VaultMemberUpsert {
                    user_id: owner.id(),
                    role: VaultRole::Manager,
                    sealed_key: sealed_key.clone(),
                }],
            }),
        )
        .await;
    let list: labterm_proto::vault::VaultList = s
        .json::<(), _>(Method::GET, "/vaults", Some(owner.token()), None)
        .await;
    let got = list.vaults.iter().find(|v| v.id == vault.id).unwrap();
    assert_eq!(got.sealed_key.as_deref(), Some(sealed_key.as_str()));
    let (opened, format) = sealed::open_vault_key_for(&me, "placeholder", &sealed_key).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    assert!(format.is_suite2());

    // Lengths that are neither suite 1 nor suite 2 are still refused.
    let bogus = labterm_crypto::encoding::b64(&[7u8; 1000]);
    s.expect_status(
        Method::POST,
        &format!("/teams/{team_id}/vaults"),
        Some(owner.token()),
        Some(&CreateVaultRequest {
            name: "Bogus".into(),
            members: vec![VaultMemberUpsert {
                user_id: owner.id(),
                role: VaultRole::Manager,
                sealed_key: bogus,
            }],
        }),
        StatusCode::BAD_REQUEST,
    )
    .await;
}
