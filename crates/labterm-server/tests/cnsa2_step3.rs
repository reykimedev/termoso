//! CNSA 2.0 step 3 (docs/CNSA2.md): server secrets move from envelope v1
//! to v2 (AES-256-GCM), token hashes from BLAKE3 to SHA-384; old ones keep
//! working.

mod common;

use common::*;
use labterm_crypto::aead::{self, Aad};
use labterm_crypto::suite2;
use labterm_server::util::{hash_token, hash_token_v1};
use reqwest::{Method, StatusCode};
use uuid::Uuid;

#[tokio::test]
async fn v1_server_secrets_are_resealed_as_v2() {
    let Some(s) = server().await else { return };
    let state = &s.state;
    let purpose = format!("test-reseal-{}", Uuid::new_v4());
    let old = aead::encrypt_v1(&state.master_key, &Aad::server(&purpose), b"secret pem").unwrap();
    sqlx::query(
        "INSERT INTO server_keys (purpose, public_key, private_key_enc) VALUES ($1, 'x', $2)",
    )
    .bind(&purpose)
    .bind(&old)
    .execute(&state.db)
    .await
    .unwrap();
    // v1 still opens before the re-seal.
    assert_eq!(state.decrypt_secret(&purpose, &old).unwrap(), b"secret pem");

    assert!(labterm_server::reseal::run(state).await.unwrap() >= 1);
    let (now,): (Vec<u8>,) =
        sqlx::query_as("SELECT private_key_enc FROM server_keys WHERE purpose = $1")
            .bind(&purpose)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(now[0], suite2::ENVELOPE_V2);
    assert_eq!(state.decrypt_secret(&purpose, &now).unwrap(), b"secret pem");
    // New secrets are v2 from the start.
    assert_eq!(
        state.encrypt_secret(&purpose, b"x").unwrap()[0],
        suite2::ENVELOPE_V2
    );
    sqlx::query("DELETE FROM server_keys WHERE purpose = $1")
        .bind(&purpose)
        .execute(&state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn sessions_with_blake3_hashes_still_work_and_move_to_sha384() {
    let Some(s) = server().await else { return };
    let u = register(s, &unique_email("s3hash"), "pw-step3-hashes1").await;
    let token = u.token();
    let db = &s.state.db;
    // A session as an older server stored it.
    sqlx::query("UPDATE sessions SET token_hash = $2 WHERE token_hash = $1")
        .bind(hash_token(token))
        .bind(hash_token_v1(token))
        .execute(db)
        .await
        .unwrap();
    s.state
        .cache
        .del(&format!("sess:{}", hash_token(token)))
        .await
        .unwrap();
    s.expect_status(Method::GET, "/account", Some(token), NOBODY, StatusCode::OK)
        .await;
    let (stored,): (String,) =
        sqlx::query_as("SELECT token_hash FROM sessions WHERE token_hash = ANY($1)")
            .bind(vec![hash_token(token), hash_token_v1(token)])
            .fetch_one(db)
            .await
            .unwrap();
    assert_eq!(stored, hash_token(token));
    assert_eq!(stored.len(), 96);
}
