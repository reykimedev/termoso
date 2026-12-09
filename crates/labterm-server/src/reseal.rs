//! Moves server secrets sealed with the master key from envelope v1
//! (XChaCha20-Poly1305) to envelope v2 (AES-256-GCM, CNSA 2.0; see
//! `docs/CNSA2.md`). Runs once at start; reads keep accepting v1, so a
//! row it misses still works and is picked up on the next start.

use labterm_crypto::aead::Aad;
use labterm_crypto::suite2;

use crate::state::AppState;

/// One column of sealed secrets: `select` gives (key, AAD purpose, value)
/// for v1 rows, `update` sets `$2` where the key is `$1` and the value is
/// still `$3`.
struct Column {
    name: &'static str,
    select: &'static str,
    update: &'static str,
}

const COLUMNS: &[Column] = &[
    Column {
        name: "server_secrets.value",
        select: "SELECT name, name, value FROM server_secrets WHERE get_byte(value, 0) = 1",
        update: "UPDATE server_secrets SET value = $2 WHERE name = $1 AND value = $3",
    },
    Column {
        name: "server_keys.private_key_enc",
        select: "SELECT purpose, purpose, private_key_enc FROM server_keys
                 WHERE get_byte(private_key_enc, 0) = 1",
        update: "UPDATE server_keys SET private_key_enc = $2 WHERE purpose = $1 AND private_key_enc = $3",
    },
    Column {
        name: "team_webhooks.secret_enc",
        select: "SELECT id::text, 'webhook-secret', secret_enc FROM team_webhooks
                 WHERE get_byte(secret_enc, 0) = 1",
        update: "UPDATE team_webhooks SET secret_enc = $2 WHERE id::text = $1 AND secret_enc = $3",
    },
    Column {
        name: "team_idp.client_secret_enc",
        select: "SELECT team_id::text, 'team_idp', client_secret_enc FROM team_idp
                 WHERE client_secret_enc IS NOT NULL AND get_byte(client_secret_enc, 0) = 1",
        update: "UPDATE team_idp SET client_secret_enc = $2
                 WHERE team_id::text = $1 AND client_secret_enc = $3",
    },
    Column {
        name: "users.totp_secret",
        select: "SELECT id::text, 'totp', totp_secret FROM users
                 WHERE totp_secret IS NOT NULL AND get_byte(totp_secret, 0) = 1",
        update: "UPDATE users SET totp_secret = $2 WHERE id::text = $1 AND totp_secret = $3",
    },
    Column {
        name: "team_ssh_cas.private_key_enc",
        select: "SELECT team_id::text, 'team_ssh_ca:' || team_id::text, private_key_enc
                 FROM team_ssh_cas WHERE get_byte(private_key_enc, 0) = 1",
        update: "UPDATE team_ssh_cas SET private_key_enc = $2
                 WHERE team_id::text = $1 AND private_key_enc = $3",
    },
];

/// Re-seal every v1 secret. Returns how many rows changed.
pub async fn run(state: &AppState) -> anyhow::Result<usize> {
    let mut done = 0;
    for c in COLUMNS {
        let rows: Vec<(String, String, Vec<u8>)> =
            sqlx::query_as(c.select).fetch_all(&state.db).await?;
        for (key, purpose, old) in rows {
            let aad = Aad::server(&purpose);
            let plain = zeroize::Zeroizing::new(
                suite2::decrypt_any(&state.master_key, &aad, &old)
                    .map_err(|e| anyhow::anyhow!("cannot open {} {key}: {e}", c.name))?,
            );
            let new = suite2::encrypt(&state.master_key, &aad, &plain)?;
            // A concurrent change wins; that row is then already v2.
            let r = sqlx::query(c.update)
                .bind(&key)
                .bind(&new)
                .bind(&old)
                .execute(&state.db)
                .await?;
            done += r.rows_affected() as usize;
        }
    }
    Ok(done)
}

/// [`run`] for server start: logs the outcome, never fails the start.
pub async fn run_at_start(state: AppState) {
    match run(&state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(rows = n, "re-sealed server secrets with AES-256-GCM"),
        Err(e) => tracing::warn!(error = %e, "re-sealing server secrets failed"),
    }
}
