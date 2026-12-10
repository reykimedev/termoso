//! User rows, profile mapping and the per-user security log.

use labterm_proto::account::{AccountKeys, UserProfile};
use sqlx::AssertSqlSafe;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ApiResult, Error};
use crate::events::{self, Event};
use crate::session;
use crate::state::AppState;

#[derive(Debug, Clone, FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub opaque_record: Option<Vec<u8>>,
    /// Suite 2 (P-384) OPAQUE record, next to `opaque_record` (#391).
    pub opaque_record2: Option<Vec<u8>>,
    pub public_key: String,
    pub wrapped_private_key: String,
    /// `wrapped_private_key` under the suite 2 account KEK; set exactly when
    /// `opaque_record2` is.
    pub wrapped_private_key2: Option<String>,
    pub recovery_wrapped_private_key: String,
    pub recovery_verifier_hash: String,
    pub key_version: i32,
    pub totp_secret: Option<Vec<u8>>,
    pub totp_enabled: bool,
    pub is_admin: bool,
    pub disabled: bool,
    pub created_at: OffsetDateTime,
    pub reset_scheduled_for: Option<OffsetDateTime>,
    pub presence_hidden: bool,
    pub avatar_tag: Option<String>,
    pub managed_by_team_id: Option<Uuid>,
    pub suite2_fingerprint: Option<String>,
}

const COLUMNS: &str =
    "id, email, email_verified, display_name, opaque_record, opaque_record2, public_key,
    wrapped_private_key, wrapped_private_key2, recovery_wrapped_private_key, recovery_verifier_hash, key_version, totp_secret, totp_enabled,
    is_admin, disabled, created_at, reset_scheduled_for, presence_hidden, avatar_tag,
    managed_by_team_id, suite2_fingerprint";

pub async fn by_id<'e, E>(db: E, id: Uuid) -> ApiResult<UserRow>
where
    E: sqlx::PgExecutor<'e>,
{
    sqlx::query_as::<_, UserRow>(AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM users WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| Error::not_found("User"))
}

pub async fn by_email<'e, E>(db: E, email: &str) -> ApiResult<Option<UserRow>>
where
    E: sqlx::PgExecutor<'e>,
{
    Ok(sqlx::query_as::<_, UserRow>(AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM users WHERE lower(email) = $1"
    )))
    .bind(email.to_lowercase())
    .fetch_optional(db)
    .await?)
}

/// Whether `user_id` has TOTP or at least one WebAuthn credential enrolled.
pub async fn mfa_enabled_for(state: &AppState, user_id: Uuid) -> ApiResult<bool> {
    let (on,): (bool,) = sqlx::query_as(
        "SELECT u.totp_enabled OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)
         FROM users u WHERE u.id = $1",
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await?;
    Ok(on)
}

/// "Security keys only" state of an account (docs/ACCOUNT_SECURITY_KEYS.md).
#[derive(Debug, Clone, Copy, Default)]
pub struct KeysOnly {
    /// Sign-in and step-up take only a hardware security key.
    pub on: bool,
    /// A waiting recovery-phrase reset may go ahead from this time on.
    pub recovery_ready_at: Option<OffsetDateTime>,
}

pub async fn keys_only<'e, E>(db: E, user_id: Uuid) -> ApiResult<KeysOnly>
where
    E: sqlx::PgExecutor<'e>,
{
    let (on, recovery_ready_at): (bool, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT security_keys_only, recovery_ready_at FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| Error::not_found("User"))?;
    Ok(KeysOnly {
        on,
        recovery_ready_at,
    })
}

/// SQL for "this stored passkey is synced" (backup eligible: it may live in
/// a password manager or cloud keychain, not only inside one hardware key).
pub const SYNCED_SQL: &str = "COALESCE((credential->'cred'->>'backup_eligible')::boolean, false)";

/// Whether any account holds the admin role.
pub async fn any_admin<'e, E>(db: E) -> ApiResult<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let (any,): (bool,) = sqlx::query_as("SELECT EXISTS (SELECT 1 FROM users WHERE is_admin)")
        .fetch_one(db)
        .await?;
    Ok(any)
}

/// Hardware security keys (not synced passkeys) the account has.
pub async fn hardware_key_count<'e, E>(db: E, user_id: Uuid) -> ApiResult<i64>
where
    E: sqlx::PgExecutor<'e>,
{
    let (n,): (i64,) = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT count(*) FROM webauthn_credentials WHERE user_id = $1 AND NOT {SYNCED_SQL}"
    )))
    .bind(user_id)
    .fetch_one(db)
    .await?;
    Ok(n)
}

pub async fn mfa_enabled(state: &AppState, user: &UserRow) -> ApiResult<bool> {
    if user.totp_enabled {
        return Ok(true);
    }
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM webauthn_credentials WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&state.db)
            .await?;
    Ok(n > 0)
}

pub fn profile(u: &UserRow, mfa_enabled: bool, is_owner: bool) -> UserProfile {
    UserProfile {
        id: u.id,
        email: u.email.clone(),
        email_verified: u.email_verified,
        display_name: u.display_name.clone(),
        created_at: u.created_at,
        is_admin: u.is_admin,
        is_owner,
        mfa_enabled,
        reset_scheduled_for: u.reset_scheduled_for,
        presence_hidden: u.presence_hidden,
        avatar: u.avatar_tag.clone(),
        managed_by_team_id: u.managed_by_team_id,
    }
}

/// Delete an account: revokes every session, drops the user row (the schema
/// cascades to devices, vault memberships, logs, bridges …), removes stored
/// log objects and tells people who shared vaults with the user. Callers
/// check that the user owns no teams first.
pub async fn delete(state: &AppState, user_id: Uuid) -> ApiResult<()> {
    let affected: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT vm2.user_id FROM vault_members vm JOIN vault_members vm2 ON vm2.vault_id = vm.vault_id
         WHERE vm.user_id = $1 AND vm2.user_id <> $1",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;
    let log_keys: Vec<(String,)> =
        sqlx::query_as("SELECT object_key FROM session_logs WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&state.db)
            .await?;
    session::revoke_all(state, user_id, None).await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await?;
    if let Some(storage) = &state.storage {
        for (k,) in log_keys {
            if let Err(e) = storage.delete(&k).await {
                tracing::warn!(error = %e, key = %k, "could not delete log object");
            }
        }
    }
    let user_ids: Vec<Uuid> = affected.into_iter().map(|(id,)| id).collect();
    if !user_ids.is_empty() {
        events::publish(
            state,
            Event::VaultsUpdated {
                user_ids: user_ids.clone(),
            },
        )
        .await?;
        events::publish(state, Event::TeamsUpdated { user_ids }).await?;
    }
    metrics::counter!("termoso_account_deletions_total").increment(1);
    Ok(())
}

/// Best-effort security notification to the account owner. Plain text, no
/// links to click, nothing to track; failures are logged, never surfaced.
pub async fn notify(state: &AppState, email: &str, subject: &str, text: &str) {
    let Some(mailer) = &state.mailer else {
        return;
    };
    let mut title = subject.to_string();
    if let Some(first) = title.get(..1) {
        title.replace_range(..1, &first.to_uppercase());
    }
    let msg = crate::mail::Email::new(format!("{}: {subject}", state.cfg.server_name), title)
        .paragraph(text)
        .note("If this was not you, sign in and review your security events.");
    if let Err(e) = mailer.send(email, &msg).await {
        tracing::warn!(error = %e, "could not send security notification");
    }
}

pub fn keys(u: &UserRow) -> AccountKeys {
    AccountKeys {
        public_key: u.public_key.clone(),
        wrapped_private_key: u.wrapped_private_key.clone(),
        wrapped_private_key2: u.wrapped_private_key2.clone(),
        key_version: u.key_version,
        suite2_fingerprint: u.suite2_fingerprint.clone(),
    }
}

/// Record a security event for the account owner to review.
pub async fn security_event(
    state: &AppState,
    user_id: Uuid,
    kind: &str,
    device_id: Option<Uuid>,
    ip: Option<&str>,
    user_agent: Option<&str>,
    details: Option<serde_json::Value>,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO security_events (user_id, kind, device_id, ip, user_agent, details) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(user_id)
    .bind(kind)
    .bind(device_id)
    .bind(ip)
    .bind(user_agent)
    .bind(details)
    .execute(&state.db)
    .await?;
    metrics::counter!("termoso_security_events_total", "kind" => kind.to_string()).increment(1);
    Ok(())
}

/// Create the personal vault for a fresh user inside `tx`.
pub async fn create_personal_vault(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    keys: &labterm_proto::auth::AccountKeysUpload,
) -> ApiResult<Uuid> {
    // A suite 2 personal vault key is bound to the vault id, so the client
    // picks it; a suite 1 key is not, and the server may.
    let suite = crate::routes::vaults::sealed_suite(&keys.personal_vault_sealed_key)?;
    let vault_id = match (suite, keys.personal_vault_id) {
        (_, Some(id)) => id,
        (2, None) => {
            return Err(Error::bad_request(
                "personal_vault_id is required with a suite 2 personal vault key",
            ));
        }
        (_, None) => Uuid::new_v4(),
    };
    let inserted = sqlx::query(
        "INSERT INTO vaults (id, kind, owner_id, name, suite) VALUES ($1, 'personal', $2, 'Personal', $3) ON CONFLICT (id) DO NOTHING",
    )
    .bind(vault_id)
    .bind(user_id)
    .bind(suite as i16)
    .execute(&mut **tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(Error::conflict("A vault with this id already exists"));
    }
    sqlx::query(
        "INSERT INTO vault_members (vault_id, user_id, role, sealed_key, key_version, added_by) VALUES ($1, $2, 'manager', $3, 1, $2)",
    )
    .bind(vault_id)
    .bind(user_id)
    .bind(&keys.personal_vault_sealed_key)
    .execute(&mut **tx)
    .await?;
    Ok(vault_id)
}
