//! SSH login grants: the signed login grant log of a vault, members' signed
//! key lists, enrolled hosts, and the answer a host gets at each login.
//!
//! The server stores what managers and members signed and never signs
//! anything itself. It replays the log on every append
//! (`labterm_crypto::loginlog`) to refuse what a host would reject anyway,
//! and it may *remove* from a host's answer (keys of a revoked device,
//! people who left the vault) but can't add to it: `labterm-keys` verifies
//! every entry, key list and checkpoint against the pins it got at setup.

use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, header};
use labterm_crypto::encoding::{unb64, unb64_array};
use labterm_crypto::loginlog::{
    CLOCK_SKEW, Checkpoint, KeyList, LoginBody, LoginEntry, LoginState, Pin, valid_login_name,
};
use labterm_crypto::memberlog::{LogHead, Suite2Keys};
use labterm_crypto::signing::AccountIdentity;
use labterm_proto::login::*;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sqlx::{PgExecutor, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit;
use crate::error::{ApiResult, Error, NoContent};
use crate::extract::{Auth, Client, Json as Body};
use crate::ratelimit;
use crate::routes::bridges;
use crate::routes::collections::{check_identity, check_suite2_keys};
use crate::routes::sshid::live_keys;
use crate::routes::vaults::{self, Access};
use crate::state::AppState;
use crate::util::{hash_token, random_token};

/// Host answers per enrolled host: sshd asks at every login attempt, and
/// `labterm-keys` answers from its cache for 60 s in between.
const HOST_KEYS: ratelimit::Limit = ratelimit::Limit {
    name: "login_host",
    max: 120,
    window: Duration::from_secs(60),
};
/// Enrollment code guesses per IP.
const REDEEM_IP: ratelimit::Limit = ratelimit::Limit {
    name: "login_redeem",
    max: 10,
    window: Duration::from_secs(600),
};
/// A checkpoint must be about now, not replayed from long ago.
const CHECKPOINT_MAX_AGE: u64 = 3600;

fn now_secs() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)
}

fn bad(e: impl std::fmt::Display) -> Error {
    Error::bad_request(e.to_string())
}

fn parse<T: DeserializeOwned>(v: &serde_json::Value, what: &str) -> ApiResult<T> {
    if serde_json::to_vec(v).map_or(usize::MAX, |b| b.len()) > MAX_LOGIN_ITEM_BYTES {
        return Err(Error::too_large(format!("{what} too large")));
    }
    serde_json::from_value(v.clone())
        .map_err(|e| Error::bad_request(format!("Malformed {what}: {e}")))
}

fn user_uuid(s: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| Error::bad_request("Log names an unknown account"))
}

/// Any member of the vault whose key is sealed to them (personal or team).
async fn vault_access(state: &AppState, auth: &Auth, vault_id: Uuid) -> ApiResult<Access> {
    if !bridges::in_scope(state, auth, vault_id).await? {
        return Err(Error::forbidden("Not in this token's scope"));
    }
    let a = vaults::access(&state.db, vault_id, auth.user_id()).await?;
    if a.pending {
        return Err(Error::forbidden("No access to this vault"));
    }
    Ok(a)
}

async fn stored_entries<'e, E: PgExecutor<'e>>(
    db: E,
    vault_id: Uuid,
) -> ApiResult<Vec<serde_json::Value>> {
    let rows: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT entry FROM login_log WHERE vault_id = $1 ORDER BY seq")
            .bind(vault_id)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().map(|(e,)| e).collect())
}

async fn checkpoints<'e, E: PgExecutor<'e>>(
    db: E,
    vault_id: Uuid,
) -> ApiResult<Vec<serde_json::Value>> {
    let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
        "SELECT checkpoint FROM login_checkpoints WHERE vault_id = $1 ORDER BY author",
    )
    .bind(vault_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(|(e,)| e).collect())
}

/// Replay a whole stored log from its own first entry.
fn replay(vault_id: Uuid, entries: &[LoginEntry]) -> ApiResult<LoginState> {
    let first = entries
        .first()
        .ok_or_else(|| Error::not_found("login grant log"))?;
    let genesis = first.hash();
    let pin = Pin {
        vault_id: vault_id.to_string(),
        genesis,
        head: LogHead {
            seq: 0,
            hash: genesis,
        },
    };
    LoginState::replay(&pin, entries).map_err(bad)
}

async fn load_state<'e, E: PgExecutor<'e>>(db: E, vault_id: Uuid) -> ApiResult<LoginState> {
    let stored = stored_entries(db, vault_id).await?;
    let entries: Vec<LoginEntry> = stored
        .iter()
        .map(|v| parse(v, "log entry"))
        .collect::<ApiResult<_>>()?;
    replay(vault_id, &entries)
}

async fn registered_identity<'e, E: PgExecutor<'e>>(
    db: E,
    user_id: Uuid,
) -> ApiResult<AccountIdentity> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT public_key, sign_public_key FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    let Some((pk, Some(sk))) = row else {
        return Err(Error::bad_request(
            "Publish your signing key first (PUT /account/signing-key)",
        ));
    };
    Ok(AccountIdentity {
        box_public: unb64_array(&pk).map_err(bad)?,
        sign_public: unb64_array(&sk).map_err(bad)?,
    })
}

/// The account's registered suite 2 keys, if it has published them.
async fn registered_suite2<'e, E: PgExecutor<'e>>(
    db: E,
    user_id: Uuid,
) -> ApiResult<Option<Suite2Keys>> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT suite2_kem_public, suite2_sign_public FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    Ok(match row {
        Some((Some(kem), Some(sign))) => Some(Suite2Keys {
            kem: unb64(&kem).map_err(bad)?,
            sign: unb64(&sign).map_err(bad)?,
        }),
        _ => None,
    })
}

/// Checks on new entries beyond what the replay enforces: the caller wrote
/// them, and people the log signs in are vault members with their
/// registered keys.
async fn check_new_entries(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    auth: &Auth,
    entries: &[LoginEntry],
) -> ApiResult<()> {
    let me = auth.user_id().to_string();
    for e in entries {
        if e.author != me {
            return Err(Error::forbidden("Log entries must be your own"));
        }
        let named = match &e.body {
            LoginBody::Create { identity } => Some((&e.author, identity)),
            LoginBody::AddMember { user_id, identity } | LoginBody::ReKey { user_id, identity } => {
                Some((user_id, identity))
            }
            LoginBody::SwitchToSuite2 { keys } => {
                check_suite2_keys(tx, &e.author, keys).await?;
                None
            }
            LoginBody::SetSuite2Keys { user_id, keys } => {
                check_suite2_keys(tx, user_id, keys).await?;
                None
            }
            _ => None,
        };
        if let Some((user_id, identity)) = named {
            check_identity(tx, user_id, identity).await?;
            let a = vaults::access(&mut **tx, vault_id, user_uuid(user_id)?).await;
            if a.map(|a| a.pending).unwrap_or(true) {
                return Err(Error::bad_request(
                    "Only members of the vault can have login grants",
                ));
            }
        }
    }
    Ok(())
}

fn kind(b: &LoginBody) -> &'static str {
    match b {
        LoginBody::Create { .. } => "create",
        LoginBody::AddMember { .. } => "add_member",
        LoginBody::ReKey { .. } => "rekey",
        LoginBody::RemoveMember { .. } => "remove_member",
        LoginBody::AddManager { .. } => "add_manager",
        LoginBody::RemoveManager { .. } => "remove_manager",
        LoginBody::AddToGroup { .. } => "add_to_group",
        LoginBody::RemoveFromGroup { .. } => "remove_from_group",
        LoginBody::SetLoginNames { .. } => "set_login_names",
        LoginBody::ApproveSecurityKey { .. } => "approve_security_key",
        LoginBody::RevokeSecurityKey { .. } => "revoke_security_key",
        LoginBody::SetHostLabels { .. } => "set_host_labels",
        LoginBody::RemoveHost { .. } => "remove_host",
        LoginBody::SetHostOwner { .. } => "set_host_owner",
        LoginBody::RemoveHostOwner { .. } => "remove_host_owner",
        LoginBody::PutGrant { .. } => "put_grant",
        LoginBody::RemoveGrant { .. } => "remove_grant",
        LoginBody::TempGrant { .. } => "temp_grant",
        LoginBody::Approve { .. } => "approve",
        LoginBody::SwitchToSuite2 { .. } => "switch_suite2",
        LoginBody::SetSuite2Keys { .. } => "set_suite2_keys",
    }
}

#[utoipa::path(get, path = "/api/v1/vaults/{id}/login-log", tag = "login",
    params(("id" = Uuid, Path)), responses((status = 200, body = LoginLog)))]
pub async fn get_log(
    State(state): State<AppState>,
    auth: Auth,
    Path(vault_id): Path<Uuid>,
) -> ApiResult<Json<LoginLog>> {
    vault_access(&state, &auth, vault_id).await?;
    Ok(Json(LoginLog {
        entries: stored_entries(&state.db, vault_id).await?,
        checkpoints: checkpoints(&state.db, vault_id).await?,
    }))
}

#[utoipa::path(post, path = "/api/v1/vaults/{id}/login-log", tag = "login",
    params(("id" = Uuid, Path)),
    request_body = AppendLoginLogRequest, responses((status = 200, body = LoginLog)))]
pub async fn append_log(
    State(state): State<AppState>,
    auth: Auth,
    Path(vault_id): Path<Uuid>,
    Body(req): Body<AppendLoginLogRequest>,
) -> ApiResult<Json<LoginLog>> {
    if req.entries.is_empty() || req.entries.len() > MAX_LOGIN_APPEND {
        return Err(Error::bad_request(format!(
            "Send 1 to {MAX_LOGIN_APPEND} entries"
        )));
    }
    let new: Vec<LoginEntry> = req
        .entries
        .iter()
        .map(|v| parse(v, "log entry"))
        .collect::<ApiResult<_>>()?;
    let a = vault_access(&state, &auth, vault_id).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query("INSERT INTO login_logs (vault_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(vault_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT 1 FROM login_logs WHERE vault_id = $1 FOR UPDATE")
        .bind(vault_id)
        .execute(&mut *tx)
        .await?;
    let stored = stored_entries(&mut *tx, vault_id).await?;
    if stored.len() + new.len() > MAX_LOGIN_LOG_LEN {
        return Err(Error::too_large("The login grant log is full"));
    }
    let mut all: Vec<LoginEntry> = stored
        .iter()
        .map(|v| parse(v, "log entry"))
        .collect::<ApiResult<_>>()?;
    let first_new = all.len();
    all.extend(new.iter().cloned());
    replay(vault_id, &all)?;
    check_new_entries(&mut tx, vault_id, &auth, &all[first_new..]).await?;
    for (i, v) in req.entries.iter().enumerate() {
        sqlx::query("INSERT INTO login_log (vault_id, seq, entry) VALUES ($1, $2, $3)")
            .bind(vault_id)
            .bind(i64::try_from(first_new + i).map_err(bad)?)
            .bind(v)
            .execute(&mut *tx)
            .await?;
    }
    if let Some(team_id) = a.team_id {
        let kinds: Vec<&str> = new.iter().map(|e| kind(&e.body)).collect();
        audit::record(
            &mut *tx,
            audit::Entry::new(team_id, &auth, "login_grants.changed")
                .vault(vault_id)
                .details(serde_json::json!({ "entries": kinds })),
        )
        .await;
    }
    tx.commit().await?;
    Ok(Json(LoginLog {
        entries: stored_entries(&state.db, vault_id).await?,
        checkpoints: checkpoints(&state.db, vault_id).await?,
    }))
}

#[utoipa::path(post, path = "/api/v1/vaults/{id}/login-log/checkpoints", tag = "login",
    params(("id" = Uuid, Path)),
    request_body = PutCheckpointRequest, responses((status = 204)))]
pub async fn put_checkpoint(
    State(state): State<AppState>,
    auth: Auth,
    Path(vault_id): Path<Uuid>,
    Body(req): Body<PutCheckpointRequest>,
) -> ApiResult<NoContent> {
    vault_access(&state, &auth, vault_id).await?;
    let cp: Checkpoint = parse(&req.checkpoint, "checkpoint")?;
    if cp.author != auth.user_id().to_string() {
        return Err(Error::forbidden("Checkpoints must be your own"));
    }
    let st = load_state(&state.db, vault_id).await?;
    let now = now_secs();
    if cp.time + CHECKPOINT_MAX_AGE < now {
        return Err(Error::bad_request("Checkpoint is too old"));
    }
    // Checks the signature, that the author manages the log, that the head
    // is one this log has, and that the time isn't in the future.
    st.freshness(
        std::slice::from_ref(&cp),
        now,
        CHECKPOINT_MAX_AGE + CLOCK_SKEW,
    )
    .map_err(bad)?;
    sqlx::query(
        "INSERT INTO login_checkpoints (vault_id, author, signed_at, checkpoint) VALUES ($1, $2, $3, $4)
         ON CONFLICT (vault_id, author) DO UPDATE
            SET signed_at = EXCLUDED.signed_at, checkpoint = EXCLUDED.checkpoint
            WHERE login_checkpoints.signed_at < EXCLUDED.signed_at",
    )
    .bind(vault_id)
    .bind(auth.user_id())
    .bind(i64::try_from(cp.time).map_err(bad)?)
    .bind(&req.checkpoint)
    .execute(&state.db)
    .await?;
    Ok(NoContent)
}

#[utoipa::path(put, path = "/api/v1/account/sshid/key-list", tag = "login",
    request_body = PutKeyListRequest, responses((status = 204)))]
pub async fn put_key_list(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<PutKeyListRequest>,
) -> ApiResult<NoContent> {
    let list: KeyList = parse(&req.key_list, "key list")?;
    let identity = registered_identity(&state.db, auth.user_id()).await?;
    let me = auth.user_id().to_string();
    let keys = list.verify(&me, &identity, now_secs()).map_err(bad)?;
    // Once the account has suite 2 keys its lists must carry an ML-DSA-87
    // signature by them too: logs that switched to suite 2 take only that.
    match (
        registered_suite2(&state.db, auth.user_id()).await?,
        &list.pq_signature,
    ) {
        (Some(s2), _) => {
            list.verify_suite2(&me, &s2, now_secs()).map_err(bad)?;
        }
        (None, Some(_)) => {
            return Err(Error::bad_request(
                "Publish your post-quantum keys before signing key lists with them",
            ));
        }
        (None, None) => {}
    }
    if keys.len() != list.keys.len() {
        return Err(Error::bad_request("Key list holds a malformed key"));
    }
    let live = live_keys(&state.db, auth.user_id()).await?;
    if keys.iter().any(|k| !live.contains(&k.line())) {
        return Err(Error::bad_request(
            "Key list holds a key this account doesn't publish",
        ));
    }
    let version = i64::try_from(list.version).map_err(bad)?;
    let res = sqlx::query(
        "INSERT INTO ssh_id_key_lists (user_id, version, key_list) VALUES ($1, $2, $3)
         ON CONFLICT (user_id) DO UPDATE
            SET version = EXCLUDED.version, key_list = EXCLUDED.key_list, updated_at = now()
            WHERE ssh_id_key_lists.version < EXCLUDED.version",
    )
    .bind(auth.user_id())
    .bind(version)
    .bind(&req.key_list)
    .execute(&state.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(Error::conflict("A newer key list is already stored"));
    }
    Ok(NoContent)
}

/// The caller manages the vault's login grant log.
async fn require_manager(state: &AppState, auth: &Auth, vault_id: Uuid) -> ApiResult<Access> {
    let a = vault_access(state, auth, vault_id).await?;
    let st = load_state(&state.db, vault_id).await?;
    if !st
        .member(&auth.user_id().to_string())
        .is_some_and(|m| m.manager)
    {
        return Err(Error::forbidden(
            "Only managers of the login grants enroll hosts",
        ));
    }
    Ok(a)
}

#[utoipa::path(post, path = "/api/v1/vaults/{id}/hosts/enroll", tag = "login",
    params(("id" = Uuid, Path)), responses((status = 200, body = EnrollHostResponse)))]
pub async fn enroll(
    State(state): State<AppState>,
    auth: Auth,
    Path(vault_id): Path<Uuid>,
) -> ApiResult<Json<EnrollHostResponse>> {
    let a = require_manager(&state, &auth, vault_id).await?;
    let host_id = Uuid::new_v4();
    let code = random_token();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO enrolled_hosts (id, vault_id, code_hash, code_expires_at, created_by)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4), $5)",
    )
    .bind(host_id)
    .bind(vault_id)
    .bind(hash_token(&code))
    .bind(ENROLL_CODE_SECS as f64)
    .bind(auth.user_id())
    .execute(&mut *tx)
    .await?;
    if let Some(team_id) = a.team_id {
        audit::record(
            &mut *tx,
            audit::Entry::new(team_id, &auth, "login_grants.host_enrolled")
                .vault(vault_id)
                .details(serde_json::json!({ "host_id": host_id })),
        )
        .await;
    }
    tx.commit().await?;
    Ok(Json(EnrollHostResponse {
        host_id,
        code,
        expires_in: ENROLL_CODE_SECS,
    }))
}

#[utoipa::path(post, path = "/api/v1/hosts/enroll/redeem", tag = "login",
    request_body = RedeemEnrollmentRequest,
    responses((status = 200, body = RedeemEnrollmentResponse)))]
pub async fn redeem(
    State(state): State<AppState>,
    client: Client,
    Body(req): Body<RedeemEnrollmentRequest>,
) -> ApiResult<Json<RedeemEnrollmentResponse>> {
    ratelimit::check_ip(&state, REDEEM_IP, client.ip.as_deref()).await?;
    if req.code.len() > 128 {
        return Err(Error::bad_request("Malformed code"));
    }
    let token = random_token();
    let row: Option<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE enrolled_hosts SET token_hash = $2, code_hash = NULL, code_expires_at = NULL
         WHERE code_hash = ANY($1) AND code_expires_at > now() AND revoked_at IS NULL AND token_hash IS NULL
         RETURNING id, vault_id",
    )
    .bind(crate::util::token_hashes(&req.code))
    .bind(hash_token(&token))
    .fetch_optional(&state.db)
    .await?;
    let (host_id, vault_id) =
        row.ok_or_else(|| Error::forbidden("This code is unknown, used or expired"))?;
    Ok(Json(RedeemEnrollmentResponse {
        host_id,
        vault_id,
        token,
    }))
}

#[utoipa::path(delete, path = "/api/v1/enrolled-hosts/{id}", tag = "login",
    params(("id" = Uuid, Path)), responses((status = 204)))]
pub async fn revoke(
    State(state): State<AppState>,
    auth: Auth,
    Path(host_id): Path<Uuid>,
) -> ApiResult<NoContent> {
    let row: Option<(Uuid,)> = sqlx::query_as("SELECT vault_id FROM enrolled_hosts WHERE id = $1")
        .bind(host_id)
        .fetch_optional(&state.db)
        .await?;
    let (vault_id,) = row.ok_or_else(|| Error::not_found("enrolled host"))?;
    let a = require_manager(&state, &auth, vault_id).await?;
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE enrolled_hosts SET revoked_at = now(), token_hash = NULL, code_hash = NULL
         WHERE id = $1",
    )
    .bind(host_id)
    .execute(&mut *tx)
    .await?;
    if let Some(team_id) = a.team_id {
        audit::record(
            &mut *tx,
            audit::Entry::new(team_id, &auth, "login_grants.host_revoked")
                .vault(vault_id)
                .details(serde_json::json!({ "host_id": host_id })),
        )
        .await;
    }
    tx.commit().await?;
    Ok(NoContent)
}

/// `?user=<unix user>&after=<seq>`
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct HostKeysQuery {
    /// The Unix user sshd asks about (logged, not used to filter).
    pub user: String,
    /// Highest seq the host has; only later entries are sent.
    #[serde(default)]
    pub after: Option<u64>,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

#[utoipa::path(get, path = "/api/v1/hosts/{id}/keys", tag = "login",
    params(("id" = Uuid, Path), HostKeysQuery),
    responses((status = 200, body = HostKeysResponse)))]
pub async fn host_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(host_id): Path<Uuid>,
    Query(q): Query<HostKeysQuery>,
) -> ApiResult<Json<HostKeysResponse>> {
    let token = bearer(&headers).ok_or_else(Error::unauthorized)?;
    if token.len() > 128 || !valid_login_name(&q.user) {
        return Err(Error::bad_request("Malformed request"));
    }
    ratelimit::check(&state, HOST_KEYS, &host_id.to_string()).await?;
    let row: Option<(Uuid,)> = sqlx::query_as(
        // Also moves a pre-SHA-384 hash to the current one.
        "UPDATE enrolled_hosts SET last_seen_at = now(), token_hash = $3
         WHERE id = $1 AND token_hash = ANY($2) AND revoked_at IS NULL RETURNING vault_id",
    )
    .bind(host_id)
    .bind(crate::util::token_hashes(token))
    .bind(hash_token(token))
    .fetch_optional(&state.db)
    .await?;
    let (vault_id,) = row.ok_or_else(Error::unauthorized)?;

    let stored = stored_entries(&state.db, vault_id).await?;
    let entries: Vec<LoginEntry> = stored
        .iter()
        .map(|v| parse(v, "log entry"))
        .collect::<ApiResult<_>>()?;
    let st = replay(vault_id, &entries)?;

    let mut key_lists = Vec::new();
    let mut live = Vec::new();
    for person in st.people_for_host(&host_id.to_string()) {
        let Ok(user_id) = Uuid::parse_str(&person) else {
            continue;
        };
        // Someone who left the vault drops out here at once, before a
        // manager signs their removal.
        let member = vaults::access(&state.db, vault_id, user_id)
            .await
            .is_ok_and(|a| !a.pending);
        if !member {
            continue;
        }
        let list: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT key_list FROM ssh_id_key_lists WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&state.db)
                .await?;
        let Some((list,)) = list else {
            continue;
        };
        key_lists.push(list);
        live.extend(live_keys(&state.db, user_id).await?);
    }
    let after = q.after.map_or(0, |a| a.saturating_add(1));
    let entries = stored
        .into_iter()
        .skip(usize::try_from(after).unwrap_or(usize::MAX))
        .collect();
    tracing::info!(
        host = %host_id,
        unix_user = %q.user,
        people = key_lists.len(),
        keys = live.len(),
        "login grants answered"
    );
    Ok(Json(HostKeysResponse {
        entries,
        checkpoints: checkpoints(&state.db, vault_id).await?,
        key_lists,
        live,
    }))
}
