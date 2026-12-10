//! Signed membership logs of team vaults (docs/decisions/0004-team-vault-key-log.md).
//!
//! The same machinery as collections, with `KeyScope::vault`: managers'
//! clients write a signed, hash-chained log and seal the vault key to each
//! member with a scoped-key envelope. The server stores both and can't write
//! either; it replays the log on every change, as for collections, so it
//! refuses what a client would reject anyway and knows who the log names.
//!
//! A vault gets its log through `adopt`, which also rotates the key, so no key
//! the server could have planted before survives. Until every client reads
//! logs, each rotation still carries anonymous sealed keys in
//! `vault_members` for older clients; clients that read logs ignore those.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, State};
use labterm_crypto::grant::{KeyScope, is_scoped_key_v1, is_scoped_key_v2};
use labterm_crypto::memberlog::{LogBody, LogEntry, LogState, verify_log};
use labterm_proto::collection::{
    KeyGrant, MAX_LOG_APPEND, MAX_LOG_LEN, MyCollectionKey, MyCollectionKeys,
};
use labterm_proto::sync::MAX_BATCH;
use labterm_proto::vault::{RotateVaultKeyResponse, VaultKind};
use labterm_proto::vault_log::*;
use sqlx::{PgExecutor, Postgres, Transaction};
use uuid::Uuid;

use crate::audit;
use crate::error::{ApiResult, Error};
use crate::extract::{Auth, Json as Body};
use crate::routes::bridges;
use crate::routes::collections::{
    ENVELOPE_V2_B64_LEN, MAX_ENVELOPE_BYTES, check_identity, check_suite2_keys, log_kinds,
    parse_entries, user_uuid,
};
use crate::routes::vaults::{self, Access};
use crate::state::AppState;

fn scope(vault_id: Uuid) -> KeyScope {
    KeyScope::vault(vault_id.to_string())
}

/// `log_base` of a vault, `None` while it has no log.
async fn log_base<'e, E: PgExecutor<'e>>(
    db: E,
    vault_id: Uuid,
    lock: bool,
) -> ApiResult<Option<i32>> {
    let sql = if lock {
        "SELECT log_base FROM vaults WHERE id = $1 FOR UPDATE"
    } else {
        "SELECT log_base FROM vaults WHERE id = $1"
    };
    let row: Option<(Option<i32>,)> = sqlx::query_as(sql)
        .bind(vault_id)
        .fetch_optional(db)
        .await?;
    Ok(row.ok_or_else(|| Error::not_found("Vault"))?.0)
}

/// Whether a vault has a signed membership log.
pub(crate) async fn has_log<'e, E: PgExecutor<'e>>(db: E, vault_id: Uuid) -> ApiResult<bool> {
    Ok(log_base(db, vault_id, false).await?.is_some())
}

/// The caller holds the key of this team vault.
async fn team_access(state: &AppState, auth: &Auth, vault_id: Uuid) -> ApiResult<Access> {
    if !bridges::in_scope(state, auth, vault_id).await? {
        return Err(Error::forbidden("Not in this token's scope"));
    }
    let a = vaults::access(&state.db, vault_id, auth.user_id()).await?;
    if a.pending || a.kind != VaultKind::Team {
        return Err(Error::forbidden("No access to this vault"));
    }
    Ok(a)
}

/// A vault manager who holds the key, of a team vault.
async fn team_manager(state: &AppState, auth: &Auth, vault_id: Uuid) -> ApiResult<Access> {
    let a = team_access(state, auth, vault_id).await?;
    if !a.role.can_manage() {
        return Err(Error::forbidden("Vault manager role required"));
    }
    Ok(a)
}

async fn stored<'e, E: PgExecutor<'e>>(db: E, vault_id: Uuid) -> ApiResult<Vec<serde_json::Value>> {
    let rows: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT entry FROM vault_log WHERE vault_id = $1 ORDER BY seq")
            .bind(vault_id)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().map(|(e,)| e).collect())
}

fn replay(vault_id: Uuid, entries: &[LogEntry]) -> ApiResult<LogState> {
    verify_log(&scope(vault_id), entries, None, None).map_err(|e| Error::bad_request(e.to_string()))
}

/// Beyond the replay: the caller wrote every new entry, and everyone named
/// is a member of the vault who holds its key, with their registered keys.
async fn check_new_entries(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    auth: &Auth,
    entries: &[LogEntry],
) -> ApiResult<()> {
    let me = auth.user_id().to_string();
    for e in entries {
        if e.author != me {
            return Err(Error::forbidden("Log entries must be your own"));
        }
        let named = match &e.body {
            LogBody::Create { identity } => Some((&e.author, identity)),
            LogBody::AddMember {
                user_id, identity, ..
            }
            | LogBody::ReKey { user_id, identity } => Some((user_id, identity)),
            LogBody::SwitchToSuite2 { keys } => {
                check_suite2_keys(tx, &e.author, keys).await?;
                None
            }
            LogBody::SetSuite2Keys { user_id, keys } => {
                check_suite2_keys(tx, user_id, keys).await?;
                None
            }
            LogBody::TakeOver => {
                return Err(Error::bad_request(
                    "A vault's log has no takeover: a vault manager adds managers",
                ));
            }
            _ => None,
        };
        if let Some((user_id, identity)) = named {
            check_identity(tx, user_id, identity).await?;
            let a = vaults::access(&mut **tx, vault_id, user_uuid(user_id)?).await;
            if a.map(|a| a.pending).unwrap_or(true) {
                return Err(Error::bad_request(
                    "The log can only name members who hold the vault key",
                ));
            }
        }
    }
    Ok(())
}

fn log_members(state: &LogState) -> ApiResult<HashSet<Uuid>> {
    state.members().keys().map(|u| user_uuid(u)).collect()
}

/// Store envelopes sealed by the caller, who must manage the log, for log
/// version `version`, in the envelope format of the log's suite.
async fn store_keys(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    state: &LogState,
    auth: &Auth,
    grants: &[KeyGrant],
    version: u64,
) -> ApiResult<()> {
    if !grants.is_empty() && state.manager(&auth.user_id().to_string()).is_none() {
        return Err(Error::forbidden("Only managers in the log hand out keys"));
    }
    let mut seen = HashSet::new();
    for g in grants {
        let ok = if state.is_suite2() {
            g.envelope.len() == ENVELOPE_V2_B64_LEN && is_scoped_key_v2(&g.envelope)
        } else {
            g.envelope.len() <= MAX_ENVELOPE_BYTES
                && is_scoped_key_v1(&g.envelope, &scope(vault_id), version)
        };
        if !ok {
            return Err(Error::bad_request("Malformed key envelope"));
        }
        if u64::try_from(g.version).ok() != Some(version) {
            return Err(Error::bad_request("Key envelope for the wrong version"));
        }
        let Some(member) = state.member(&g.user_id.to_string()) else {
            return Err(Error::bad_request("Keys go only to members in the log"));
        };
        if state.is_suite2() && member.suite2.is_none() {
            return Err(Error::bad_request(
                "That member has no post-quantum keys in the vault's log yet",
            ));
        }
        if !seen.insert(g.user_id) {
            return Err(Error::bad_request("One envelope per member"));
        }
        sqlx::query(
            "INSERT INTO vault_log_keys (vault_id, user_id, version, granted_by, envelope)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (vault_id, user_id, version) DO UPDATE SET granted_by = EXCLUDED.granted_by, envelope = EXCLUDED.envelope",
        )
        .bind(vault_id)
        .bind(g.user_id)
        .bind(g.version)
        .bind(auth.user_id())
        .bind(&g.envelope)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn insert_entries(
    tx: &mut Transaction<'_, Postgres>,
    vault_id: Uuid,
    first_seq: usize,
    entries: &[serde_json::Value],
) -> ApiResult<()> {
    for (i, v) in entries.iter().enumerate() {
        sqlx::query("INSERT INTO vault_log (vault_id, seq, entry) VALUES ($1, $2, $3)")
            .bind(vault_id)
            .bind((first_seq + i) as i64)
            .bind(v)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

fn recipients(grants: &[KeyGrant]) -> HashSet<Uuid> {
    grants.iter().map(|g| g.user_id).collect()
}

/// `GET /vaults/{id}/member-log`.
#[utoipa::path(get, path = "/api/v1/vaults/{id}/member-log", tag = "vaults",
    params(("id" = Uuid, Path)), responses((status = 200, body = VaultMemberLog)))]
pub async fn get_log(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<VaultMemberLog>> {
    team_access(&state, &auth, id).await?;
    let base = log_base(&state.db, id, false)
        .await?
        .ok_or_else(|| Error::not_found("Member log"))?;
    Ok(Json(VaultMemberLog {
        entries: stored(&state.db, id).await?,
        base,
    }))
}

/// `GET /vault-member-logs`: which of the caller's vaults have a log, and its head.
#[utoipa::path(get, path = "/api/v1/vault-member-logs", tag = "vaults",
    responses((status = 200, body = VaultLogHeads)))]
pub async fn heads(State(state): State<AppState>, auth: Auth) -> ApiResult<Json<VaultLogHeads>> {
    if auth.bridge_id().is_some() {
        return Err(Error::forbidden("Not for API bridges"));
    }
    let rows: Vec<(Uuid, i32, i64)> = sqlx::query_as(
        "SELECT v.id, v.log_base, (SELECT max(l.seq) FROM vault_log l WHERE l.vault_id = v.id)
         FROM vaults v JOIN vault_members vm ON vm.vault_id = v.id AND vm.user_id = $1
         WHERE v.log_base IS NOT NULL AND v.deleted_at IS NULL ORDER BY v.id",
    )
    .bind(auth.user_id())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(VaultLogHeads {
        logs: rows
            .into_iter()
            .map(|(vault_id, base, head_seq)| VaultLogHead {
                vault_id,
                base,
                head_seq,
            })
            .collect(),
    }))
}

/// `GET /vaults/{id}/member-log/keys`: the envelopes sealed to the caller.
#[utoipa::path(get, path = "/api/v1/vaults/{id}/member-log/keys", tag = "vaults",
    params(("id" = Uuid, Path)), responses((status = 200, body = MyCollectionKeys)))]
pub async fn my_keys(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<MyCollectionKeys>> {
    team_access(&state, &auth, id).await?;
    let rows: Vec<(i32, Uuid, String)> = sqlx::query_as(
        "SELECT version, granted_by, envelope FROM vault_log_keys
         WHERE vault_id = $1 AND user_id = $2 ORDER BY version DESC",
    )
    .bind(id)
    .bind(auth.user_id())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(MyCollectionKeys {
        keys: rows
            .into_iter()
            .map(|(version, granted_by, envelope)| MyCollectionKey {
                version,
                granted_by,
                envelope,
            })
            .collect(),
    }))
}

/// `POST /vaults/{id}/adopt`: give a team vault its log and rotate the key,
/// all or nothing. The log ends with a `Rotate` to version 2; version 1 stands
/// for the current key, which every member gets back in a `proof_keys`
/// envelope so their clients can tell this log comes from someone who holds it.
#[utoipa::path(post, path = "/api/v1/vaults/{id}/adopt", tag = "vaults",
    params(("id" = Uuid, Path)), request_body = AdoptVaultRequest,
    responses((status = 200, body = RotateVaultKeyResponse)))]
pub async fn adopt(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<Uuid>,
    Body(req): Body<AdoptVaultRequest>,
) -> ApiResult<Json<RotateVaultKeyResponse>> {
    if req.entries.len() > MAX_LOG_APPEND
        || req.keys.len() > MAX_BATCH
        || req.proof_keys.len() > MAX_BATCH
    {
        return Err(Error::too_large("Too many entries or keys at once"));
    }
    let a = team_manager(&state, &auth, id).await?;
    let entries = parse_entries(&req.entries)?;
    let rotations = entries
        .iter()
        .filter(|e| matches!(e.body, LogBody::Rotate { .. }))
        .count();
    if rotations != 1
        || !matches!(
            entries.last().map(|e| &e.body),
            Some(LogBody::Rotate { .. })
        )
    {
        return Err(Error::bad_request(
            "Adopting ends with one rotation to version 2",
        ));
    }
    let log = replay(id, &entries)?;
    if log.version() != 2 {
        return Err(Error::bad_request(
            "Adopting ends with one rotation to version 2",
        ));
    }
    let mut tx = state.db.begin().await?;
    if log_base(&mut *tx, id, true).await?.is_some() {
        return Err(Error::conflict("This vault already has a member log"));
    }
    check_new_entries(&mut tx, id, &auth, &entries).await?;
    // Everyone who gets the new key is in the log and gets the proof, and
    // the other way round.
    let members = log_members(&log)?;
    let rotated: HashSet<Uuid> = req.rotation.members.iter().map(|m| m.user_id).collect();
    if members != rotated
        || members != recipients(&req.keys)
        || members != recipients(&req.proof_keys)
    {
        return Err(Error::bad_request(
            "The log, the rotation and both sets of envelopes must name the same members",
        ));
    }
    let done = vaults::rotate_in(&mut tx, &a, &auth, &req.rotation).await?;
    let (suite,): (i16,) = sqlx::query_as("SELECT suite FROM vaults WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if log.is_suite2() != (suite == 2) {
        return Err(Error::bad_request(
            "A suite 2 vault needs a suite 2 log, and a suite 1 vault a suite 1 log",
        ));
    }
    store_keys(&mut tx, id, &log, &auth, &req.proof_keys, 1).await?;
    store_keys(&mut tx, id, &log, &auth, &req.keys, 2).await?;
    insert_entries(&mut tx, id, 0, &req.entries).await?;
    // Log version 2 is the new key_version.
    sqlx::query("UPDATE vaults SET log_base = $2 WHERE id = $1")
        .bind(id)
        .bind(done.key_version - 2)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    vaults::after_rotation(&state, &auth, &a, &req.rotation, &done).await?;
    if let Some(team_id) = a.team_id {
        audit::record(
            &state.db,
            audit::Entry::new(team_id, &auth, "vault.log_adopted")
                .vault(id)
                .details(serde_json::json!({
                    "key_version": done.key_version,
                    "members": members.len(),
                    "entries": log_kinds(&entries),
                })),
        )
        .await;
    }
    Ok(Json(RotateVaultKeyResponse {
        key_version: done.key_version,
    }))
}

/// `POST /vaults/{id}/member-log`: append entries (not `Rotate`) and hand out
/// the current key to members the log names.
#[utoipa::path(post, path = "/api/v1/vaults/{id}/member-log", tag = "vaults",
    params(("id" = Uuid, Path)), request_body = AppendVaultLogRequest,
    responses((status = 200, body = VaultMemberLog)))]
pub async fn append_log(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<Uuid>,
    Body(req): Body<AppendVaultLogRequest>,
) -> ApiResult<Json<VaultMemberLog>> {
    if req.entries.len() > MAX_LOG_APPEND || req.keys.len() > MAX_BATCH {
        return Err(Error::too_large("Too many entries or keys at once"));
    }
    let a = team_manager(&state, &auth, id).await?;
    let new = parse_entries(&req.entries)?;
    if new.iter().any(|e| matches!(e.body, LogBody::Rotate { .. })) {
        return Err(Error::bad_request(
            "Rotations go through POST /vaults/{id}/member-log/rotate",
        ));
    }
    let mut tx = state.db.begin().await?;
    let base = log_base(&mut *tx, id, true)
        .await?
        .ok_or_else(|| Error::not_found("Member log"))?;
    let stored = stored(&mut *tx, id).await?;
    if stored.len() + new.len() > MAX_LOG_LEN {
        return Err(Error::too_large("The membership log is full"));
    }
    let mut all = parse_entries(&stored)?;
    let first_new = all.len();
    all.extend(new.iter().cloned());
    let log = replay(id, &all)?;
    check_new_entries(&mut tx, id, &auth, &all[first_new..]).await?;
    insert_entries(&mut tx, id, first_new, &req.entries).await?;
    store_keys(&mut tx, id, &log, &auth, &req.keys, log.version()).await?;
    tx.commit().await?;
    if let Some(team_id) = a.team_id {
        audit::record(
            &state.db,
            audit::Entry::new(team_id, &auth, "vault.log_appended")
                .vault(id)
                .details(serde_json::json!({
                    "entries": log_kinds(&new),
                    "keys": req.keys.len(),
                })),
        )
        .await;
    }
    let mut entries = stored;
    entries.extend(req.entries);
    Ok(Json(VaultMemberLog { entries, base }))
}

/// `POST /vaults/{id}/member-log/rotate`: the signed `Rotate` entry, the new
/// key for every member who stays, and the anonymous copies for older
/// clients, in one transaction.
#[utoipa::path(post, path = "/api/v1/vaults/{id}/member-log/rotate", tag = "vaults",
    params(("id" = Uuid, Path)), request_body = RotateVaultLogRequest,
    responses((status = 200, body = RotateVaultKeyResponse)))]
pub async fn rotate(
    State(state): State<AppState>,
    auth: Auth,
    Path(id): Path<Uuid>,
    Body(req): Body<RotateVaultLogRequest>,
) -> ApiResult<Json<RotateVaultKeyResponse>> {
    if req.keys.len() > MAX_BATCH {
        return Err(Error::too_large("Too many keys at once"));
    }
    let a = team_manager(&state, &auth, id).await?;
    let new = parse_entries(std::slice::from_ref(&req.entry))?;
    if !matches!(new[0].body, LogBody::Rotate { .. }) {
        return Err(Error::bad_request("The entry must be a rotation"));
    }
    let mut tx = state.db.begin().await?;
    let base = log_base(&mut *tx, id, true)
        .await?
        .ok_or_else(|| Error::not_found("Member log"))?;
    let stored = stored(&mut *tx, id).await?;
    if stored.len() + 1 > MAX_LOG_LEN {
        return Err(Error::too_large("The membership log is full"));
    }
    let mut all = parse_entries(&stored)?;
    let first_new = all.len();
    all.extend(new.iter().cloned());
    let log = replay(id, &all)?;
    check_new_entries(&mut tx, id, &auth, &all[first_new..]).await?;
    // The log's version and the vault's key_version move together.
    if i64::from(a.key_version) + 1 != i64::from(base) + log.version() as i64 {
        return Err(Error::conflict("The log and the vault key are out of step"));
    }
    let members = log_members(&log)?;
    let rotated: HashSet<Uuid> = req.rotation.members.iter().map(|m| m.user_id).collect();
    if rotated != recipients(&req.keys) || !rotated.is_subset(&members) {
        return Err(Error::bad_request(
            "Everyone who keeps the key needs a signed envelope and a place in the log",
        ));
    }
    let done = vaults::rotate_in(&mut tx, &a, &auth, &req.rotation).await?;
    store_keys(&mut tx, id, &log, &auth, &req.keys, log.version()).await?;
    // Older versions are gone for good, as after a collection rotation.
    sqlx::query("DELETE FROM vault_log_keys WHERE vault_id = $1 AND version < $2")
        .bind(id)
        .bind(log.version() as i32)
        .execute(&mut *tx)
        .await?;
    insert_entries(&mut tx, id, first_new, std::slice::from_ref(&req.entry)).await?;
    tx.commit().await?;
    vaults::after_rotation(&state, &auth, &a, &req.rotation, &done).await?;
    if let Some(team_id) = a.team_id {
        audit::record(
            &state.db,
            audit::Entry::new(team_id, &auth, "vault.log_rotated")
                .vault(id)
                .details(serde_json::json!({ "key_version": done.key_version })),
        )
        .await;
    }
    Ok(Json(RotateVaultKeyResponse {
        key_version: done.key_version,
    }))
}
