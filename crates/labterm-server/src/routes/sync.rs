//! Entity sync: optimistic-concurrency push, cursor-based pull.
//!
//! Every write to a vault takes a row lock on the vault (`FOR UPDATE`) so the
//! per-vault `seq` is strictly monotonic across API instances.

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::State;
use labterm_crypto::encoding::unb64;
use labterm_proto::entities::{SyncEntity, is_personal_only_kind, is_valid_kind};
use labterm_proto::sync::*;
use sqlx::AssertSqlSafe;
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit;
use crate::error::{ApiResult, Error};
use crate::events;
use crate::extract::{Auth, Json as Body};
use crate::ratelimit;
use crate::routes::bridges;
use crate::routes::vaults::{self, Access};
use crate::state::AppState;

pub(crate) type Row = (
    Uuid,
    String,
    Uuid,
    i64,
    i64,
    bool,
    i32,
    String,
    OffsetDateTime,
    Option<Uuid>,
    Option<OffsetDateTime>,
    Option<Uuid>,
);

pub(crate) fn to_entity(r: Row) -> SyncEntity {
    let (
        id,
        kind,
        vault_id,
        version,
        seq,
        deleted,
        key_version,
        data,
        updated_at,
        updated_by_device,
        secret_rotated_at,
        updated_by_user,
    ) = r;
    SyncEntity {
        secret_rotated_at,
        id,
        kind,
        vault_id,
        version,
        seq,
        deleted,
        key_version,
        data,
        updated_at,
        updated_by_device,
        updated_by_user,
    }
}

/// `updated_by_user` is the account of the device that made the last change,
/// for "last changed by" in the clients.
pub(crate) const SELECT: &str = "SELECT id, kind, vault_id, version, seq, deleted, key_version, data, updated_at, updated_by_device, secret_rotated_at, (SELECT dv.user_id FROM devices dv WHERE dv.id = entities.updated_by_device) AS updated_by_user FROM entities";

/// A row with its collection (`None` = vault-wide), locked for update.
pub(crate) async fn fetch_entity_in(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> ApiResult<Option<(SyncEntity, Option<Uuid>)>> {
    let row: Option<(Uuid, Option<Uuid>)> =
        sqlx::query_as("SELECT id, collection_id FROM entities WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((_, collection)) = row else {
        return Ok(None);
    };
    let row: Row = sqlx::query_as(AssertSqlSafe(format!("{SELECT} WHERE id = $1")))
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
    Ok(Some((to_entity(row), collection)))
}

/// Lock the vault row and bump its seq.
pub(crate) async fn next_seq(tx: &mut Transaction<'_, Postgres>, vault_id: Uuid) -> ApiResult<i64> {
    let (seq,): (i64,) = sqlx::query_as(
        "UPDATE vaults SET seq = seq + 1, updated_at = now() WHERE id = $1 RETURNING seq",
    )
    .bind(vault_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(seq)
}

/// Team-vault changes of one push, grouped per (vault, action, kind) so a
/// bulk sync yields one activity entry per group instead of hundreds.
#[derive(Default)]
struct AuditBatch {
    groups: Vec<(Uuid, Uuid, &'static str, String, Vec<Uuid>)>,
}

impl AuditBatch {
    const MAX_IDS: usize = 50;

    fn add(&mut self, a: &Access, action: &'static str, kind: &str, id: Uuid) {
        let Some(team_id) = a.team_id else {
            return;
        };
        match self
            .groups
            .iter_mut()
            .find(|(v, _, act, k, _)| *v == a.vault_id && *act == action && k == kind)
        {
            Some((_, _, _, _, ids)) => ids.push(id),
            None => self
                .groups
                .push((a.vault_id, team_id, action, kind.to_string(), vec![id])),
        }
    }

    async fn flush(self, tx: &mut Transaction<'_, Postgres>, auth: &Auth) {
        for (vault_id, team_id, action, kind, ids) in self.groups {
            let count = ids.len();
            let sample: Vec<Uuid> = ids.into_iter().take(Self::MAX_IDS).collect();
            audit::record(
                &mut **tx,
                audit::Entry::new(team_id, auth, action)
                    .vault(vault_id)
                    .details(serde_json::json!({
                        "kind": kind,
                        "count": count,
                        "ids": sample,
                    })),
            )
            .await;
        }
    }
}

/// Most vault cursors one pull may carry.
const MAX_PULL_VAULTS: usize = 2000;

pub(crate) fn err(id: Uuid, code: &str) -> PushResult {
    PushResult::Error {
        id,
        code: code.to_string(),
    }
}

/// Refuse clients older than [`MIN_SYNC_PROTOCOL`]: they would drop or
/// mishandle item kinds they do not know, so they are told to update.
pub(crate) fn check_protocol(protocol: u32) -> ApiResult<()> {
    if protocol >= MIN_SYNC_PROTOCOL {
        return Ok(());
    }
    Err(Error::new(
        axum::http::StatusCode::UPGRADE_REQUIRED,
        labterm_proto::error::codes::CLIENT_UPDATE_REQUIRED,
        "This server needs a newer Labterm app to sync. Please update the app.".to_string(),
    )
    .with_details(serde_json::json!({
        "required_protocol": MIN_SYNC_PROTOCOL,
        "client_protocol": protocol,
    })))
}

#[utoipa::path(post, path = "/api/v1/sync/push", tag = "sync",
    request_body = PushRequest, responses((status = 200, body = PushResponse)))]
pub async fn push(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<PushRequest>,
) -> ApiResult<Json<PushResponse>> {
    ratelimit::check(&state, ratelimit::SYNC_PUSH, &auth.user_id().to_string()).await?;
    check_protocol(req.protocol)?;
    if req.changes.len() + req.deletes.len() > MAX_BATCH {
        return Err(Error::too_large(format!(
            "At most {MAX_BATCH} items per push"
        )));
    }
    let max_bytes = state.settings().await?.max_entity_bytes as usize;

    // Resolve write access once per vault.
    let mut access: HashMap<Uuid, Option<Access>> = HashMap::new();
    for vid in req
        .changes
        .iter()
        .map(|c| c.vault_id)
        .collect::<HashSet<_>>()
    {
        let a = if bridges::in_scope(&state, &auth, vid).await? {
            vaults::require_write(&state, vid, auth.user_id())
                .await
                .ok()
        } else {
            None
        };
        access.insert(vid, a);
    }
    // Entity-level rules (team vaults only): below `edit` → no writes.
    let mut acl: HashMap<Uuid, HashMap<Uuid, String>> = HashMap::new();
    for (vid, a) in &access {
        if a.as_ref().is_some_and(|a| a.team_id.is_some()) {
            acl.insert(
                *vid,
                crate::acl::direct_modes(&state.db, *vid, auth.user_id()).await?,
            );
        }
    }

    let device_id = auth.device_id();
    let mut results = Vec::with_capacity(req.changes.len() + req.deletes.len());
    let mut touched: HashMap<Uuid, i64> = HashMap::new();
    let mut audited = AuditBatch::default();

    let mut tx = state.db.begin().await?;

    for c in &req.changes {
        let Some(Some(a)) = access.get(&c.vault_id) else {
            results.push(err(c.id, "forbidden"));
            continue;
        };
        // Payloads are opaque, so any well-formed kind syncs; only the kinds
        // with rules below need this server to know them.
        if !is_valid_kind(&c.kind) {
            results.push(err(c.id, "invalid_kind"));
            continue;
        }
        // Personal overlays name team items; a team vault must never hold one.
        if is_personal_only_kind(&c.kind) && a.team_id.is_some() {
            results.push(err(c.id, "forbidden"));
            continue;
        }
        if c.data.len() > max_bytes || unb64(&c.data).is_err() {
            results.push(err(c.id, "payload_too_large"));
            continue;
        }
        if c.key_version != a.key_version {
            results.push(err(c.id, "stale_key_version"));
            continue;
        }
        if acl
            .get(&c.vault_id)
            .and_then(|m| m.get(&c.id))
            .is_some_and(|m| crate::acl::blocks_write(m))
        {
            results.push(err(c.id, "forbidden"));
            continue;
        }
        let existing = match fetch_entity_in(&mut tx, c.id).await? {
            // Rows of a collection only change through its own routes.
            Some((_, Some(_))) => {
                results.push(err(c.id, "forbidden"));
                continue;
            }
            Some((e, None)) => Some(e),
            None => None,
        };
        match (&existing, c.base_version) {
            (Some(e), _) if e.vault_id != c.vault_id => {
                results.push(err(c.id, "forbidden"));
                continue;
            }
            (Some(e), Some(base)) if e.version == base => {
                let seq = next_seq(&mut tx, c.vault_id).await?;
                let version = base + 1;
                sqlx::query(
                    "UPDATE entities SET kind = $2, version = $3, seq = $4, deleted = false, key_version = $5, data = $6,
                            updated_at = LEAST($8, now()), updated_by_device = $7,
                            secret_rotated_at = COALESCE(LEAST($9, now()), secret_rotated_at) WHERE id = $1",
                )
                .bind(c.id)
                .bind(&c.kind)
                .bind(version)
                .bind(seq)
                .bind(c.key_version)
                .bind(&c.data)
                .bind(device_id)
                .bind(c.updated_at)
                .bind(c.secret_rotated_at)
                .execute(&mut *tx)
                .await?;
                touched.insert(c.vault_id, seq);
                audited.add(a, "entity.updated", &c.kind, c.id);
                results.push(PushResult::Ok {
                    id: c.id,
                    version,
                    seq,
                });
            }
            (Some(e), _) => {
                results.push(PushResult::Conflict {
                    id: c.id,
                    server: e.clone(),
                });
            }
            (None, None) => {
                let seq = next_seq(&mut tx, c.vault_id).await?;
                sqlx::query(
                    "INSERT INTO entities (id, vault_id, kind, version, seq, deleted, key_version, data, updated_by_device, updated_at, secret_rotated_at)
                     VALUES ($1, $2, $3, 1, $4, false, $5, $6, $7, LEAST($8, now()), LEAST($9, now()))",
                )
                .bind(c.id)
                .bind(c.vault_id)
                .bind(&c.kind)
                .bind(seq)
                .bind(c.key_version)
                .bind(&c.data)
                .bind(device_id)
                .bind(c.updated_at)
                .bind(c.secret_rotated_at)
                .execute(&mut *tx)
                .await?;
                touched.insert(c.vault_id, seq);
                audited.add(a, "entity.created", &c.kind, c.id);
                results.push(PushResult::Ok {
                    id: c.id,
                    version: 1,
                    seq,
                });
            }
            (None, Some(_)) => results.push(err(c.id, "not_found")),
        }
    }

    for d in &req.deletes {
        let e = match fetch_entity_in(&mut tx, d.id).await? {
            None => {
                results.push(err(d.id, "not_found"));
                continue;
            }
            Some((_, Some(_))) => {
                results.push(err(d.id, "forbidden"));
                continue;
            }
            Some((e, None)) => e,
        };
        let a = match access.get(&e.vault_id) {
            Some(a) => a.clone(),
            None => {
                let a = if bridges::in_scope(&state, &auth, e.vault_id).await? {
                    vaults::require_write(&state, e.vault_id, auth.user_id())
                        .await
                        .ok()
                } else {
                    None
                };
                access.insert(e.vault_id, a.clone());
                a
            }
        };
        let Some(a) = a else {
            results.push(err(d.id, "forbidden"));
            continue;
        };
        if a.team_id.is_some() && !acl.contains_key(&e.vault_id) {
            let m = crate::acl::direct_modes(&state.db, e.vault_id, auth.user_id()).await?;
            acl.insert(e.vault_id, m);
        }
        if acl
            .get(&e.vault_id)
            .and_then(|m| m.get(&d.id))
            .is_some_and(|m| crate::acl::blocks_write(m))
        {
            results.push(err(d.id, "forbidden"));
            continue;
        }
        if e.deleted {
            results.push(PushResult::Ok {
                id: d.id,
                version: e.version,
                seq: e.seq,
            });
            continue;
        }
        if e.version != d.base_version {
            results.push(PushResult::Conflict {
                id: d.id,
                server: e,
            });
            continue;
        }
        let seq = next_seq(&mut tx, e.vault_id).await?;
        let version = e.version + 1;
        sqlx::query(
            "UPDATE entities SET version = $2, seq = $3, deleted = true, data = '', updated_at = now(), updated_by_device = $4 WHERE id = $1",
        )
        .bind(d.id)
        .bind(version)
        .bind(seq)
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
        touched.insert(e.vault_id, seq);
        audited.add(&a, "entity.deleted", &e.kind, d.id);
        results.push(PushResult::Ok {
            id: d.id,
            version,
            seq,
        });
    }

    audited.flush(&mut tx, &auth).await;
    tx.commit().await?;

    for (vault_id, seq) in touched {
        events::vault_changed(&state, vault_id, seq, Some(device_id)).await?;
    }
    metrics::counter!("termoso_sync_push_items_total").increment(results.len() as u64);
    Ok(Json(PushResponse { results }))
}

#[utoipa::path(post, path = "/api/v1/sync/pull", tag = "sync",
    request_body = PullRequest, responses((status = 200, body = PullResponse)))]
pub async fn pull(
    State(state): State<AppState>,
    auth: Auth,
    Body(req): Body<PullRequest>,
) -> ApiResult<Json<PullResponse>> {
    check_protocol(req.protocol)?;
    let limit = req
        .limit
        .map(|l| l as usize)
        .unwrap_or(MAX_BATCH)
        .clamp(1, MAX_BATCH);
    // One access check per cursor: cap what a single request can ask for.
    if req.cursors.len() > MAX_PULL_VAULTS {
        return Err(Error::too_large(format!(
            "At most {MAX_PULL_VAULTS} vaults per pull"
        )));
    }
    let mut cursors = HashMap::new();
    let mut entities = Vec::new();
    let mut has_more = false;

    // Deterministic vault order so paging is stable.
    let mut wanted: Vec<(Uuid, i64)> = req.cursors.into_iter().collect();
    wanted.sort();

    for (vault_id, since) in wanted {
        cursors.insert(vault_id, since);
        if has_more {
            continue;
        }
        if !bridges::in_scope(&state, &auth, vault_id).await? {
            continue;
        }
        let Ok(a) = vaults::access(&state.db, vault_id, auth.user_id()).await else {
            continue;
        };
        if a.pending {
            // Nothing to decrypt yet (key not sealed to this user).
            continue;
        }
        let remaining = limit - entities.len();
        if remaining == 0 {
            has_more = true;
            continue;
        }
        let rows: Vec<Row> = sqlx::query_as(AssertSqlSafe(format!(
            "{SELECT} WHERE vault_id = $1 AND seq > $2 AND collection_id IS NULL ORDER BY seq LIMIT $3"
        )))
        .bind(vault_id)
        .bind(since)
        .bind((remaining + 1) as i64)
        .fetch_all(&state.db)
        .await?;
        let mut rows: Vec<SyncEntity> = rows.into_iter().map(to_entity).collect();
        if rows.len() > remaining {
            rows.truncate(remaining);
            has_more = true;
        }
        if let Some(last) = rows.last() {
            cursors.insert(vault_id, last.seq);
        }
        entities.extend(rows);
    }
    metrics::counter!("termoso_sync_pull_items_total").increment(entities.len() as u64);
    Ok(Json(PullResponse {
        entities,
        cursors,
        has_more,
    }))
}
