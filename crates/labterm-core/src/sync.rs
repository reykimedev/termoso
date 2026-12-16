//! Sync engine: pushes local changes, pulls remote ones, resolves conflicts,
//! keeps cursors, and listens on the WebSocket for "something changed"
//! nudges.
//!
//! The server only ever sees ciphertext; this module shuffles opaque
//! envelopes between the [`Store`] and the [`ApiClient`]. WebSocket frames
//! carry no payload — they just tell us which REST endpoint to hit next.
//!
//! ```text
//! sync_once
//!   ├─ for every unlocked synced vault
//!   │    ├─ push  dirty rows → PushResult::{Ok, Conflict, Error}
//!   │    └─ pull  cursor → apply_remote (skipping / resolving dirty rows)
//!   ├─ history  push dirty → pull since cursor
//!   └─ logs     upload finished recordings, push deletions → pull metadata
//! ```

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use labterm_proto::entities::{SyncEntity, is_credential_kind};
use labterm_proto::logs::{CreateLogRequest, LogListResponse, UpdateLogRequest};
use labterm_proto::sync::{HistoryPushRequest, MAX_BATCH, PullRequest, PushRequest, PushResult};
use labterm_proto::team::PresenceSession;
use labterm_proto::vault::UpdateVaultRequest;
use labterm_proto::ws::{ClientMessage, ServerMessage};
use tokio::sync::{Notify, broadcast};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::account;
use crate::api::ApiClient;
use crate::error::{CoreError, Result};
use crate::store::{EntityFilter, EntityRow, LocalVaultKind, Store};

const STALE_KEY_VERSION: &str = "stale_key_version";
/// A collection's membership log failed verification on this device.
pub const COLLECTION_LOG_REJECTED: &str = "collection_log_rejected";
/// [`SyncReport::errors`] code: the server refused our signing key (another
/// key is published for the account), so we can't be named in group logs.
pub const SIGNING_KEY_REJECTED: &str = "signing_key_rejected";
/// A key envelope for a collection didn't open or wasn't from a manager.
pub const COLLECTION_KEY_REJECTED: &str = "collection_key_rejected";
/// Report code: moving a restricted group's log to suite 2 (ML-DSA-87)
/// failed; the next sync tries again.
pub const COLLECTION_SUITE2_FAILED: &str = "collection_suite2_failed";
const UNKNOWN_KIND: &str = "unknown_kind";

/// Plural name, for messages, of the kinds an older server may not know yet.
fn kind_label(kind: &str) -> &str {
    match kind {
        "oidc_provider" => "OpenID providers",
        "transport" => "network transports",
        "host_overlay" => "personal host settings",
        "vault_pin" => "pinned vaults",
        "ai_key" => "Agent API keys",
        "cluster" => "clusters",
        "project" => "projects",
        "web_link" => "web links",
        "secret" => "secrets",
        "labdex" => "Labdex sources",
        other => other,
    }
}

/// How to resolve an entity that changed both here and on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Keep whichever side has the later `updated_at` (ties → server).
    #[default]
    NewestWins,
    /// Always keep the local payload and overwrite the server.
    LocalWins,
    /// Always take the server copy and drop the local edit.
    ServerWins,
}

/// Engine knobs.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Conflict resolution.
    pub conflict: ConflictPolicy,
    /// Max entities per push / pull request (server caps at [`MAX_BATCH`]).
    pub batch: usize,
    /// Directory for downloaded session-log bodies. `None` disables body
    /// downloads (metadata still syncs).
    pub log_dir: Option<PathBuf>,
    /// Upload finished recordings from synced vaults. Recordings made under
    /// a team vault's `session_logging` policy are uploaded regardless: the
    /// manager turned that on so the vault sees them.
    pub upload_logs: bool,
    /// Sync identities, keys and certificates of the Personal vault. When
    /// off they stay on this device: never pushed (not even encrypted) and
    /// not pulled either, so a device that opted out neither leaks nor
    /// receives credentials. Team vaults are unaffected. Flipping it off
    /// should be followed by [`SyncEngine::purge_credentials`], flipping it
    /// back on by [`SyncEngine::resync_credentials`].
    pub sync_credentials: bool,
    /// Full sync interval while the realtime loop is running.
    pub interval: Duration,
    /// Debounce between a WebSocket nudge and the sync it triggers.
    pub debounce: Duration,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            conflict: ConflictPolicy::NewestWins,
            batch: MAX_BATCH,
            log_dir: None,
            upload_logs: true,
            sync_credentials: true,
            interval: Duration::from_secs(15 * 60),
            debounce: Duration::from_millis(300),
        }
    }
}

/// What one [`SyncEngine::sync_once`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Entities accepted by the server.
    pub pushed: usize,
    /// Entities applied from the server (including tombstones).
    pub pulled: usize,
    /// Conflicts encountered (however they were resolved).
    pub conflicts: usize,
    /// Per-entity server errors (`id`, `code`). The rows stay dirty.
    pub errors: Vec<(Uuid, String)>,
    /// Kinds the server refused as `unknown_kind`, sorted. Only servers that
    /// predate syncing any well-formed kind do that; those items stay dirty on this
    /// device and push once the server is updated.
    pub unknown_kinds: Vec<String>,
    /// History entries pushed / pulled.
    pub history: (usize, usize),
    /// Session logs uploaded / metadata rows pulled.
    pub logs: (usize, usize),
}

impl SyncReport {
    /// The first error in words, for a sync status line.
    pub fn error_message(&self) -> Option<String> {
        if !self.unknown_kinds.is_empty() {
            let kinds: Vec<&str> = self.unknown_kinds.iter().map(|k| kind_label(k)).collect();
            // Current servers store every well-formed kind; only an outdated
            // server refuses one, so point at the server, not the app.
            return Some(format!(
                "Your sync server runs an older version that refuses {}. They stay on this device and sync once the server is updated (unknown_kind)",
                kinds.join(", ")
            ));
        }
        self.errors
            .first()
            .map(|(id, code)| format!("{code} ({id})"))
    }

    /// Anything changed locally that a UI should re-render?
    pub fn changed_locally(&self) -> bool {
        self.pulled > 0 || self.history.1 > 0 || self.logs.1 > 0
    }
}

/// Events for the UI layer.
#[derive(Debug, Clone)]
pub enum SyncEvent {
    /// A sync pass started.
    Started,
    /// A sync pass finished.
    Finished(SyncReport),
    /// A sync pass failed (transient — will retry).
    Failed(String),
    /// Realtime connection established.
    Connected,
    /// Realtime connection lost; reconnecting.
    Disconnected,
    /// Vault or team membership changed (keys were refreshed).
    VaultsChanged,
    /// Entities in a vault changed on this device (after pull).
    EntitiesChanged {
        /// Vault.
        vault_id: Uuid,
    },
    /// History changed (after pull).
    HistoryChanged,
    /// Session-log list changed (after pull).
    LogsChanged,
    /// Profile / security settings changed on the server.
    AccountChanged,
    /// Who is connected to which host changed in a team — fetch
    /// [`ApiClient::team_presence`] for a fresh snapshot.
    PresenceChanged {
        /// Team.
        team_id: Uuid,
    },
    /// The server revoked this session. The loop has stopped; the app should
    /// call [`account::sign_out_local`].
    SessionRevoked,
}

/// Sync engine for one signed-in store.
pub struct SyncEngine {
    api: Arc<ApiClient>,
    store: Arc<Store>,
    opts: SyncOptions,
    events: broadcast::Sender<SyncEvent>,
    kick: Notify,
    running: tokio::sync::Mutex<()>,
    presence: std::sync::Mutex<Vec<PresenceSession>>,
    presence_kick: Notify,
    /// The account's signing key is on the server (or the server is too old
    /// to take it), so later passes skip publishing it.
    signing_key_published: std::sync::atomic::AtomicBool,
}

/// How often the device re-sends its (unchanged) presence so the server
/// knows it is still there.
const PRESENCE_HEARTBEAT: Duration = Duration::from_secs(45);

impl std::fmt::Debug for SyncEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncEngine")
            .field("api", &self.api)
            .field("opts", &self.opts)
            .finish()
    }
}

impl SyncEngine {
    /// Build an engine. The `ApiClient` must already carry the session token
    /// (see [`account::resume`] / [`account::LoginFlow`]).
    pub fn new(api: Arc<ApiClient>, store: Arc<Store>, opts: SyncOptions) -> Arc<Self> {
        let (events, _) = broadcast::channel(256);
        Arc::new(Self {
            api,
            store,
            opts: SyncOptions {
                batch: opts.batch.clamp(1, MAX_BATCH),
                ..opts
            },
            events,
            kick: Notify::new(),
            running: tokio::sync::Mutex::new(()),
            presence: std::sync::Mutex::new(Vec::new()),
            presence_kick: Notify::new(),
            signing_key_published: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Replace the list of this device's live connections to team-vault
    /// hosts. Sent to the server right away (and re-sent as a heartbeat while
    /// non-empty); personal-vault sessions are the caller's job to leave out
    /// but the server drops them anyway. An empty list clears presence.
    pub fn set_presence(&self, mut sessions: Vec<PresenceSession>) {
        sessions.sort_by(|a, b| a.since.cmp(&b.since).then(a.host_id.cmp(&b.host_id)));
        sessions.dedup();
        let changed = {
            let mut cur = self.presence.lock().unwrap_or_else(|p| p.into_inner());
            if *cur == sessions {
                false
            } else {
                *cur = sessions;
                true
            }
        };
        if changed {
            self.presence_kick.notify_one();
        }
    }

    /// Re-send the current list right away even though it did not change,
    /// so a record the server dropped (hidden account, team switch off) is
    /// back without waiting for the next heartbeat.
    pub fn republish_presence(&self) {
        self.presence_kick.notify_one();
    }

    /// Current list given to [`SyncEngine::set_presence`].
    pub fn presence(&self) -> Vec<PresenceSession> {
        self.presence
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Whether any of our live connections is in one of the team's vaults.
    /// The team's presence being invalidated may mean an admin just switched
    /// it on again (the server dropped every record while it was off) – the
    /// device re-sends its unchanged list so it is stored again; the server
    /// only fans out when that actually adds something.
    fn presence_in_team(&self, team_id: Uuid) -> Result<bool> {
        let sessions = self.presence();
        if sessions.is_empty() {
            return Ok(false);
        }
        Ok(self
            .store
            .vaults()?
            .iter()
            .filter(|v| v.team_id == Some(team_id))
            .any(|v| sessions.iter().any(|s| s.vault_id == v.id)))
    }

    fn presence_frame(&self) -> Result<Option<String>> {
        let sessions = self.presence();
        if sessions.is_empty() {
            return Ok(None);
        }
        Ok(Some(serde_json::to_string(&ClientMessage::Presence {
            sessions,
        })?))
    }

    /// Store this engine syncs.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// API client this engine uses.
    pub fn api(&self) -> &Arc<ApiClient> {
        &self.api
    }

    /// Subscribe to [`SyncEvent`]s.
    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.events.subscribe()
    }

    /// Ask the realtime loop to sync soon (after a local edit).
    pub fn request_sync(&self) {
        self.kick.notify_one();
    }

    fn emit(&self, ev: SyncEvent) {
        let _ = self.events.send(ev);
    }

    /// One full pass: every vault, history and logs. Serialised — concurrent
    /// callers wait for the running pass.
    pub async fn sync_once(&self) -> Result<SyncReport> {
        let started = Instant::now();
        // Team CA certificates ride along with every pass (cache-only unless
        // a certificate is missing or about to expire).
        if let Err(e) = crate::ca::refresh_all(&self.api, &self.store).await {
            tracing::debug!("team CA refresh: {e}");
        }
        if let Err(e) = crate::policy::refresh(&self.api, &self.store).await {
            tracing::debug!("team policy refresh: {e}");
        }
        let prep_ms = started.elapsed().as_millis();
        let _guard = self.running.lock().await;
        // Time spent behind another pass, so a slow pass is not blamed twice.
        let waited_ms = started.elapsed().as_millis() - prep_ms;
        self.emit(SyncEvent::Started);
        match self.sync_all().await {
            Ok(r) => {
                tracing::info!(
                    ms = started.elapsed().as_millis(),
                    prep_ms,
                    waited_ms,
                    pushed = r.pushed,
                    pulled = r.pulled,
                    conflicts = r.conflicts,
                    errors = r.errors.len(),
                    history_up = r.history.0,
                    history_down = r.history.1,
                    logs_up = r.logs.0,
                    logs_down = r.logs.1,
                    "sync: pass done"
                );
                if let Some(e) = r.error_message() {
                    tracing::warn!("sync: pass had errors: {e}");
                }
                self.emit(SyncEvent::Finished(r.clone()));
                Ok(r)
            }
            Err(e) => {
                tracing::warn!(ms = started.elapsed().as_millis(), "sync: pass failed: {e}");
                self.emit(SyncEvent::Failed(e.to_string()));
                Err(e)
            }
        }
    }

    async fn sync_all(&self) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        let vaults = self.synced_vault_ids()?;
        let t = Instant::now();
        for vault_id in &vaults {
            let before = report.pushed;
            let tv = Instant::now();
            self.sync_vault_into(*vault_id, &mut report).await?;
            tracing::debug!(
                vault = %vault_id,
                pushed = report.pushed - before,
                ms = tv.elapsed().as_millis(),
                "sync: pushed vault"
            );
        }
        let push_ms = t.elapsed().as_millis();
        let t = Instant::now();
        self.pull_entities_into(&vaults, &mut report).await?;
        // Restricted groups are newer than the rest of sync: a failure there
        // is reported but doesn't stop the pass.
        if let Err(e) = self.sync_collections_into(&vaults, &mut report).await {
            tracing::warn!("sync: restricted groups: {e}");
            report.errors.push((Uuid::nil(), api_code(&e)));
        }
        let pull_ms = t.elapsed().as_millis();
        let t = Instant::now();
        self.sync_history_into(&mut report).await?;
        let history_ms = t.elapsed().as_millis();
        let t = Instant::now();
        self.sync_logs_into(&mut report).await?;
        tracing::debug!(
            vaults = vaults.len(),
            push_ms,
            pull_ms,
            history_ms,
            logs_ms = t.elapsed().as_millis(),
            "sync: phases"
        );
        Ok(report)
    }

    fn synced_vault_ids(&self) -> Result<Vec<Uuid>> {
        Ok(self
            .store
            .vaults()?
            .into_iter()
            .filter(|v| v.kind.is_synced() && v.unlocked)
            .map(|v| v.id)
            .collect())
    }

    /// The vault whose credentials stay on this device, if any.
    fn local_credentials_vault(&self) -> Result<Option<Uuid>> {
        if self.opts.sync_credentials {
            return Ok(None);
        }
        Ok(self.store.personal_vault()?.map(|v| v.id))
    }

    /// Whether a row is a credential kept off the server. Tombstones still
    /// go up: deleting reveals nothing and clears the server copy.
    fn keeps_local(&self, row: &EntityRow, local_vault: Option<Uuid>) -> bool {
        local_vault == Some(row.vault_id) && !row.deleted && is_credential_kind(&row.kind)
    }

    /// Take the Personal vault's identities, keys and certificates off the
    /// server (tombstones) while keeping the local rows, which stay dirty so
    /// they go back up if credential sync is switched on again. Call after
    /// building the engine with `sync_credentials = false`. Returns how many
    /// rows the server had.
    pub async fn purge_credentials(&self) -> Result<usize> {
        let _guard = self.running.lock().await;
        let Some(vault) = self.store.personal_vault()? else {
            return Ok(0);
        };
        if !vault.unlocked {
            return Ok(0);
        }
        let mut pending: Vec<EntityRow> = self
            .store
            .rows(&EntityFilter {
                vault_id: Some(vault.id),
                ..EntityFilter::default()
            })?
            .into_iter()
            .filter(|r| is_credential_kind(&r.kind) && r.version > 0)
            .collect();
        let mut purged = 0;
        for _ in 0..3 {
            if pending.is_empty() {
                break;
            }
            let mut retry = Vec::new();
            for chunk in pending.chunks(self.opts.batch) {
                let req = PushRequest {
                    protocol: labterm_proto::sync::SYNC_PROTOCOL,
                    changes: Vec::new(),
                    deletes: chunk.iter().map(EntityRow::to_delete).collect(),
                };
                for res in self.api.sync_push(&req).await?.results {
                    match res {
                        PushResult::Ok { id, version, seq } => {
                            self.store.rebase_local(id, version, seq)?;
                            purged += 1;
                        }
                        PushResult::Conflict { id, server } => {
                            self.store.rebase_local(id, server.version, server.seq)?;
                            if let Some(row) = self.store.row(id)? {
                                retry.push(row);
                            }
                        }
                        PushResult::Error { id, code } => {
                            if code == labterm_proto::error::codes::NOT_FOUND {
                                self.store.rebase_local(id, 0, 0)?;
                            } else {
                                return Err(CoreError::Invalid(format!("purge {id}: {code}")));
                            }
                        }
                    }
                }
            }
            pending = retry;
        }
        if !pending.is_empty() {
            return Err(CoreError::Invalid(
                "credentials kept changing on the server while purging".into(),
            ));
        }
        self.emit(SyncEvent::EntitiesChanged { vault_id: vault.id });
        Ok(purged)
    }

    /// Bring the Personal vault's credentials back into sync after
    /// [`SyncOptions::sync_credentials`] was switched on: local-only rows are
    /// pushed (they are still dirty) and the vault is re-pulled from the
    /// start so credentials other devices uploaded meanwhile arrive.
    pub async fn resync_credentials(&self) -> Result<SyncReport> {
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        let Some(vault) = self.store.personal_vault()? else {
            return Ok(report);
        };
        if !vault.unlocked {
            return Ok(report);
        }
        self.store.set_vault_cursor(vault.id, 0)?;
        self.sync_vault_into(vault.id, &mut report).await?;
        self.pull_entities_into(&[vault.id], &mut report).await?;
        Ok(report)
    }

    /// Push then pull a single vault.
    pub async fn sync_vault(&self, vault_id: Uuid) -> Result<SyncReport> {
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        self.sync_vault_into(vault_id, &mut report).await?;
        self.pull_entities_into(&[vault_id], &mut report).await?;
        Ok(report)
    }

    async fn sync_vault_into(&self, vault_id: Uuid, report: &mut SyncReport) -> Result<()> {
        // Conflicts resolved in favour of the local copy are re-pushed at
        // once; bounded so two devices fighting cannot spin forever.
        for _ in 0..3 {
            let again = self.push_entities_into(vault_id, report).await?;
            if !again {
                break;
            }
        }
        Ok(())
    }

    /// Push dirty rows of one vault. Returns `true` when local-wins conflicts
    /// left rows that should be pushed again.
    async fn push_entities_into(&self, vault_id: Uuid, report: &mut SyncReport) -> Result<bool> {
        let mut retry = false;
        let mut stale_key = false;
        let local_vault = self.local_credentials_vault()?;
        let mut rows = self.store.dirty_rows(vault_id)?;
        rows.retain(|r| !self.keeps_local(r, local_vault));
        for chunk in rows.chunks(self.opts.batch) {
            let by_id: HashMap<Uuid, &EntityRow> = chunk.iter().map(|r| (r.id, r)).collect();
            let mut req = PushRequest {
                protocol: labterm_proto::sync::SYNC_PROTOCOL,
                changes: Vec::new(),
                deletes: Vec::new(),
            };
            for r in chunk {
                if r.deleted {
                    if r.version > 0 {
                        req.deletes.push(r.to_delete());
                    } else {
                        // Created and deleted before the server saw it.
                        self.store.mark_pushed(r.id, 0, 0)?;
                    }
                } else {
                    req.changes.push(r.to_change());
                }
            }
            if req.changes.is_empty() && req.deletes.is_empty() {
                continue;
            }
            let resp = self.api.sync_push(&req).await?;
            for res in resp.results {
                match res {
                    PushResult::Ok { id, version, seq } => {
                        self.store.mark_pushed(id, version, seq)?;
                        report.pushed += 1;
                    }
                    PushResult::Conflict { id, server } => {
                        report.conflicts += 1;
                        let Some(local) = by_id.get(&id) else {
                            continue;
                        };
                        if self.resolve_conflict(local, &server)? {
                            retry = true;
                        }
                    }
                    PushResult::Error { id, code } => {
                        if code == labterm_proto::error::codes::NOT_FOUND {
                            // The server never had it (or purged the tombstone).
                            match by_id.get(&id) {
                                Some(r) if r.deleted => self.store.mark_pushed(id, 0, 0)?,
                                Some(_) => {
                                    self.store.rebase_local(id, 0, 0)?;
                                    retry = true;
                                }
                                None => {}
                            }
                            continue;
                        }
                        if code == STALE_KEY_VERSION {
                            stale_key = true;
                        }
                        if code == UNKNOWN_KIND
                            && let Some(r) = by_id.get(&id)
                            && !report.unknown_kinds.contains(&r.kind)
                        {
                            report.unknown_kinds.push(r.kind.clone());
                            report.unknown_kinds.sort();
                        }
                        report.errors.push((id, code));
                    }
                }
            }
        }
        if stale_key {
            // Someone rotated the vault key; pick up the new one and let the
            // next pass re-encrypt / re-pull.
            account::refresh_vaults(&self.api, &self.store).await?;
            self.emit(SyncEvent::VaultsChanged);
        }
        Ok(retry)
    }

    /// Apply the configured policy. Returns `true` if the local copy should be
    /// pushed again.
    fn resolve_conflict(&self, local: &EntityRow, server: &SyncEntity) -> Result<bool> {
        let keep_local = match self.opts.conflict {
            ConflictPolicy::LocalWins => true,
            ConflictPolicy::ServerWins => false,
            ConflictPolicy::NewestWins => local.updated_at > server.updated_at,
        };
        if keep_local {
            self.store
                .rebase_local(local.id, server.version, server.seq)?;
            Ok(true)
        } else {
            self.store.apply_remote(server)?;
            Ok(false)
        }
    }

    /// Pull the given vaults from their cursors until the server has nothing
    /// more.
    pub async fn pull_entities(&self, vault_ids: &[Uuid]) -> Result<SyncReport> {
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        self.pull_entities_into(vault_ids, &mut report).await?;
        Ok(report)
    }

    async fn pull_entities_into(&self, vault_ids: &[Uuid], report: &mut SyncReport) -> Result<()> {
        if vault_ids.is_empty() {
            return Ok(());
        }
        let mut cursors: HashMap<Uuid, i64> = HashMap::new();
        for id in vault_ids {
            cursors.insert(*id, self.store.vault(*id)?.cursor);
        }
        let mut touched: Vec<Uuid> = Vec::new();
        let local_vault = self.local_credentials_vault()?;
        loop {
            let resp = self
                .api
                .sync_pull(&PullRequest {
                    protocol: labterm_proto::sync::SYNC_PROTOCOL,
                    cursors: cursors.clone(),
                    limit: Some(self.opts.batch as u32),
                })
                .await?;
            for e in &resp.entities {
                if local_vault == Some(e.vault_id) && is_credential_kind(&e.kind) {
                    continue;
                }
                if self.apply_pulled(e)? {
                    report.pulled += 1;
                    if !touched.contains(&e.vault_id) {
                        touched.push(e.vault_id);
                    }
                }
            }
            for (vault_id, cursor) in &resp.cursors {
                if let Some(local) = cursors.get_mut(vault_id)
                    && *cursor > *local
                {
                    *local = *cursor;
                    self.store.set_vault_cursor(*vault_id, *cursor)?;
                }
            }
            if !resp.has_more {
                break;
            }
        }
        for vault_id in touched {
            self.emit(SyncEvent::EntitiesChanged { vault_id });
        }
        Ok(())
    }

    /// Apply one pulled entity, protecting unpushed local edits. Returns
    /// whether the local database changed.
    fn apply_pulled(&self, e: &SyncEntity) -> Result<bool> {
        let Some(local) = self.store.row(e.id)? else {
            if e.deleted {
                return Ok(false);
            }
            self.store.apply_remote(e)?;
            return Ok(true);
        };
        if !local.dirty {
            if local.version >= e.version && !e.deleted {
                return Ok(false);
            }
            self.store.apply_remote(e)?;
            return Ok(true);
        }
        if local.version >= e.version {
            // Echo of our own push (or older) — the dirty row is newer.
            return Ok(false);
        }
        let resolved_remote = !self.resolve_conflict(&local, e)?;
        Ok(resolved_remote)
    }

    // ───────────────────────────── collections ─────────────────────────────

    /// Create a restricted group in a team vault: sign the first log entry,
    /// make its key and register it with the server.
    pub async fn create_collection(&self, vault_id: Uuid, name: &str) -> Result<Uuid> {
        // The server checks the creator's identity against the published key.
        self.publish_signing_key().await?;
        let new = self.store.create_collection(vault_id)?;
        let req = labterm_proto::collection::CreateCollectionRequest {
            id: new.id,
            name: self.store.seal_collection_name(vault_id, new.id, name)?,
            entry: serde_json::to_value(&new.entry)?,
            envelope: new.envelope,
        };
        self.api.create_collection(vault_id, &req).await?;
        self.emit(SyncEvent::EntitiesChanged { vault_id });
        Ok(new.id)
    }

    /// Fetch, verify and keep the current log of collection `id`.
    async fn refresh_collection_log(
        &self,
        vault_id: Uuid,
        id: Uuid,
    ) -> Result<labterm_crypto::memberlog::LogState> {
        let log = self.api.collection_log(id).await?;
        let entries: Vec<labterm_crypto::memberlog::LogEntry> = log
            .entries
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<_, _>>()?;
        self.store.apply_collection_log(vault_id, id, &entries)
    }

    /// Who can be in collection `id`: every member of its vault with the
    /// identity the server publishes for them (only when the proof checks
    /// out), plus anyone the log still names who has left the vault.
    pub async fn collection_candidates(
        &self,
        vault_id: Uuid,
        id: Uuid,
    ) -> Result<Vec<CollectionCandidate>> {
        let state = self.refresh_collection_log(vault_id, id).await?;
        let members = self.api.vault_members(vault_id).await?.members;
        let mut out = Vec::with_capacity(members.len());
        for m in &members {
            let identity = published_identity(m);
            let in_log = state.member(&m.user_id.to_string());
            out.push(CollectionCandidate {
                user_id: m.user_id,
                email: Some(m.email.clone()),
                display_name: m.display_name.clone(),
                fingerprint: identity.map(|i| i.short_fingerprint()),
                mode: in_log.map(|l| l.mode),
                manager: in_log.is_some_and(|l| l.manager),
                left_vault: false,
                key_changed: in_log.is_some_and(|l| identity != Some(l.identity)),
            });
        }
        for (user_id, l) in state.members() {
            if members.iter().any(|m| m.user_id.to_string() == *user_id) {
                continue;
            }
            out.push(CollectionCandidate {
                user_id: user_id.parse().map_err(|_| {
                    CoreError::Invalid(format!("log names a malformed account id {user_id}"))
                })?,
                email: None,
                display_name: None,
                fingerprint: Some(l.identity.short_fingerprint()),
                mode: Some(l.mode),
                manager: l.manager,
                left_vault: true,
                key_changed: false,
            });
        }
        Ok(out)
    }

    /// Add `user_id` to collection `id` with `mode` and seal the key to them.
    /// `fingerprint` is the short fingerprint the manager compared with the
    /// member out of band (from [`Self::collection_candidates`]); the call
    /// refuses if the identity the server publishes now doesn't match it.
    pub async fn add_collection_member(
        &self,
        vault_id: Uuid,
        id: Uuid,
        user_id: Uuid,
        mode: labterm_crypto::memberlog::Mode,
        fingerprint: &str,
    ) -> Result<()> {
        use labterm_crypto::memberlog::{LogBody, Suite2Keys};
        let state = self.refresh_collection_log(vault_id, id).await?;
        let members = self.api.vault_members(vault_id).await?.members;
        let m = members
            .iter()
            .find(|m| m.user_id == user_id && !m.pending)
            .ok_or_else(|| CoreError::Invalid("only members of the vault can join".into()))?;
        let identity = published_identity(m).ok_or_else(|| {
            CoreError::Invalid(
                "this person's app hasn't published a signing key yet; they need to sign in once"
                    .into(),
            )
        })?;
        if identity.short_fingerprint() != fingerprint.trim().to_uppercase() {
            return Err(CoreError::Invalid(
                "the fingerprint doesn't match this person's key; compare it again".into(),
            ));
        }
        let mut bodies = vec![LogBody::AddMember {
            user_id: user_id.to_string(),
            identity,
            mode,
        }];
        // A log on suite 2 names their suite 2 keys too, and the key goes
        // to them sealed with ML-KEM-1024.
        let suite2 = if state.is_suite2() {
            let id2 = published_identity2(m).ok_or_else(|| {
                CoreError::Invalid(
                    "this person's app hasn't published post-quantum keys yet; they need to update Labterm and sign in once"
                        .into(),
                )
            })?;
            let keys = Suite2Keys::of(&id2);
            bodies.push(LogBody::SetSuite2Keys {
                user_id: user_id.to_string(),
                keys: keys.clone(),
            });
            Some(keys)
        } else {
            None
        };
        let entries = self.store.sign_collection_entries(id, bodies)?;
        let (version, envelope) =
            self.store
                .seal_collection_key_to(id, &identity, suite2.as_ref())?;
        let key = labterm_proto::collection::KeyGrant {
            user_id,
            version,
            envelope,
        };
        self.send_collection_entries(vault_id, id, &entries, vec![key])
            .await
    }

    /// Remove `user_id` from collection `id`. The group then owes a rotation.
    pub async fn remove_collection_member(
        &self,
        vault_id: Uuid,
        id: Uuid,
        user_id: Uuid,
    ) -> Result<()> {
        self.change_collection(
            vault_id,
            id,
            labterm_crypto::memberlog::LogBody::RemoveMember {
                user_id: user_id.to_string(),
            },
        )
        .await
    }

    /// Run `f` while no sync pass runs, so rows it writes and then moves
    /// (for instance into a restricted group) are never pushed half done.
    pub async fn paused<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.running.lock().await;
        f()
    }

    /// Short fingerprint of this account's signing key, for others to
    /// compare before they add it to a restricted group.
    pub fn my_fingerprint(&self) -> Result<String> {
        Ok(self.store.account_signer()?.identity().short_fingerprint())
    }

    /// Restricted groups of `vault_id` this device has verified, with their
    /// names when the server is reachable and we hold the key. Who manages a
    /// group comes from the verified log, not from the server's listing. A
    /// rotation is owed when the log says so or the server does: only the
    /// server knows who left the vault, and an extra rotation is harmless.
    pub async fn restricted_groups(&self, vault_id: Uuid) -> Result<Vec<RestrictedGroup>> {
        let local = self.store.collections(vault_id)?;
        let listed = match self.api.collections(vault_id).await {
            Ok(l) => l.collections,
            // Offline or an old server: show what we know, without names.
            Err(e) => {
                tracing::debug!(vault = %vault_id, "restricted groups listing: {e}");
                Vec::new()
            }
        };
        // Who is in the vault, fetched only when a group needs it (a takeover
        // to name, or one this account could make).
        let mut vault_members: Option<Vec<labterm_proto::vault::VaultMember>> = None;
        let me = self.store.account()?.map(|a| a.user_id.to_string());
        let mut extra = std::collections::HashMap::new();
        for c in &local {
            let Some(state) = self.store.collection_log(c.id)? else {
                continue;
            };
            let last = state.takeovers().last().map(|t| t.user_id.clone());
            let could = c.unlocked
                && !c.manager
                && me.as_deref().is_some_and(|me| state.member(me).is_some());
            if last.is_none() && !could {
                continue;
            }
            if vault_members.is_none() {
                vault_members = Some(match self.api.vault_members(vault_id).await {
                    Ok(l) => l.members,
                    Err(e) => {
                        tracing::debug!(vault = %vault_id, "vault members for groups: {e}");
                        Vec::new()
                    }
                });
            }
            let members = vault_members.as_deref().unwrap_or_default();
            let taken_over_by = last.map(|id| {
                members
                    .iter()
                    .find(|m| m.user_id.to_string() == id)
                    .map(|m| m.display_name.clone().unwrap_or_else(|| m.email.clone()))
                    .unwrap_or_else(|| "someone who left the vault".to_owned())
            });
            let can_take_over = could
                && !members.is_empty()
                && self.acting_managers(c.id, &state, members).await.is_empty();
            extra.insert(c.id, (taken_over_by, can_take_over));
        }
        let mut out: Vec<RestrictedGroup> = local
            .into_iter()
            .map(|c| {
                let (taken_over_by, can_take_over) = extra.remove(&c.id).unwrap_or((None, false));
                let name = listed
                    .iter()
                    .find(|l| l.id == c.id)
                    .filter(|_| c.unlocked)
                    .and_then(|l| {
                        self.store
                            .open_collection_name(vault_id, c.id, &l.name)
                            .ok()
                    });
                RestrictedGroup {
                    id: c.id,
                    name,
                    key_version: c.version,
                    rotation_owed: c.rotation_owed
                        || listed.iter().any(|l| l.id == c.id && l.rotation_owed),
                    unlocked: c.unlocked,
                    manager: c.manager,
                    members: c.members,
                    taken_over_by,
                    can_take_over,
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Managers of a group who can still act on it: active members of the
    /// vault whom the server hasn't suspended from the group. Without the
    /// server's suspension list, everyone in the vault counts.
    async fn acting_managers(
        &self,
        id: Uuid,
        state: &labterm_crypto::memberlog::LogState,
        vault_members: &[labterm_proto::vault::VaultMember],
    ) -> Vec<String> {
        let in_vault: Vec<String> = vault_members
            .iter()
            .filter(|m| !m.pending)
            .map(|m| m.user_id.to_string())
            .collect();
        let here: Vec<String> = state
            .members()
            .iter()
            .filter(|(id, m)| m.manager && in_vault.contains(id))
            .map(|(id, _)| id.clone())
            .collect();
        if here.is_empty() {
            return here;
        }
        // Someone added back to the vault stays suspended from the group
        // until a manager re-adds them.
        let suspended: Vec<String> = match self.api.collection_log(id).await {
            Ok(log) => log.suspended.iter().map(ToString::to_string).collect(),
            Err(e) => {
                tracing::debug!(collection = %id, "group log for its managers: {e}");
                Vec::new()
            }
        };
        here.into_iter()
            .filter(|id| !suspended.contains(id))
            .collect()
    }

    /// Take over collection `id` after all its managers left the vault: sign
    /// a takeover as a member who holds the key, and in the same request
    /// remove the managers who left. Every app shows who took over, and the
    /// group owes a rotation afterwards. The server refuses while any manager
    /// can still act.
    pub async fn take_over_collection(&self, vault_id: Uuid, id: Uuid) -> Result<()> {
        use labterm_crypto::memberlog::LogBody;
        let state = self.refresh_collection_log(vault_id, id).await?;
        let members = self.api.vault_members(vault_id).await?.members;
        if !self.acting_managers(id, &state, &members).await.is_empty() {
            return Err(CoreError::Invalid(
                "this group still has a manager; ask them instead".into(),
            ));
        }
        let mut bodies = vec![LogBody::TakeOver];
        bodies.extend(
            state
                .members()
                .iter()
                .filter(|(_, m)| m.manager)
                .map(|(user_id, _)| LogBody::RemoveMember {
                    user_id: user_id.clone(),
                }),
        );
        let entries = self.store.sign_collection_entries(id, bodies)?;
        self.send_collection_entries(vault_id, id, &entries, Vec::new())
            .await
    }

    /// Restricted groups of `vault_id` that would have no manager left if
    /// `user_id` left the vault: they manage it, and every other manager the
    /// verified log names has already left the vault. Nobody could add
    /// members or rotate such a group's key any more, so the clients warn
    /// before removing them.
    pub async fn groups_orphaned_by(
        &self,
        vault_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<RestrictedGroup>> {
        let who = user_id.to_string();
        let members = self.api.vault_members(vault_id).await?.members;
        let mut orphaned = Vec::new();
        for c in self.store.collections(vault_id)? {
            let Some(state) = self.store.collection_log(c.id)? else {
                continue;
            };
            if !state.member(&who).is_some_and(|m| m.manager) {
                continue;
            }
            let acting = self.acting_managers(c.id, &state, &members).await;
            if acting.iter().all(|id| *id == who) {
                orphaned.push(c.id);
            }
        }
        if orphaned.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .restricted_groups(vault_id)
            .await?
            .into_iter()
            .filter(|g| orphaned.contains(&g.id))
            .collect())
    }

    /// Rotate the key of collection `id` after someone's access ended: push
    /// and pull its rows, make the next key, seal it to every member who
    /// stays, re-encrypt every row and the name, and send it all in one
    /// request. Someone the log still names but who left the vault gets no
    /// key; remove them first so the rotation clears what's owed.
    pub async fn rotate_collection(&self, vault_id: Uuid, id: Uuid) -> Result<()> {
        // No sync pass may push rows under the old key meanwhile.
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        self.push_collection_into(id, &mut report).await?;
        self.pull_collections_into(&[(vault_id, id)], &mut report)
            .await?;
        if let Some((row, code)) = report.errors.first() {
            return Err(CoreError::Invalid(format!(
                "item {row} of the group didn't sync ({code}); fix that before rotating"
            )));
        }
        let log = self.api.collection_log(id).await?;
        let entries: Vec<labterm_crypto::memberlog::LogEntry> = log
            .entries
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<_, _>>()?;
        self.store.apply_collection_log(vault_id, id, &entries)?;
        let sealed_name = self
            .api
            .collections(vault_id)
            .await?
            .collections
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| CoreError::NotFound(format!("restricted group {id}")))?
            .name;
        let name = self
            .store
            .open_collection_name(vault_id, id, &sealed_name)?;
        let leaving: Vec<String> = log.suspended.iter().map(ToString::to_string).collect();
        let rotation = self
            .store
            .prepare_collection_rotation(id, &name, &leaving)?;
        let req = labterm_proto::collection::RotateCollectionRequest {
            entry: serde_json::to_value(&rotation.entry)?,
            keys: rotation
                .keys
                .iter()
                .map(|(user, envelope)| {
                    Ok(labterm_proto::collection::KeyGrant {
                        user_id: user.parse().map_err(|_| {
                            CoreError::Invalid(format!("log names a malformed account id {user}"))
                        })?,
                        version: rotation.version,
                        envelope: envelope.clone(),
                    })
                })
                .collect::<Result<_>>()?,
            rows: rotation.rows.clone(),
            name: rotation.name.clone(),
            protocol: labterm_proto::sync::SYNC_PROTOCOL,
        };
        let resp = match self.api.rotate_collection(id, &req).await {
            Err(CoreError::Api { status: 404, .. }) => {
                return Err(CoreError::Invalid(
                    "the sync server is too old to rotate restricted groups; update it first"
                        .into(),
                ));
            }
            r => r?,
        };
        let entries: Vec<labterm_crypto::memberlog::LogEntry> = resp
            .entries
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<_, _>>()?;
        let rows: Vec<(Uuid, i64, i64)> =
            resp.rows.iter().map(|r| (r.id, r.version, r.seq)).collect();
        self.store
            .finish_collection_rotation(rotation, &entries, &rows)?;
        self.emit(SyncEvent::EntitiesChanged { vault_id });
        Ok(())
    }

    /// Change what `user_id` may do in collection `id`.
    pub async fn set_collection_member_mode(
        &self,
        vault_id: Uuid,
        id: Uuid,
        user_id: Uuid,
        mode: labterm_crypto::memberlog::Mode,
    ) -> Result<()> {
        self.change_collection(
            vault_id,
            id,
            labterm_crypto::memberlog::LogBody::ChangeMode {
                user_id: user_id.to_string(),
                mode,
            },
        )
        .await
    }

    /// Make `user_id` a manager of collection `id`, or a plain member again.
    pub async fn set_collection_manager(
        &self,
        vault_id: Uuid,
        id: Uuid,
        user_id: Uuid,
        manager: bool,
    ) -> Result<()> {
        use labterm_crypto::memberlog::LogBody;
        let user_id = user_id.to_string();
        let body = if manager {
            LogBody::AddManager { user_id }
        } else {
            LogBody::RemoveManager { user_id }
        };
        self.change_collection(vault_id, id, body).await
    }

    async fn change_collection(
        &self,
        vault_id: Uuid,
        id: Uuid,
        body: labterm_crypto::memberlog::LogBody,
    ) -> Result<()> {
        self.refresh_collection_log(vault_id, id).await?;
        let entries = self.store.sign_collection_entries(id, vec![body])?;
        self.send_collection_entries(vault_id, id, &entries, Vec::new())
            .await
    }

    /// Append signed entries (and key grants) and keep the log the server
    /// returns, verified like any other.
    async fn send_collection_entries(
        &self,
        vault_id: Uuid,
        id: Uuid,
        entries: &[labterm_crypto::memberlog::LogEntry],
        keys: Vec<labterm_proto::collection::KeyGrant>,
    ) -> Result<()> {
        let req = labterm_proto::collection::AppendLogRequest {
            entries: entries
                .iter()
                .map(serde_json::to_value)
                .collect::<std::result::Result<_, _>>()?,
            keys,
            name: None,
        };
        let log = self.api.append_collection_log(id, &req).await?;
        let entries: Vec<labterm_crypto::memberlog::LogEntry> = log
            .entries
            .into_iter()
            .map(serde_json::from_value)
            .collect::<std::result::Result<_, _>>()?;
        self.store.apply_collection_log(vault_id, id, &entries)?;
        self.emit(SyncEvent::EntitiesChanged { vault_id });
        Ok(())
    }

    /// Publish the account's signing key with its proof of possession, once
    /// per engine. Idempotent on the server; an older server without the
    /// route (404) counts as done.
    pub async fn publish_signing_key(&self) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.signing_key_published.load(Ordering::Relaxed) {
            return Ok(());
        }
        let me = self.store.account()?.ok_or(CoreError::NotSignedIn)?;
        let signer = self.store.account_signer()?;
        let req = labterm_proto::account::PublishSigningKeyRequest {
            sign_public: labterm_crypto::encoding::b64(&signer.identity().sign_public),
            proof: labterm_crypto::encoding::b64(&signer.binding_proof(&me.user_id.to_string())),
        };
        match self.api.put_signing_key(&req).await {
            Ok(()) | Err(CoreError::Api { status: 404, .. }) => {
                self.signing_key_published.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Verify the membership logs of the team vaults' collections, install
    /// keys sealed to us, push local changes and pull rows. A log that fails
    /// verification (a swapped creator, a rollback, a bad signature) is
    /// reported as `collection_log_rejected` and that collection is left as
    /// it was.
    async fn sync_collections_into(
        &self,
        vault_ids: &[Uuid],
        report: &mut SyncReport,
    ) -> Result<()> {
        let mut open: Vec<(Uuid, Uuid)> = Vec::new();
        let mut published = false;
        for vault_id in vault_ids {
            if self.store.vault(*vault_id)?.kind != LocalVaultKind::Team {
                continue;
            }
            // Fetched when a group of this vault needs it.
            let mut vault_members = None;
            // Managers need our signing key to name us in a log.
            if !published {
                published = true;
                match self.publish_signing_key().await {
                    Ok(()) => {}
                    Err(CoreError::Api { status: 409, .. }) => {
                        tracing::warn!("the server holds another signing key for this account");
                        report
                            .errors
                            .push((Uuid::nil(), SIGNING_KEY_REJECTED.into()));
                    }
                    Err(e) => {
                        tracing::warn!("publishing the signing key failed: {e}");
                        report.errors.push((Uuid::nil(), api_code(&e)));
                    }
                }
            }
            let list = match self.api.collections(*vault_id).await {
                Ok(l) => l,
                // An older server without collections.
                Err(CoreError::Api { status: 404, .. }) => return Ok(()),
                Err(e) => return Err(e),
            };
            for c in list.collections {
                let log = self.api.collection_log(c.id).await?;
                let entries: std::result::Result<Vec<labterm_crypto::memberlog::LogEntry>, _> = log
                    .entries
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect();
                let state = match entries
                    .map_err(CoreError::from)
                    .and_then(|e| self.store.apply_collection_log(*vault_id, c.id, &e))
                {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(collection = %c.id, "membership log rejected: {e}");
                        report.errors.push((c.id, COLLECTION_LOG_REJECTED.into()));
                        continue;
                    }
                };
                if !c.member {
                    continue;
                }
                if let Err(e) = self
                    .collection_suite2(*vault_id, c.id, &state, &mut vault_members)
                    .await
                {
                    tracing::warn!(collection = %c.id, "moving the log to suite 2: {e}");
                    report.errors.push((c.id, COLLECTION_SUITE2_FAILED.into()));
                }
                let unlocked = self
                    .store
                    .collections(*vault_id)?
                    .iter()
                    .any(|i| i.id == c.id && i.unlocked);
                if !unlocked {
                    let keys = self.api.collection_keys(c.id).await?;
                    let current = keys
                        .keys
                        .iter()
                        .find(|k| u64::try_from(k.version).ok() == Some(state.version()));
                    let Some(k) = current else {
                        continue;
                    };
                    if let Err(e) = self.store.install_collection_key(
                        c.id,
                        state.version(),
                        &k.granted_by.to_string(),
                        &k.envelope,
                    ) {
                        tracing::warn!(collection = %c.id, "collection key rejected: {e}");
                        report.errors.push((c.id, COLLECTION_KEY_REJECTED.into()));
                        continue;
                    }
                }
                open.push((*vault_id, c.id));
            }
        }
        for (_, id) in &open {
            self.push_collection_into(*id, report).await?;
        }
        self.pull_collections_into(&open, report).await
    }

    /// Move a group this account manages to suite 2 (`docs/CNSA2.md`): once
    /// every member has published suite 2 keys whose binding proof checks out
    /// and whose suite 1 half is the one the log names, sign the switch entry
    /// and confirm everyone's keys, and hand out the current key again in
    /// ML-KEM-1024 envelopes (a log on suite 2 accepts no others). The switch
    /// owes a rotation, which a manager then runs as usual, since the current
    /// key also went out in X25519 envelopes. In a group already on suite 2,
    /// confirm the keys of members who published theirs since, and seal the
    /// current key to them. Needs a manager who holds the current key.
    async fn collection_suite2(
        &self,
        vault_id: Uuid,
        id: Uuid,
        state: &labterm_crypto::memberlog::LogState,
        vault_members: &mut Option<Vec<labterm_proto::vault::VaultMember>>,
    ) -> Result<()> {
        use labterm_crypto::memberlog::{LogBody, Suite2Keys};
        let me = self
            .store
            .account()?
            .ok_or(CoreError::NotSignedIn)?
            .user_id
            .to_string();
        if state.manager(&me).is_none() {
            return Ok(());
        }
        let Some(signer) = self.store.account_suite2_signer()? else {
            return Ok(());
        };
        let missing = |s: &labterm_crypto::memberlog::LogState| {
            s.members().values().any(|m| m.suite2.is_none())
        };
        if state.is_suite2() && !missing(state) {
            return Ok(());
        }
        let holds_key = self
            .store
            .collections(vault_id)?
            .iter()
            .any(|c| c.id == id && c.unlocked);
        if !holds_key {
            return Ok(());
        }
        if vault_members.is_none() {
            *vault_members = Some(self.api.vault_members(vault_id).await?.members);
        }
        let members = vault_members.as_deref().unwrap_or_default();
        // Suite 2 keys of each log member, when published and bound to the
        // suite 1 identity the log has for them.
        let confirmed = |user_id: &str, logged: &labterm_crypto::signing::AccountIdentity| {
            members
                .iter()
                .find(|v| v.user_id.to_string() == user_id && !v.pending)
                .and_then(published_identity2)
                .filter(|i| i.suite1 == *logged)
                .map(|i| Suite2Keys::of(&i))
        };
        let grant = |user_id: &str,
                     identity: &labterm_crypto::signing::AccountIdentity,
                     keys: &Suite2Keys|
         -> Result<labterm_proto::collection::KeyGrant> {
            let (version, envelope) =
                self.store
                    .seal_collection_key_to(id, identity, Some(keys))?;
            Ok(labterm_proto::collection::KeyGrant {
                user_id: user_id.parse().map_err(|_| {
                    CoreError::Invalid(format!("log names a malformed account id {user_id}"))
                })?,
                version,
                envelope,
            })
        };
        let mut bodies = Vec::new();
        let mut grants = Vec::new();
        if !state.is_suite2() {
            let mut keys = Vec::new();
            for (user_id, m) in state.members() {
                match confirmed(user_id, &m.identity) {
                    Some(k) => keys.push((user_id.clone(), k)),
                    // Someone's app is too old: wait for them.
                    None => return Ok(()),
                }
            }
            let mine = keys
                .iter()
                .find(|(u, _)| *u == me)
                .map(|(_, k)| k.clone())
                .ok_or_else(|| {
                    CoreError::Invalid("our own suite 2 keys aren't published".into())
                })?;
            if mine.sign != signer.public().to_bytes() {
                return Err(CoreError::Invalid(
                    "the server publishes other suite 2 keys for this account".into(),
                ));
            }
            bodies.push(LogBody::SwitchToSuite2 { keys: mine });
            for (user_id, keys) in keys {
                let m = state
                    .member(&user_id)
                    .ok_or_else(|| CoreError::Invalid("member vanished from the log".into()))?;
                grants.push(grant(&user_id, &m.identity, &keys)?);
                if user_id != me {
                    bodies.push(LogBody::SetSuite2Keys { user_id, keys });
                }
            }
        } else {
            for (user_id, m) in state.members() {
                if m.suite2.is_some() {
                    continue;
                }
                let Some(keys) = confirmed(user_id, &m.identity) else {
                    continue;
                };
                grants.push(grant(user_id, &m.identity, &keys)?);
                bodies.push(LogBody::SetSuite2Keys {
                    user_id: user_id.clone(),
                    keys,
                });
            }
        }
        if bodies.is_empty() {
            return Ok(());
        }
        let entries = self.store.sign_collection_entries(id, bodies)?;
        self.send_collection_entries(vault_id, id, &entries, grants)
            .await
    }

    async fn push_collection_into(&self, id: Uuid, report: &mut SyncReport) -> Result<()> {
        let rows = self.store.dirty_collection_rows(id)?;
        for chunk in rows.chunks(self.opts.batch) {
            let by_id: HashMap<Uuid, &EntityRow> = chunk.iter().map(|r| (r.id, r)).collect();
            let mut req = labterm_proto::collection::CollectionPushRequest {
                protocol: labterm_proto::sync::SYNC_PROTOCOL,
                changes: Vec::new(),
                deletes: Vec::new(),
            };
            for r in chunk {
                if r.deleted {
                    if r.version > 0 {
                        req.deletes.push(r.to_delete());
                    } else {
                        self.store.mark_pushed(r.id, 0, 0)?;
                    }
                } else {
                    req.changes.push(r.to_change());
                }
            }
            if req.changes.is_empty() && req.deletes.is_empty() {
                continue;
            }
            let resp = self.api.collection_push(id, &req).await?;
            for res in resp.results {
                match res {
                    PushResult::Ok {
                        id: row,
                        version,
                        seq,
                    } => {
                        self.store.mark_pushed(row, version, seq)?;
                        report.pushed += 1;
                    }
                    PushResult::Conflict { id: row, server } => {
                        report.conflicts += 1;
                        // The server copy wins here; local-wins resolution
                        // comes with the rest of collection editing.
                        if by_id.contains_key(&row) {
                            self.store.apply_remote_in(&server, Some(id))?;
                        }
                    }
                    PushResult::Error { id: row, code } => report.errors.push((row, code)),
                }
            }
        }
        Ok(())
    }

    async fn pull_collections_into(
        &self,
        open: &[(Uuid, Uuid)],
        report: &mut SyncReport,
    ) -> Result<()> {
        if open.is_empty() {
            return Ok(());
        }
        let vault_of: HashMap<Uuid, Uuid> = open.iter().map(|(v, c)| (*c, *v)).collect();
        let mut cursors = HashMap::new();
        for (_, id) in open {
            cursors.insert(*id, self.store.collection_cursor(*id)?);
        }
        let mut touched: HashSet<Uuid> = HashSet::new();
        loop {
            let resp = self
                .api
                .collection_pull(&labterm_proto::collection::CollectionPullRequest {
                    protocol: labterm_proto::sync::SYNC_PROTOCOL,
                    cursors: cursors.clone(),
                    limit: Some(self.opts.batch as u32),
                })
                .await?;
            for ce in &resp.entities {
                // Only rows of collections we asked for, in their vault.
                if vault_of.get(&ce.collection_id) != Some(&ce.entity.vault_id) {
                    continue;
                }
                let e = &ce.entity;
                let local = self.store.row(e.id)?;
                let apply = match &local {
                    None => !e.deleted,
                    Some(l) if l.dirty => false,
                    Some(l) => l.version < e.version || e.deleted,
                };
                if apply {
                    self.store.apply_remote_in(e, Some(ce.collection_id))?;
                    report.pulled += 1;
                    touched.insert(e.vault_id);
                }
            }
            for (id, cursor) in &resp.cursors {
                if let Some(local) = cursors.get_mut(id)
                    && *cursor > *local
                {
                    *local = *cursor;
                    self.store.set_collection_cursor(*id, *cursor)?;
                }
            }
            if !resp.has_more {
                break;
            }
        }
        for vault_id in touched {
            self.emit(SyncEvent::EntitiesChanged { vault_id });
        }
        Ok(())
    }

    // ───────────────────────────── history ─────────────────────────────

    /// Push and pull command / connection history.
    pub async fn sync_history(&self) -> Result<SyncReport> {
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        self.sync_history_into(&mut report).await?;
        Ok(report)
    }

    async fn sync_history_into(&self, report: &mut SyncReport) -> Result<()> {
        let account = self.store.account()?.ok_or(CoreError::NotSignedIn)?;
        let dirty = self.store.dirty_history()?;
        for chunk in dirty.chunks(self.opts.batch) {
            let resp = self
                .api
                .history_push(&HistoryPushRequest {
                    entries: chunk.to_vec(),
                })
                .await?;
            for e in &resp.entries {
                self.store.mark_history_pushed(&[e.id], e.seq)?;
            }
            report.history.0 += resp.entries.len();
        }
        let mut since = account.history_cursor;
        let mut changed = false;
        loop {
            let resp = self.api.history_pull(since, self.opts.batch as u32).await?;
            let applied = self.store.apply_remote_history(&resp.entries)?;
            if applied > 0 {
                report.history.1 += applied;
                changed = true;
            }
            let next = resp
                .entries
                .iter()
                .map(|e| e.seq)
                .max()
                .unwrap_or(since)
                .max(resp.since);
            if next > since {
                since = next;
                self.store.set_account_cursors(Some(since), None)?;
            }
            if !resp.has_more || resp.entries.is_empty() {
                break;
            }
        }
        if changed {
            self.emit(SyncEvent::HistoryChanged);
        }
        Ok(())
    }

    // ───────────────────────────── session logs ─────────────────────────────

    /// Upload finished recordings, push deletions and pull metadata.
    pub async fn sync_logs(&self) -> Result<SyncReport> {
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        self.sync_logs_into(&mut report).await?;
        Ok(report)
    }

    async fn sync_logs_into(&self, report: &mut SyncReport) -> Result<()> {
        let account = self.store.account()?.ok_or(CoreError::NotSignedIn)?;
        let vaults = self.store.vaults()?;
        let shared: HashSet<Uuid> = vaults
            .iter()
            .filter(|v| v.kind == LocalVaultKind::Team && v.session_logging)
            .map(|v| v.id)
            .collect();
        for row in self.store.logs_to_upload()? {
            if self.opts.upload_logs || shared.contains(&row.vault_id) {
                match self.upload_log(&row).await {
                    Ok(seq) => {
                        self.store.mark_log_uploaded(row.id, seq)?;
                        report.logs.0 += 1;
                    }
                    // Storage-side refusals are per-log and must not stall
                    // the rest of the pass.
                    Err(e) if matches!(&e, CoreError::Api { status, .. } if (400..500).contains(status) || *status == 507) =>
                    {
                        report.errors.push((row.id, api_code(&e)));
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        for row in self.store.logs_to_delete_remote()? {
            match self.api.delete_log(row.id).await {
                Ok(()) => self.store.forget_log(row.id)?,
                Err(e) if e.is_api_code(labterm_proto::error::codes::NOT_FOUND) => {
                    self.store.forget_log(row.id)?
                }
                // A teammate's recording we may only read: the row comes
                // back and the deletion is dropped.
                Err(e) if e.is_api_code(labterm_proto::error::codes::FORBIDDEN) => {
                    self.store.restore_log(row.id)?;
                    report.errors.push((row.id, api_code(&e)));
                }
                Err(e) => return Err(e),
            }
        }
        let mut changed = self
            .pull_logs(
                account.logs_cursor,
                report,
                |since| self.api.logs(since, self.opts.batch as u32),
                |since| self.store.set_account_cursors(None, Some(since)),
            )
            .await?;
        // Teammates' recordings: one cursor per team vault we hold a key for.
        for v in vaults {
            if v.kind != LocalVaultKind::Team || !v.unlocked {
                continue;
            }
            let pulled = self
                .pull_logs(
                    v.logs_cursor,
                    report,
                    |since| self.api.vault_logs(v.id, since, self.opts.batch as u32),
                    |since| self.store.set_vault_logs_cursor(v.id, since),
                )
                .await;
            match pulled {
                Ok(c) => changed |= c,
                // Lost the vault between the list and the pull; the vault
                // list refresh will remove it.
                Err(e)
                    if e.is_api_code(labterm_proto::error::codes::NOT_FOUND)
                        || e.is_api_code(labterm_proto::error::codes::FORBIDDEN) => {}
                Err(e) => return Err(e),
            }
        }
        if changed {
            self.emit(SyncEvent::LogsChanged);
        }
        Ok(())
    }

    /// Page through one log listing from `since`, mirroring rows and
    /// advancing the cursor with `save`. Returns whether anything arrived.
    async fn pull_logs<F, Fut, S>(
        &self,
        mut since: i64,
        report: &mut SyncReport,
        fetch: F,
        save: S,
    ) -> Result<bool>
    where
        F: Fn(i64) -> Fut,
        Fut: std::future::Future<Output = Result<LogListResponse>>,
        S: Fn(i64) -> Result<()>,
    {
        let mut changed = false;
        loop {
            let resp = fetch(since).await?;
            if !resp.logs.is_empty() {
                self.store.apply_remote_logs(&resp.logs)?;
                report.logs.1 += resp.logs.len();
                changed = true;
            }
            let next = resp
                .logs
                .iter()
                .map(|l| l.seq)
                .max()
                .unwrap_or(since)
                .max(resp.since);
            if next > since {
                since = next;
                save(since)?;
            }
            if !resp.has_more || resp.logs.is_empty() {
                break;
            }
        }
        Ok(changed)
    }

    async fn upload_log(&self, row: &crate::store::LogRow) -> Result<i64> {
        let body = self.store.log_body_ciphertext(row.id)?;
        let size = body.len() as i64;
        let created = self
            .api
            .create_log(&CreateLogRequest {
                id: row.id,
                vault_id: row.vault_id,
                meta: row.meta.clone(),
                key_version: row.key_version,
                size_bytes: size,
            })
            .await;
        match created {
            Ok(target) => self.api.upload_log_object(&target, body).await?,
            // Registered on an earlier pass that died before completion; the
            // object may already be there, so just try to complete it.
            Err(e) if e.is_api_code(labterm_proto::error::codes::CONFLICT) => {}
            Err(e) => return Err(e),
        }
        let log = self
            .api
            .update_log(
                row.id,
                &UpdateLogRequest {
                    meta: None,
                    size_bytes: Some(size),
                    pinned: None,
                    note: None,
                },
            )
            .await?;
        Ok(log.seq)
    }

    /// Download a recording body that exists on the server but not here.
    /// Requires [`SyncOptions::log_dir`].
    pub async fn download_log(&self, id: Uuid) -> Result<PathBuf> {
        let dir = self
            .opts
            .log_dir
            .as_ref()
            .ok_or_else(|| CoreError::Invalid("log_dir not configured".into()))?;
        let target = self.api.log_download_url(id).await?;
        let body = self.api.download_log_object(&target).await?;
        self.store.cache_log_body(id, &body, dir)
    }

    /// Pin / annotate a recording for the team (write role in the vault).
    /// The note is shared plaintext metadata: it is meant for a short
    /// "what happened here", never for terminal output.
    pub async fn annotate_log(
        &self,
        id: Uuid,
        pinned: Option<bool>,
        note: Option<String>,
    ) -> Result<()> {
        let log = self
            .api
            .update_log(
                id,
                &UpdateLogRequest {
                    meta: None,
                    size_bytes: None,
                    pinned,
                    note,
                },
            )
            .await?;
        self.store
            .annotate_log(id, log.pinned, &log.note, log.note_by)?;
        self.emit(SyncEvent::LogsChanged);
        Ok(())
    }

    /// Turn recording of every member's sessions in a team vault on or off
    /// (vault manager only).
    pub async fn set_vault_session_logging(&self, vault_id: Uuid, on: bool) -> Result<()> {
        let v = self
            .api
            .update_vault(
                vault_id,
                &UpdateVaultRequest {
                    name: None,
                    session_logging: Some(on),
                    color: None,
                    icon: None,
                },
            )
            .await?;
        self.store
            .set_vault_session_logging(vault_id, v.session_logging)?;
        self.emit(SyncEvent::VaultsChanged);
        Ok(())
    }

    /// Set a synced vault's tile colour and icon (vault manager only). They
    /// live next to the name on the server, so every member sees them, even
    /// before unlocking. `None` clears.
    pub async fn set_vault_style(
        &self,
        vault_id: Uuid,
        color: Option<String>,
        icon: Option<String>,
    ) -> Result<()> {
        let v = self
            .api
            .update_vault(
                vault_id,
                &UpdateVaultRequest {
                    name: None,
                    session_logging: None,
                    color: Some(color.clone().unwrap_or_default()),
                    icon: Some(icon.clone().unwrap_or_default()),
                },
            )
            .await?;
        check_style_saved(&color, &icon, &v.color, &v.icon)?;
        self.store
            .set_vault_style(vault_id, v.color.as_deref(), v.icon.as_deref())?;
        self.emit(SyncEvent::VaultsChanged);
        Ok(())
    }

    // ───────────────────────────── realtime ─────────────────────────────

    /// Run until cancelled: initial sync, WebSocket nudges → targeted syncs,
    /// periodic full syncs, reconnect with backoff. Stops on its own when the
    /// server revokes the session (after emitting
    /// [`SyncEvent::SessionRevoked`]).
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let mut backoff = Duration::from_secs(1);
        loop {
            if cancel.is_cancelled() {
                return;
            }
            let began = Instant::now();
            match self.session(&cancel).await {
                Ok(Stop::Cancelled) => return,
                Ok(Stop::Revoked) => {
                    tracing::info!("sync: realtime session revoked by the server");
                    self.emit(SyncEvent::SessionRevoked);
                    return;
                }
                Ok(Stop::Disconnected) => {
                    tracing::info!(
                        after_s = began.elapsed().as_secs(),
                        "sync: realtime connection closed"
                    );
                    backoff = Duration::from_secs(1);
                }
                Err(e) => {
                    if e.is_unauthorized() {
                        tracing::info!("sync: realtime session no longer authorized");
                        self.emit(SyncEvent::SessionRevoked);
                        return;
                    }
                    tracing::info!(
                        after_s = began.elapsed().as_secs(),
                        "sync: realtime session ended: {e}"
                    );
                }
            }
            tracing::debug!(
                retry_in_s = backoff.as_secs(),
                "sync: realtime reconnecting"
            );
            self.emit(SyncEvent::Disconnected);
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }

    async fn session(&self, cancel: &CancellationToken) -> Result<Stop> {
        let token = self.api.token().ok_or(CoreError::NotSignedIn)?;
        let url = self.api.ws_url()?;
        let started = Instant::now();
        tracing::debug!(
            host = url.host_str().unwrap_or(""),
            "sync: realtime connecting"
        );
        let (mut ws, _) = tokio::select! {
            _ = cancel.cancelled() => return Ok(Stop::Cancelled),
            r = tokio_tungstenite::connect_async(url.as_str()) => r.map_err(|e| CoreError::Ws(e.to_string()))?,
        };
        let auth = serde_json::to_string(&ClientMessage::Auth { token })?;
        ws.send(Message::Text(auth.into()))
            .await
            .map_err(|e| CoreError::Ws(e.to_string()))?;

        // First frame is Hello (or an error) — treat anything else as a
        // protocol violation.
        let hello = tokio::select! {
            _ = cancel.cancelled() => return Ok(Stop::Cancelled),
            m = ws.next() => m,
        };
        match decode(hello)? {
            Some(ServerMessage::Hello { vault_ids, .. }) => {
                tracing::info!(
                    ms = started.elapsed().as_millis(),
                    vaults = vault_ids.len(),
                    "sync: realtime connected"
                );
                self.emit(SyncEvent::Connected);
                if self.vault_set_differs(&vault_ids)? {
                    account::refresh_vaults(&self.api, &self.store).await?;
                    self.emit(SyncEvent::VaultsChanged);
                }
            }
            Some(ServerMessage::Error { code, message }) => {
                if code == "unauthorized" || code == "auth_required" {
                    return Ok(Stop::Revoked);
                }
                return Err(CoreError::Ws(format!("{code}: {message}")));
            }
            Some(ServerMessage::SessionRevoked) => return Ok(Stop::Revoked),
            Some(other) => return Err(CoreError::Ws(format!("unexpected first frame {other:?}"))),
            None => return Ok(Stop::Disconnected),
        }

        // Catch up on anything missed while offline.
        if let Err(e) = self.sync_once().await {
            if e.is_unauthorized() {
                return Ok(Stop::Revoked);
            }
            tracing::warn!("initial sync failed: {e}");
        }

        let my_device = self.store.account()?.map(|a| a.device_id);
        let mut pending = Pending::default();
        let mut ping = tokio::time::interval(Duration::from_secs(30));
        ping.tick().await;
        if let Some(frame) = self.presence_frame()?
            && ws.send(Message::Text(frame.into())).await.is_err()
        {
            return Ok(Stop::Disconnected);
        }
        let mut heartbeat = tokio::time::interval(PRESENCE_HEARTBEAT);
        heartbeat.tick().await;
        let mut full = tokio::time::interval(self.opts.interval);
        full.tick().await;
        let debounce = tokio::time::sleep(Duration::MAX);
        tokio::pin!(debounce);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = ws.close(None).await;
                    return Ok(Stop::Cancelled);
                }
                _ = ping.tick() => {
                    let msg = serde_json::to_string(&ClientMessage::Ping)?;
                    if ws.send(Message::Text(msg.into())).await.is_err() {
                        return Ok(Stop::Disconnected);
                    }
                }
                _ = full.tick() => {
                    pending.full = true;
                    debounce.as_mut().reset(tokio::time::Instant::now());
                }
                _ = self.presence_kick.notified() => {
                    let frame = serde_json::to_string(&ClientMessage::Presence { sessions: self.presence() })?;
                    if ws.send(Message::Text(frame.into())).await.is_err() {
                        return Ok(Stop::Disconnected);
                    }
                    heartbeat.reset();
                }
                _ = heartbeat.tick() => {
                    if let Some(frame) = self.presence_frame()?
                        && ws.send(Message::Text(frame.into())).await.is_err()
                    {
                        return Ok(Stop::Disconnected);
                    }
                }
                _ = self.kick.notified() => {
                    pending.full = true;
                    debounce.as_mut().reset(tokio::time::Instant::now() + self.opts.debounce);
                }
                _ = &mut debounce => {
                    let work = std::mem::take(&mut pending);
                    debounce.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(86_400 * 365));
                    if let Err(e) = self.flush(work).await {
                        if e.is_unauthorized() {
                            return Ok(Stop::Revoked);
                        }
                        tracing::warn!("sync after notification failed: {e}");
                    }
                }
                frame = ws.next() => {
                    let Some(msg) = decode(frame)? else {
                        return Ok(Stop::Disconnected);
                    };
                    match msg {
                        ServerMessage::Hello { .. } | ServerMessage::Pong => {}
                        ServerMessage::VaultChanged { vault_id, seq, device_id } => {
                            if device_id.is_some() && device_id == my_device {
                                continue;
                            }
                            let known = self.store.vault(vault_id).ok();
                            match known {
                                Some(v) if v.cursor >= seq => continue,
                                Some(_) => pending.vaults.push(vault_id),
                                None => pending.vault_list = true,
                            }
                        }
                        ServerMessage::HistoryChanged { seq } => {
                            let cur = self.store.account()?.map_or(0, |a| a.history_cursor);
                            if seq > cur {
                                pending.history = true;
                            }
                        }
                        ServerMessage::LogsChanged { seq } => {
                            let cur = self.store.account()?.map_or(0, |a| a.logs_cursor);
                            if seq > cur {
                                pending.logs = true;
                            }
                        }
                        ServerMessage::VaultLogsChanged { vault_id, seq } => {
                            match self.store.vault(vault_id).ok() {
                                Some(v) if v.logs_cursor >= seq => {}
                                Some(_) => pending.logs = true,
                                None => pending.vault_list = true,
                            }
                        }
                        ServerMessage::VaultsUpdated | ServerMessage::TeamsUpdated => {
                            pending.vault_list = true;
                        }
                        ServerMessage::AccountUpdated => {
                            pending.account = true;
                            // Possibly "show me again" after hiding, from any device.
                            if !self.presence().is_empty() {
                                self.republish_presence();
                            }
                        }
                        ServerMessage::PresenceChanged { team_id } => {
                            self.emit(SyncEvent::PresenceChanged { team_id });
                            if matches!(self.presence_in_team(team_id), Ok(true)) {
                                self.republish_presence();
                            }
                        }
                        ServerMessage::SessionRevoked => return Ok(Stop::Revoked),
                        ServerMessage::Error { code, message } => {
                            tracing::warn!("server ws error {code}: {message}");
                        }
                    }
                    if pending.any() {
                        debounce.as_mut().reset(tokio::time::Instant::now() + self.opts.debounce);
                    }
                }
            }
        }
    }

    fn vault_set_differs(&self, server: &[Uuid]) -> Result<bool> {
        let local: Vec<Uuid> = self
            .store
            .vaults()?
            .into_iter()
            .filter(|v| v.kind.is_synced())
            .map(|v| v.id)
            .collect();
        Ok(local.len() != server.len() || server.iter().any(|id| !local.contains(id)))
    }

    async fn flush(&self, work: Pending) -> Result<()> {
        if work.account {
            let me = self.api.account().await?;
            self.store.update_account_profile(
                &me.user.email,
                me.user.display_name.as_deref(),
                me.user.avatar.as_deref(),
                me.user.is_admin,
            )?;
            self.emit(SyncEvent::AccountChanged);
        }
        if work.vault_list {
            account::refresh_vaults(&self.api, &self.store).await?;
            self.emit(SyncEvent::VaultsChanged);
        }
        if work.full || work.vault_list {
            self.sync_once().await?;
            return Ok(());
        }
        let _guard = self.running.lock().await;
        let mut report = SyncReport::default();
        if !work.vaults.is_empty() {
            let mut ids = work.vaults;
            ids.sort();
            ids.dedup();
            for id in &ids {
                self.sync_vault_into(*id, &mut report).await?;
            }
            self.pull_entities_into(&ids, &mut report).await?;
        }
        if work.history {
            self.sync_history_into(&mut report).await?;
        }
        if work.logs {
            self.sync_logs_into(&mut report).await?;
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Pending {
    full: bool,
    vault_list: bool,
    account: bool,
    history: bool,
    logs: bool,
    vaults: Vec<Uuid>,
}

impl Pending {
    fn any(&self) -> bool {
        self.full
            || self.vault_list
            || self.account
            || self.history
            || self.logs
            || !self.vaults.is_empty()
    }
}

enum Stop {
    Cancelled,
    Revoked,
    Disconnected,
}

type WsFrame = Option<std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>;

/// `Ok(None)` = connection closed.
fn decode(frame: WsFrame) -> Result<Option<ServerMessage>> {
    match frame {
        None | Some(Ok(Message::Close(_))) => Ok(None),
        Some(Err(e)) => Err(CoreError::Ws(e.to_string())),
        Some(Ok(Message::Text(t))) => Ok(Some(serde_json::from_str(&t)?)),
        Some(Ok(Message::Binary(b))) => Ok(Some(serde_json::from_slice(&b)?)),
        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
            Ok(Some(ServerMessage::Pong))
        }
    }
}

/// A restricted group as the clients list it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RestrictedGroup {
    /// Collection id.
    pub id: Uuid,
    /// Decrypted name; `None` while locked or offline.
    pub name: Option<String>,
    /// Current key version.
    pub key_version: u64,
    /// Someone's access ended since the last rotation.
    pub rotation_owed: bool,
    /// This device holds the current key.
    pub unlocked: bool,
    /// The signed-in account manages it.
    pub manager: bool,
    /// People in it.
    pub members: usize,
    /// Who took it over last, after its managers left: display name or
    /// email. Stays visible so a manager who is in fact still there notices.
    pub taken_over_by: Option<String>,
    /// The signed-in account holds the key and every manager is gone, so it
    /// can take the group over.
    pub can_take_over: bool,
}

/// A person who is, or could be, in a restricted group, for the members
/// screen.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CollectionCandidate {
    /// Account.
    pub user_id: Uuid,
    /// Email, while they're in the vault.
    pub email: Option<String>,
    /// Display name, while they're in the vault.
    pub display_name: Option<String>,
    /// Short fingerprint of the identity to compare out of band: the one the
    /// server publishes, or the logged one for someone who left. `None` while
    /// their app hasn't published a signing key.
    pub fingerprint: Option<String>,
    /// Their mode, when the log has them in the group.
    pub mode: Option<labterm_crypto::memberlog::Mode>,
    /// They manage the group.
    pub manager: bool,
    /// The log names them but they left the vault: remove them and rotate.
    pub left_vault: bool,
    /// The identity the server publishes differs from the logged one: confirm
    /// the new fingerprint before trusting it (re-key), or remove them.
    pub key_changed: bool,
}

/// The identity the server publishes for a vault member, when its signing
/// key proof verifies against their account id and box key.
fn published_identity(
    m: &labterm_proto::vault::VaultMember,
) -> Option<labterm_crypto::signing::AccountIdentity> {
    use labterm_crypto::encoding::unb64_array;
    let identity = labterm_crypto::signing::AccountIdentity {
        box_public: unb64_array::<32>(&m.public_key).ok()?,
        sign_public: unb64_array::<32>(m.sign_public_key.as_deref()?).ok()?,
    };
    let proof = unb64_array::<64>(m.sign_key_proof.as_deref()?).ok()?;
    identity
        .verify_binding(&m.user_id.to_string(), &proof)
        .ok()?;
    Some(identity)
}

/// The suite 2 identity the server publishes for a vault member, when its
/// binding proof (Ed25519 and ML-DSA-87 over the account id and all four
/// keys) verifies and its suite 1 half is the published, proven one.
fn published_identity2(
    m: &labterm_proto::vault::VaultMember,
) -> Option<labterm_crypto::suite2::AccountIdentity2> {
    use labterm_crypto::encoding::{unb64, unb64_array};
    use labterm_crypto::suite2::{AccountIdentity2, BindingProof, KemPublicKey, VerifyingKey};
    let p = m.suite2.as_ref()?;
    let identity = AccountIdentity2 {
        suite1: published_identity(m)?,
        kem: KemPublicKey::from_bytes(&unb64(m.kem_public_key.as_deref()?).ok()?).ok()?,
        sign: VerifyingKey::from_bytes(&unb64(&p.sign_public).ok()?).ok()?,
    };
    let proof = BindingProof {
        ed25519: unb64_array::<64>(&p.proof_ed25519).ok()?,
        ml_dsa: unb64(&p.proof_ml_dsa).ok()?,
    };
    identity
        .verify_binding(&m.user_id.to_string(), &proof)
        .ok()?;
    Some(identity)
}

/// Refuse a style change the server answered without saving (a server from
/// before vault and team styles drops the fields silently).
pub fn check_style_saved(
    color: &Option<String>,
    icon: &Option<String>,
    saved_color: &Option<String>,
    saved_icon: &Option<String>,
) -> Result<()> {
    if labterm_proto::style::saved_as_requested(
        color.as_deref(),
        icon.as_deref(),
        saved_color.as_deref(),
        saved_icon.as_deref(),
    ) {
        Ok(())
    } else {
        Err(CoreError::Invalid(
            "the server did not save the colour or icon; it may need an update".into(),
        ))
    }
}

fn api_code(e: &CoreError) -> String {
    match e {
        CoreError::Api { code, .. } => code.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_crypto::keys::SymmetricKey;

    #[test]
    fn default_options_are_within_server_limits() {
        let o = SyncOptions::default();
        assert!(o.batch <= MAX_BATCH);
        assert_eq!(o.conflict, ConflictPolicy::NewestWins);
    }

    #[test]
    fn error_message_names_kinds_the_server_does_not_know() {
        let id = Uuid::nil();
        let mut r = SyncReport {
            errors: vec![(id, "too_large".into())],
            ..SyncReport::default()
        };
        assert_eq!(r.error_message().unwrap(), format!("too_large ({id})"));
        r.errors.push((id, UNKNOWN_KIND.into()));
        r.unknown_kinds = vec!["oidc_provider".into(), "transport".into()];
        let m = r.error_message().unwrap();
        assert!(m.contains("OpenID providers, network transports"), "{m}");
        assert!(m.contains("older version"), "{m}");
        assert!(SyncReport::default().error_message().is_none());
    }

    #[test]
    fn decode_handles_control_frames() {
        assert!(decode(None).unwrap().is_none());
        assert!(matches!(
            decode(Some(Ok(Message::Ping(vec![].into())))).unwrap(),
            Some(ServerMessage::Pong)
        ));
        let m = decode(Some(Ok(Message::Text(
            r#"{"type":"history_changed","seq":5}"#.into(),
        ))))
        .unwrap();
        assert!(matches!(m, Some(ServerMessage::HistoryChanged { seq: 5 })));
        let team_id = Uuid::new_v4();
        let m = decode(Some(Ok(Message::Text(
            format!(r#"{{"type":"presence_changed","team_id":"{team_id}"}}"#).into(),
        ))))
        .unwrap();
        assert!(matches!(m, Some(ServerMessage::PresenceChanged { team_id: t }) if t == team_id));
    }

    #[tokio::test]
    async fn presence_is_deduplicated_and_only_kicks_on_change() {
        let api = Arc::new(ApiClient::new("https://example.test").unwrap());
        let store = Arc::new(Store::open_in_memory(SymmetricKey::generate()).unwrap());
        let engine = SyncEngine::new(api, store, SyncOptions::default());
        assert!(
            engine.presence_frame().unwrap().is_none(),
            "nothing → no heartbeat"
        );

        let since = time::OffsetDateTime::now_utc();
        let a = PresenceSession {
            vault_id: Uuid::new_v4(),
            host_id: Uuid::new_v4(),
            protocol: "ssh".into(),
            since,
        };
        let b = PresenceSession {
            vault_id: a.vault_id,
            host_id: Uuid::new_v4(),
            protocol: "sftp".into(),
            since: since - time::Duration::seconds(5),
        };
        engine.set_presence(vec![a.clone(), b.clone(), a.clone()]);
        assert_eq!(
            engine.presence(),
            vec![b.clone(), a.clone()],
            "sorted by start, deduplicated"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), engine.presence_kick.notified())
                .await
                .is_ok(),
            "change wakes the sender"
        );

        engine.set_presence(vec![b.clone(), a.clone()]);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), engine.presence_kick.notified())
                .await
                .is_err(),
            "same list → no wake-up"
        );

        let frame = engine.presence_frame().unwrap().expect("heartbeat frame");
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "presence");
        assert_eq!(v["sessions"].as_array().unwrap().len(), 2);
        assert!(frame.contains(&a.host_id.to_string()));
        assert!(!frame.contains("password") && !frame.contains("address"));

        engine.set_presence(Vec::new());
        assert!(engine.presence().is_empty());
        assert!(engine.presence_frame().unwrap().is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), engine.presence_kick.notified())
                .await
                .is_ok(),
            "clearing is pushed right away"
        );
    }

    #[tokio::test]
    async fn republish_resends_unchanged_list_only_for_own_teams() {
        use crate::store::LocalVaultKind;
        use labterm_proto::vault::VaultRole;

        let api = Arc::new(ApiClient::new("https://example.test").unwrap());
        let store = Arc::new(Store::open_in_memory(SymmetricKey::generate()).unwrap());
        let team = Uuid::new_v4();
        let vault = Uuid::new_v4();
        store
            .upsert_vault(
                vault,
                LocalVaultKind::Team,
                "Ops",
                Some(team),
                VaultRole::Editor,
                Some(&SymmetricKey::generate()),
                1,
            )
            .unwrap();
        let engine = SyncEngine::new(api, store, SyncOptions::default());

        assert!(!engine.presence_in_team(team).unwrap(), "nothing live");

        engine.set_presence(vec![PresenceSession {
            vault_id: vault,
            host_id: Uuid::new_v4(),
            protocol: "ssh".into(),
            since: time::OffsetDateTime::now_utc(),
        }]);
        engine.presence_kick.notified().await;

        assert!(engine.presence_in_team(team).unwrap());
        assert!(
            !engine.presence_in_team(Uuid::new_v4()).unwrap(),
            "another team's switch does not concern us"
        );

        engine.republish_presence();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), engine.presence_kick.notified())
                .await
                .is_ok(),
            "explicit republish wakes the sender without a list change"
        );
    }
}
