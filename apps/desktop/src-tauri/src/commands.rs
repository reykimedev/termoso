//! IPC surface. Every command is a thin adapter over `labterm-core`; the
//! webview never sees keys, tokens or plaintext secrets it did not enter.

use labterm_core::model::AnyEntity;
use labterm_core::secrets::MasterKeySource;
use labterm_core::sftp::RemoteEntry;
use labterm_core::store::{CommandHistory, HistoryItem, VaultConnection};
use labterm_core::store::{EntityFilter, LocalVault};
use labterm_core::terminal::TermSize;
use labterm_proto::entities::is_known_kind;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Manager, Runtime, State};
use tauri_plugin_deep_link::DeepLinkExt;
use uuid::Uuid;

use crate::account;
use crate::edits::{self, EditInfo};
use crate::error::{DesktopError, Result};
use crate::hosts::{self, GroupForm, GroupNode, HostCard, HostForm, Inherited, TagForm, TagInfo};
use crate::prompts::PromptAnswer;
use crate::sessions::{self, OpenTarget, SessionInfo};
use crate::sftp::{self, Conflict, Direction, Listing, SftpInfo, SftpTarget, TransferInfo};
use crate::state::{AppState, Settings};
use crate::tab_windows::Windows;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// The bundle's version (`-dev.N` on the dev channel), as the updater sees it.
    pub version: String,
    /// Full commit hash the binary was built from (`build.rs`).
    pub commit: &'static str,
    /// `None` on stable, `Some("dev")` on the dev channel.
    pub channel: Option<&'static str>,
    /// Feed used when Settings → Updates has no custom one.
    pub update_feed: &'static str,
    /// Whether in-app updates are available in this build (`update::enabled`).
    pub updates_enabled: bool,
    pub profile_dir: String,
    pub device_id: Uuid,
    pub master_key_source: MasterKeySource,
    pub signed_in: bool,
    pub platform: &'static str,
}

#[tauri::command]
pub fn app_info<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>) -> Result<AppInfo> {
    Ok(AppInfo {
        version: app.package_info().version.to_string(),
        commit: env!("LABTERM_BUILD_COMMIT"),
        channel: crate::update::CHANNEL,
        update_feed: crate::update::DEFAULT_FEED,
        updates_enabled: crate::update::enabled(&app),
        profile_dir: state.profile_dir.display().to_string(),
        device_id: state.store()?.device_id()?,
        master_key_source: state.master_source(),
        signed_in: state.store()?.account()?.is_some(),
        platform: std::env::consts::OS,
    })
}

/// Debug log files, newest first (Settings → About → Debug log).
#[tauri::command]
pub fn debug_log_files() -> Result<Vec<labterm_core::debuglog::LogFile>> {
    Ok(labterm_core::debuglog::list()?)
}

/// The end of one debug log file, redacted, one entry per line.
#[tauri::command]
pub fn debug_log_read(name: String) -> Result<Vec<String>> {
    Ok(labterm_core::debuglog::read(&name)?)
}

/// Leave for real, bypassing the close-to-tray behaviour of the window.
#[tauri::command]
pub fn app_quit<R: Runtime>(app: AppHandle<R>) {
    app.exit(0);
}

/// Links the command line asked for at launch (`labterm ssh …`), reported once;
/// later ones arrive as the `quick-action` event.
#[tauri::command]
pub fn launch_links(links: tauri::State<'_, crate::quick::LaunchLinks>) -> Vec<String> {
    links.take()
}

/// `sz` on the remote: receive its files into `dir`.
#[tauri::command]
pub async fn zmodem_receive<R: Runtime>(app: AppHandle<R>, id: Uuid, dir: String) -> Result<()> {
    crate::zmodem::receive(app, id, dir).await
}

/// `rz` on the remote: send these local files.
#[tauri::command]
pub async fn zmodem_send<R: Runtime>(
    app: AppHandle<R>,
    id: Uuid,
    paths: Vec<String>,
) -> Result<()> {
    crate::zmodem::send(app, id, paths).await
}

#[tauri::command]
pub async fn zmodem_cancel<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    crate::zmodem::cancel(app, id).await
}

/// Files the app was launched with (file associations, "Open with…"),
/// reported once; later ones arrive as the `files-opened` event.
#[tauri::command]
pub fn launch_files(files: tauri::State<'_, crate::quick::LaunchFiles>) -> Vec<String> {
    files.take()
}

/// Register this binary as the handler for the `labterm://`, `ssh://` and
/// `telnet://` schemes for the current user. Installers do this already; the command
/// covers AppImage / portable builds. Returns the schemes now registered.
#[tauri::command]
pub fn deep_links_register<R: Runtime>(app: AppHandle<R>) -> Result<Vec<String>> {
    let links = app.deep_link();
    links
        .register_all()
        .map_err(|e| DesktopError::new("deep_link", e.to_string()))?;
    // termoso:// still opens links from before the rename and the sign-in callback. rename:keep
    Ok(["labterm", "termoso", "ssh", "telnet"] // rename:keep
        .into_iter()
        .filter(|s| links.is_registered(s).unwrap_or(false))
        .map(str::to_string)
        .collect())
}

#[tauri::command]
pub fn settings_get(state: State<'_, AppState>) -> Result<Settings> {
    state.settings()
}

#[tauri::command]
pub async fn settings_set<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    settings: Settings,
) -> Result<Settings> {
    let before = state.settings()?;
    state.save_settings(&settings)?;
    if before.serve_ssh_agent != settings.serve_ssh_agent {
        crate::agent_server::reconcile(&app).await?;
    }
    if before.sync_credentials != settings.sync_credentials {
        account::set_credential_sync(&app, settings.sync_credentials).await?;
    } else if before.sync_conflict != settings.sync_conflict
        || before.sync_interval_seconds != settings.sync_interval_seconds
        || before.upload_logs != settings.upload_logs
    {
        account::reconfigure(&app).await?;
    }
    Ok(settings)
}

#[tauri::command]
pub fn vaults_list(state: State<'_, AppState>) -> Result<Vec<LocalVault>> {
    Ok(state.store()?.vaults()?)
}

#[tauri::command]
pub fn vault_default(state: State<'_, AppState>) -> Result<LocalVault> {
    if let Some(p) = state.store()?.personal_vault()?
        && p.unlocked
    {
        return Ok(p);
    }
    Ok(state.store()?.local_vault()?)
}

fn check_kind(kind: &str) -> Result<()> {
    if is_known_kind(kind) {
        Ok(())
    } else {
        Err(DesktopError::invalid(format!("unknown entity kind {kind}")))
    }
}

/// List entities of `kind` (all unlocked vaults when `vault_id` is omitted).
#[tauri::command]
pub async fn entities_list(
    state: State<'_, AppState>,
    kind: String,
    vault_id: Option<Uuid>,
) -> Result<Vec<AnyEntity>> {
    check_kind(&kind)?;
    Ok(state.store()?.list_any(&EntityFilter {
        vault_id,
        kind: Some(kind),
        include_deleted: false,
    })?)
}

#[tauri::command]
pub async fn entity_get(state: State<'_, AppState>, id: Uuid) -> Result<Option<AnyEntity>> {
    Ok(state.store()?.get_any(id)?)
}

/// Create (no `id`) or replace (`id`) an entity. The payload must be a full
/// object of the kind's schema; Rust validates it by deserialising into the
/// typed model before writing.
#[tauri::command]
pub async fn entity_save(
    state: State<'_, AppState>,
    kind: String,
    vault_id: Uuid,
    id: Option<Uuid>,
    data: serde_json::Value,
) -> Result<AnyEntity> {
    check_kind(&kind)?;
    validate_payload(&kind, &data)?;
    let id = id.unwrap_or_else(Uuid::new_v4);
    state.store()?.put_raw(vault_id, &kind, id, &data)?;
    state
        .store()?
        .get_any(id)?
        .ok_or_else(|| DesktopError::not_found(format!("entity {id}")))
}

#[tauri::command]
pub async fn entity_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    state.store()?.delete(id)?;
    Ok(())
}

#[tauri::command]
pub async fn entity_move(state: State<'_, AppState>, id: Uuid, vault_id: Uuid) -> Result<Uuid> {
    Ok(state.store()?.move_to_vault(id, vault_id)?)
}

/// Reject payloads that do not match the typed schema so a UI bug cannot
/// write garbage into the vault.
fn validate_payload(kind: &str, data: &serde_json::Value) -> Result<()> {
    use labterm_core::model as m;
    macro_rules! check {
        ($($k:literal => $ty:ty),* $(,)?) => {
            match kind {
                $($k => { serde_json::from_value::<$ty>(data.clone())?; })*
                _ => {}
            }
        };
    }
    check! {
        "group" => m::Group,
        "host" => m::Host,
        "ssh_config" => m::SshConfig,
        "telnet_config" => m::TelnetConfig,
        "webdav_config" => m::WebDavConfig,
        "s3_config" => m::S3Config,
        "identity" => m::Identity,
        "ssh_key" => m::SshKey,
        "ssh_certificate" => m::SshCertificate,
        "known_host" => m::KnownHost,
        "snippet" => m::Snippet,
        "pf_rule" => m::PfRule,
        "proxy" => m::Proxy,
        "host_chain" => m::HostChain,
        "tag" => m::Tag,
        "tag_host" => m::TagHost,
        "color_scheme" => m::ColorScheme,
        "oidc_provider" => m::OidcProvider,
        "transport" => m::Transport,
        "ai_key" => m::AiKey,
        "cluster" => m::Cluster,
        "labdex" => m::LabdexSource,
        "project" => m::Project,
        "web_link" => m::WebLinkItem,
    }
    Ok(())
}

// ───────────────────────────── hosts façade ─────────────────────────────

#[tauri::command]
pub async fn hosts_list(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<HostCard>> {
    hosts::cards(&*state.store()?, vault_id)
}

#[tauri::command]
pub async fn host_form(state: State<'_, AppState>, id: Uuid) -> Result<HostForm> {
    labterm_client::access::host_form(&*state.store()?, id)
}

#[tauri::command]
pub async fn host_save(state: State<'_, AppState>, form: HostForm) -> Result<HostCard> {
    hosts::save(&*state.store()?, &form)
}

/// Certificate chain / private key found in a PEM file, split for the WebDAV
/// editor's two fields. Nothing is stored until the host is saved.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PemParts {
    pub certificate: String,
    pub private_key: String,
}

#[tauri::command]
pub async fn webdav_pem_file(path: String) -> Result<PemParts> {
    let parts = labterm_core::webdav::split_client_pem(&std::fs::read_to_string(&path)?)?;
    Ok(PemParts {
        certificate: parts.certificate,
        private_key: parts.private_key,
    })
}

/// Validate a pasted certificate + key pair and return the leaf fingerprint.
#[tauri::command]
pub async fn webdav_client_identity_inspect(
    certificate: String,
    private_key: String,
) -> Result<String> {
    Ok(labterm_core::webdav::ClientIdentity::from_pem(&certificate, &private_key)?.fingerprint())
}

#[tauri::command]
pub async fn host_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    hosts::delete(&*state.store()?, id)
}

#[tauri::command]
pub async fn hosts_delete(state: State<'_, AppState>, ids: Vec<Uuid>) -> Result<()> {
    for id in ids {
        hosts::delete(&*state.store()?, id)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn host_duplicate(state: State<'_, AppState>, id: Uuid) -> Result<HostCard> {
    hosts::duplicate(&*state.store()?, id)
}

#[tauri::command]
pub async fn hosts_move(
    state: State<'_, AppState>,
    ids: Vec<Uuid>,
    group_id: Option<Uuid>,
) -> Result<()> {
    hosts::move_hosts(&*state.store()?, &ids, group_id)
}

#[tauri::command]
pub async fn hosts_copy_to_vault(
    state: State<'_, AppState>,
    ids: Vec<Uuid>,
    vault_id: Uuid,
    move_hosts: bool,
    with_credentials: Option<bool>,
) -> Result<Vec<Uuid>> {
    let creds = if with_credentials.unwrap_or(true) {
        hosts::CopyCredentials::Shared
    } else {
        hosts::CopyCredentials::Personal
    };
    if move_hosts {
        hosts::move_to_vault(&*state.store()?, &ids, vault_id, creds)
    } else {
        hosts::copy_to_vault(&*state.store()?, &ids, vault_id, creds)
    }
}

/// Preview a move or copy of hosts and groups into another vault.
#[tauri::command]
pub async fn vault_transfer_plan(
    state: State<'_, AppState>,
    request: labterm_client::vaultmove::TransferRequest,
) -> Result<labterm_client::vaultmove::TransferPlan> {
    labterm_client::vaultmove::plan(&*state.store()?, &request)
}

/// Move or copy hosts and groups into another vault.
#[tauri::command]
pub async fn vault_transfer(
    state: State<'_, AppState>,
    request: labterm_client::vaultmove::TransferRequest,
) -> Result<labterm_client::vaultmove::TransferResult> {
    labterm_client::vaultmove::apply(&*state.store()?, &request)
}

/// Serial devices on this machine; enumeration is local only.
#[tauri::command]
pub async fn serial_ports() -> Result<Vec<labterm_core::serial::PortInfo>> {
    tokio::task::spawn_blocking(labterm_core::serial::available_ports)
        .await
        .map_err(|e| DesktopError::new("internal", e.to_string()))
}

/// Shells installed on this machine for the "Local terminal" setting: the
/// login shell first, then `/etc/shells` (Unix) or PowerShell / cmd / WSL
/// distributions (Windows). Enumeration is local only.
#[tauri::command]
pub async fn local_shells() -> Result<Vec<String>> {
    tokio::task::spawn_blocking(sessions::local_shells)
        .await
        .map_err(|e| DesktopError::new("internal", e.to_string()))
}

#[tauri::command]
pub async fn host_inherited(
    state: State<'_, AppState>,
    group_id: Option<Uuid>,
    vault_id: Option<Uuid>,
    tag_ids: Option<Vec<Uuid>>,
) -> Result<Inherited> {
    let store = state.store()?;
    match vault_id {
        Some(v) => hosts::inherited_for(&store, v, group_id, &tag_ids.unwrap_or_default()),
        None => hosts::inherited(&store, group_id),
    }
}

#[tauri::command]
pub async fn groups_list(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<GroupNode>> {
    hosts::groups(&*state.store()?, vault_id)
}

#[tauri::command]
pub async fn group_save(
    state: State<'_, AppState>,
    vault_id: Uuid,
    id: Option<Uuid>,
    label: String,
    parent_id: Option<Uuid>,
) -> Result<GroupNode> {
    hosts::save_group(&*state.store()?, vault_id, id, &label, parent_id)
}

#[tauri::command]
pub async fn group_form(state: State<'_, AppState>, id: Uuid) -> Result<GroupForm> {
    labterm_client::access::group_form(&*state.store()?, id)
}

#[tauri::command]
pub async fn group_save_form(state: State<'_, AppState>, form: GroupForm) -> Result<GroupNode> {
    hosts::save_group_form(&*state.store()?, &form)
}

#[tauri::command]
pub async fn group_duplicate(state: State<'_, AppState>, id: Uuid) -> Result<GroupNode> {
    hosts::duplicate_group(&*state.store()?, id)
}

#[tauri::command]
pub async fn group_delete(
    state: State<'_, AppState>,
    id: Uuid,
    recursive: Option<bool>,
) -> Result<()> {
    let delete = if recursive.unwrap_or(false) {
        hosts::delete_group_recursive
    } else {
        hosts::delete_group
    };
    crate::cloud_sync::delete_group_with(&*state.store()?, id, delete)
}

#[tauri::command]
pub async fn tags_list(state: State<'_, AppState>, vault_id: Option<Uuid>) -> Result<Vec<TagInfo>> {
    hosts::tags(&*state.store()?, vault_id)
}

#[tauri::command]
pub async fn tag_update(
    state: State<'_, AppState>,
    id: Uuid,
    label: String,
    color: Option<String>,
) -> Result<TagInfo> {
    hosts::tag_update(&*state.store()?, id, label, color)
}

#[tauri::command]
pub async fn tag_form(state: State<'_, AppState>, id: Uuid) -> Result<TagForm> {
    hosts::tag_form(&*state.store()?, id)
}

#[tauri::command]
pub async fn tag_save_form(state: State<'_, AppState>, form: TagForm) -> Result<TagInfo> {
    hosts::save_tag_form(&*state.store()?, &form)
}

#[tauri::command]
pub async fn tag_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    hosts::tag_delete(&*state.store()?, id)
}

#[tauri::command]
pub async fn tags_merge(
    state: State<'_, AppState>,
    sources: Vec<Uuid>,
    target: Uuid,
) -> Result<TagInfo> {
    hosts::tags_merge(&*state.store()?, &sources, target)
}

/// Past connections with the vault each saved host lives in today, so the
/// UI can show only the active vault's share of the device-wide history.
#[tauri::command]
pub async fn history_connections(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<VaultConnection>> {
    Ok(state
        .store()?
        .connections_by_vault(limit.unwrap_or(50).clamp(1, 1000))?)
}

/// Write the connection log as JSON lines (oldest first, metadata only:
/// no session content, secrets or key material) to `path`, which the user
/// picked in the save dialog. Returns how many records were written.
#[tauri::command]
pub async fn history_connections_export(state: State<'_, AppState>, path: String) -> Result<usize> {
    let text = state.store()?.connections_jsonl()?;
    std::fs::write(&path, &text)
        .map_err(|e| crate::error::DesktopError::new("io", e.to_string()))?;
    Ok(text.lines().count())
}

/// Record a command line the user ran in a session. Called by the terminal
/// when the shell's OSC 133 markers delimit a finished command; only the
/// command text is stored (encrypted at rest), never the output.
#[tauri::command]
pub async fn history_record_command(
    state: State<'_, AppState>,
    host_id: Option<Uuid>,
    command: String,
) -> Result<Option<Uuid>> {
    let command = command.trim();
    if command.is_empty() || command.len() > 4096 {
        return Ok(None);
    }
    Ok(Some(state.store()?.record_command(&CommandHistory {
        host_id,
        command: command.to_string(),
    })?))
}

#[tauri::command]
pub async fn history_commands(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<HistoryItem<CommandHistory>>> {
    Ok(state
        .store()?
        .commands(limit.unwrap_or(500).clamp(1, 5000))?)
}

#[tauri::command]
pub async fn history_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    Ok(state.store()?.delete_history(id)?)
}

#[tauri::command]
pub async fn history_clear_commands(state: State<'_, AppState>) -> Result<()> {
    Ok(state
        .store()?
        .clear_history(Some(labterm_proto::sync::HistoryKind::Command))?)
}

#[tauri::command]
pub async fn history_clear_connections(state: State<'_, AppState>) -> Result<()> {
    Ok(state
        .store()?
        .clear_history(Some(labterm_proto::sync::HistoryKind::Connection))?)
}

#[tauri::command]
pub fn sessions_list(state: State<'_, AppState>) -> Vec<SessionInfo> {
    state.sessions.list()
}

/// Open a terminal session; output bytes stream through `output`.
/// `unattended`: an automatic reconnect, which never prompts (see
/// [`sessions::NEEDS_USER`]).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn terminal_open<R: Runtime>(
    app: AppHandle<R>,
    window: tauri::Window<R>,
    id: Option<Uuid>,
    target: OpenTarget,
    cols: u16,
    rows: u16,
    output: Channel<InvokeResponseBody>,
    unattended: Option<bool>,
) -> Result<SessionInfo> {
    if let Some(id) = id {
        app.state::<Windows>().own(window.label(), [id]);
    }
    let size = TermSize {
        cols: cols.max(2),
        rows: rows.max(1),
    };
    sessions::open(app, id, target, size, output, unattended.unwrap_or(false)).await
}

/// Attach a new output channel: after the webview reloaded, or in the window a tab moved to.
#[tauri::command]
pub fn terminal_attach(
    window: tauri::Window,
    state: State<'_, AppState>,
    windows: State<'_, Windows>,
    id: Uuid,
    output: Channel<InvokeResponseBody>,
) -> Result<()> {
    state.sessions.attach(id, output)?;
    windows.own(window.label(), [id]);
    Ok(())
}

#[tauri::command]
pub async fn terminal_write(state: State<'_, AppState>, id: Uuid, data: String) -> Result<()> {
    let term = state.sessions.terminal(id)?;
    term.write(data.as_bytes()).await?;
    state.multiplayer.typing(id);
    Ok(())
}

#[tauri::command]
pub async fn terminal_resize(
    state: State<'_, AppState>,
    id: Uuid,
    cols: u16,
    rows: u16,
) -> Result<()> {
    let term = state.sessions.terminal(id)?;
    let size = TermSize {
        cols: cols.max(2),
        rows: rows.max(1),
    };
    term.resize(size).await?;
    state.sessions.set_size(id, size);
    state.multiplayer.resized(id, size);
    Ok(())
}

/// Send a break on a serial console (or IAC BRK over Telnet).
#[tauri::command]
pub async fn terminal_send_break(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    let term = state.sessions.terminal(id)?;
    term.send_break().await?;
    Ok(())
}

#[tauri::command]
pub async fn terminal_close<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    sessions::close(&app, id).await
}

/// Answer a prompt raised by a connection attempt.
#[tauri::command]
pub fn prompt_answer(state: State<'_, AppState>, id: Uuid, answer: PromptAnswer) -> bool {
    state.prompts.answer(id, answer)
}

// ───────────────────────────── SFTP ─────────────────────────────

#[tauri::command]
pub fn sftp_sessions_list(state: State<'_, AppState>) -> Vec<SftpInfo> {
    state.sftp.list()
}

#[tauri::command]
pub async fn sftp_open<R: Runtime>(
    app: AppHandle<R>,
    id: Option<Uuid>,
    target: SftpTarget,
) -> Result<SftpInfo> {
    sftp::open(app, id, target).await
}

#[tauri::command]
pub async fn sftp_close<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    sftp::close(&app, id).await
}

/// True when the host has offline copies to browse.
#[tauri::command]
pub fn sftp_offline_available(state: State<'_, AppState>, host_id: Uuid) -> bool {
    sftp::offline_available(&state, host_id)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheSettings {
    /// False when the team policy forbids offline copies for this host.
    pub allowed: bool,
    pub enabled: bool,
    pub max_file_mib: u32,
    pub max_total_mib: u32,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
}

const MIB: u64 = 1024 * 1024;

#[tauri::command]
pub fn file_cache_settings(state: State<'_, AppState>, host_id: Uuid) -> Result<FileCacheSettings> {
    let store = state.store()?;
    let cfg = store.file_cache_config(host_id)?;
    let allowed = store
        .get::<labterm_proto::entities::payload::Host>(host_id)?
        .is_none_or(|h| !labterm_core::policy::offline_cache_denied(&store, h.vault_id));
    Ok(FileCacheSettings {
        allowed,
        enabled: cfg.enabled && allowed,
        max_file_mib: (cfg.max_file_bytes / MIB) as u32,
        max_total_mib: (cfg.max_total_bytes / MIB) as u32,
        include_paths: cfg.include_paths,
        exclude_paths: cfg.exclude_paths,
    })
}

#[tauri::command]
pub fn set_file_cache_settings(
    state: State<'_, AppState>,
    host_id: Uuid,
    settings: FileCacheSettings,
) -> Result<()> {
    let store = state.store()?;
    if settings.enabled
        && let Some(h) = store.get::<labterm_proto::entities::payload::Host>(host_id)?
        && labterm_core::policy::offline_cache_denied(&store, h.vault_id)
    {
        return Err(DesktopError::invalid(
            "team policy forbids offline copies of files from this host",
        ));
    }
    let current = store.file_cache_config(host_id)?;
    let cfg = labterm_core::store::FileCacheConfig {
        enabled: settings.enabled,
        max_file_bytes: u64::from(settings.max_file_mib.max(1)) * MIB,
        max_total_bytes: u64::from(settings.max_total_mib.max(1)) * MIB,
        include_paths: settings.include_paths,
        exclude_paths: settings.exclude_paths,
        saf_offline: current.saf_offline,
    };
    Ok(store.set_file_cache_config(host_id, &cfg)?)
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheHost {
    pub host_id: Uuid,
    pub label: String,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileCacheOverview {
    pub files: u64,
    pub bytes: u64,
    pub hosts: Vec<FileCacheHost>,
}

#[tauri::command]
pub fn file_cache_overview(state: State<'_, AppState>) -> Result<FileCacheOverview> {
    let store = state.store()?;
    let total = store.file_cache_usage(None)?;
    let mut hosts = Vec::new();
    for (id, u) in store.file_cache_hosts()? {
        let label = store
            .get::<labterm_proto::entities::payload::Host>(id)?
            .map(|h| h.data.label.clone())
            .unwrap_or_default();
        hosts.push(FileCacheHost {
            host_id: id,
            label,
            files: u.files,
            bytes: u.bytes,
        });
    }
    Ok(FileCacheOverview {
        files: total.files,
        bytes: total.bytes,
        hosts,
    })
}

/// Drop the copies of one host, or of all hosts (`None`).
#[tauri::command]
pub fn clear_file_cache(state: State<'_, AppState>, host_id: Option<Uuid>) -> Result<u64> {
    let store = state.store()?;
    let n = store.clear_file_cache(host_id)?;
    if host_id.is_none() {
        let _ = std::fs::remove_dir_all(state.profile_dir.join(sftp::FCACHE_DIR));
    }
    Ok(n)
}

#[tauri::command]
pub async fn sftp_list(
    state: State<'_, AppState>,
    id: Uuid,
    path: Option<String>,
) -> Result<Listing> {
    sftp::remote_list(&state, id, path).await
}

#[tauri::command]
pub async fn sftp_stat(state: State<'_, AppState>, id: Uuid, path: String) -> Result<RemoteEntry> {
    sftp::remote_stat(&state, id, path).await
}

#[tauri::command]
pub async fn sftp_diff(
    state: State<'_, AppState>,
    left: sftp::DiffSide,
    right: sftp::DiffSide,
) -> Result<sftp::DiffResult> {
    sftp::diff(&state, left, right).await
}

#[tauri::command]
pub async fn sftp_mkdir(state: State<'_, AppState>, id: Uuid, path: String) -> Result<()> {
    sftp::remote_mkdir(&state, id, path).await
}

#[tauri::command]
pub async fn sftp_rename(
    state: State<'_, AppState>,
    id: Uuid,
    from: String,
    to: String,
) -> Result<()> {
    sftp::remote_rename(&state, id, from, to).await
}

#[tauri::command]
pub async fn sftp_remove(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    recursive: bool,
) -> Result<()> {
    sftp::remote_remove(&state, id, path, recursive).await
}

#[tauri::command]
pub async fn sftp_chmod(
    state: State<'_, AppState>,
    id: Uuid,
    path: String,
    mode: u32,
) -> Result<()> {
    sftp::remote_chmod(&state, id, path, mode).await
}

#[tauri::command]
pub async fn sftp_copy(
    state: State<'_, AppState>,
    id: Uuid,
    from: String,
    to: String,
) -> Result<()> {
    sftp::remote_copy(&state, id, from, to).await
}

#[tauri::command]
pub fn local_home() -> String {
    sftp::local_home()
}

#[tauri::command]
pub async fn local_list(path: Option<String>) -> Result<Listing> {
    sftp::local_list(path).await
}

/// Drive roots for the local pane (Windows only; empty elsewhere).
#[tauri::command]
pub fn local_drives() -> Vec<String> {
    sftp::local_drives()
}

#[tauri::command]
pub async fn local_stat(path: String) -> Result<RemoteEntry> {
    sftp::local_stat(path).await
}

#[tauri::command]
pub async fn local_mkdir(path: String) -> Result<()> {
    sftp::local_mkdir(path).await
}

#[tauri::command]
pub async fn local_rename(from: String, to: String) -> Result<()> {
    sftp::local_rename(from, to).await
}

#[tauri::command]
pub async fn local_remove(path: String, recursive: bool) -> Result<()> {
    sftp::local_remove(path, recursive).await
}

/// Open a local file with the default application or `with`.
#[tauri::command]
pub fn local_open(path: String, with: Option<String>) -> Result<()> {
    let with = with.map(|w| w.trim().to_string()).filter(|w| !w.is_empty());
    edits::open_local(std::path::Path::new(&path), with.as_deref())
}

/// What already sits at the destination of a would-be transfer, if anything.
#[tauri::command]
pub async fn transfer_probe(
    state: State<'_, AppState>,
    sftp_id: Uuid,
    to_sftp_id: Option<Uuid>,
    direction: Direction,
    local: String,
    remote: String,
) -> Result<Option<RemoteEntry>> {
    sftp::transfer_probe(&state, sftp_id, to_sftp_id, direction, local, remote).await
}

/// Start an upload or download (files or whole directories); progress and
/// completion arrive as `transfer` events. `temp` marks uploads from the
/// drop staging area, which is cleaned up afterwards.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn transfer_start<R: Runtime>(
    app: AppHandle<R>,
    sftp_id: Uuid,
    to_sftp_id: Option<Uuid>,
    direction: Direction,
    local: String,
    remote: String,
    conflict: Option<Conflict>,
    temp: Option<bool>,
) -> Result<TransferInfo> {
    sftp::transfer_start(
        app,
        sftp_id,
        to_sftp_id,
        direction,
        local,
        remote,
        conflict.unwrap_or_default(),
        temp.unwrap_or(false),
    )
}

#[tauri::command]
pub async fn drop_begin() -> Result<String> {
    sftp::drop_begin().await
}

/// Raw-body command: the chunk is the request body, the target comes in
/// base64 headers (`x-drop-dir`, `x-drop-path`, `x-drop-append`).
#[tauri::command]
pub async fn drop_write(request: tauri::ipc::Request<'_>) -> Result<()> {
    use base64::Engine;
    let header = |name: &str| -> Result<String> {
        let raw = request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| DesktopError::invalid(format!("missing {name}")))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(|_| DesktopError::invalid(format!("bad {name}")))?;
        String::from_utf8(bytes).map_err(|_| DesktopError::invalid(format!("bad {name}")))
    };
    let dir = header("x-drop-dir")?;
    let rel = header("x-drop-path")?;
    let append = request
        .headers()
        .get("x-drop-append")
        .is_some_and(|v| v == "1");
    let bytes = match request.body() {
        tauri::ipc::InvokeBody::Raw(b) => b.clone(),
        tauri::ipc::InvokeBody::Json(_) => {
            return Err(DesktopError::invalid("drop_write expects a raw body"));
        }
    };
    sftp::drop_write(dir, rel, bytes, append).await
}

#[tauri::command]
pub async fn drop_mkdir(dir: String, rel: String) -> Result<()> {
    sftp::drop_mkdir(dir, rel).await
}

#[tauri::command]
pub async fn drop_abort(dir: String) -> Result<()> {
    sftp::drop_abort(dir).await
}

// ───────────────────────────── edit in place ─────────────────────────────

#[tauri::command]
pub fn syncs_list(state: State<'_, AppState>) -> Vec<crate::sync::SyncCard> {
    state.syncs.list()
}

/// Watch a local folder and upload every save under it to `remote` on an open
/// SFTP connection; progress arrives as `sftp_sync` events.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn sync_start<R: Runtime>(
    app: AppHandle<R>,
    sftp_id: Uuid,
    local: String,
    remote: String,
    ignore: Vec<String>,
    delete_remote: bool,
    upload_existing: bool,
    two_way: bool,
) -> Result<crate::sync::SyncInfo> {
    crate::sync::start(
        app,
        sftp_id,
        local,
        remote,
        ignore,
        delete_remote,
        upload_existing,
        two_way,
    )
    .await
}

#[tauri::command]
pub fn sync_stop<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    crate::sync::stop(&app, id)
}

#[tauri::command]
pub fn edits_list(state: State<'_, AppState>) -> Vec<EditInfo> {
    state.edits.list()
}

/// Download a remote file to a private temp dir, open it locally and upload
/// every save back; progress arrives as `sftp_edit` events.
#[tauri::command]
pub async fn edit_open<R: Runtime>(
    app: AppHandle<R>,
    sftp_id: Uuid,
    remote: String,
    with: Option<String>,
) -> Result<EditInfo> {
    edits::open(app, sftp_id, remote, with).await
}

#[tauri::command]
pub fn edit_upload_now(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    edits::upload_now(&state, id)
}

#[tauri::command]
pub async fn edit_close<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    edits::close(&app, id).await
}

#[tauri::command]
pub fn transfer_cancel<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    id: Uuid,
) -> bool {
    state.sftp.cancel_transfer(&app, id)
}

/// Interrupt a queued or running transfer; `transfer_resume` continues it
/// from the bytes already at the destination.
#[tauri::command]
pub fn transfer_pause(state: State<'_, AppState>, id: Uuid) -> bool {
    state.sftp.pause_transfer(id)
}

/// Queue a paused or failed transfer again (also serves as retry).
#[tauri::command]
pub fn transfer_resume<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    sftp::transfer_resume(app, id)
}

/// Drop a finished, failed or paused transfer from the queue.
#[tauri::command]
pub fn transfer_forget(state: State<'_, AppState>, id: Uuid) {
    state.sftp.forget_transfer(id)
}
