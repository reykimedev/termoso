//! The one object Kotlin holds: an open encrypted profile. Everything is
//! synchronous and cheap except key generation and connecting, which the
//! caller runs off the main thread (generation) or which run on the Rust
//! runtime and report back through the listener (sessions).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use labterm_client::hosts::{self, CopyCredentials};
use labterm_client::keychain;
use labterm_core::hostkey::KnownHosts;
use labterm_core::model::ResolvedHost;
use labterm_core::ssh::{IpVersion, SshTarget};
use labterm_core::store::Store;
use labterm_crypto::keys::SymmetricKey;
use zeroize::Zeroizing;

use crate::account::{
    AccountCard, AccountRuntime, AccountStatus, DeviceCard, LoginForm, LoginOutcome, MfaCard,
    MfaMethod, ReauthOutcome, RegisterForm, Registered, SecurityKeyCredential, SecurityKeyRequest,
    ServerCard, SsoDiscoverCard, SsoOutcome, SsoStarted, SyncListener, SyncStatus,
};
use crate::ai::{AiStatusCard, AiSuggestionCard, AiTarget};
use crate::clusters::{
    ClusterDraft, ClusterItem, ClusterLaunch, ClusterView, ClusterViewListener, KubeContextItem,
};
use crate::connect::SecretCache;
use crate::dto::*;
use crate::error::{MobileError, Result};
use crate::fido2::{self, Fido2GenerateDraft, Fido2Listener, Fido2LoadDraft, SecurityKeyCard};
use crate::forward::{self, PfRuleDraft, PfRuleItem, PfTunnel, TunnelLaunch, TunnelListener};
use crate::import::{self as host_import, ImportPreviewItem};
use crate::keyexport::{KeyExport, KeyExportLaunch, KeyExportListener};
use crate::live::{LiveListener, LiveShare};
use crate::presence::{self, TeamPresenceCard};
use crate::projects::{
    ProjectDraft, ProjectItem, ProjectsLaunch, ProjectsView, ProjectsViewListener,
};
use crate::quiet::{QuietLaunch, QuietRun, QuietRunListener};
use crate::secrets::{self, SecretDraft, SecretItem};
use crate::serial::{PipeTerminal, SerialLine, SerialLink, SerialPipe, SerialSession};
use crate::session::{
    Launch, LaunchTarget, SessionListener, SshSession, TerminalOptions, Transport, ViewerLaunch,
};
use crate::settings::MobileSettings;
use crate::sftp::{Backend as FileBackend, SftpLaunch, SftpListener, SftpSession};
use crate::snippets::{self, SnippetDraft, SnippetItem, SnippetPackageItem, SnippetRun};
use crate::sshid::SshIdView;
use crate::team::{
    AccessRequestCard, AccessRequestsCard, AccessReviewCard, AccessReviewDetailCard,
    AccessReviewItemCard, AclRuleCard, AuditPage, AutomationCard, AutomationRunCard,
    BreakGlassCard, GatewayCard, InviteCard, InviteSent, PendingKeyCard, PermissionCard,
    RestrictedGroupCard, RestrictedMemberCard, RotationCard, TeamCard, TeamDataCard,
    TeamDevicesCard, TeamMemberCard, TeamPoliciesCard, TeamRole, TeamRoleCard, VaultAccessDraft,
    VaultMemberCard,
};
use crate::terminal::{StyledLine, TerminalPalette};
use crate::themes::TerminalTheme;
use crate::web::{WebFoundItem, WebLaunch, WebLinkItem, WebLinkOwnerKind, WebTab, WebTabListener};

const DB_FILE: &str = "vault.db";
const AVATARS_DIR: &str = "avatars";
/// Encrypted offline copies of remote files (see `Store::cache_file`).
const FCACHE_DIR: &str = "fcache";
const MIB: u64 = 1024 * 1024;

/// Per-host offline-copy settings as the UI edits them.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileCacheSettings {
    /// False when the team policy forbids offline copies for this host.
    pub allowed: bool,
    pub enabled: bool,
    pub max_file_mib: u32,
    pub max_total_mib: u32,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    /// Documents provider: serve copies right away instead of failing so
    /// the app can ask first.
    pub serve_offline_without_asking: bool,
}

/// The account's CNSA 2.0 identity on this device (`docs/CNSA2.md`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Suite2Status {
    /// Fingerprint v2, ten groups of four hex digits.
    pub short_fingerprint: String,
    /// The recovery key predates the suite 2 keys: suggest a new one.
    pub recovery_nudge: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileCacheUsage {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FileCacheHost {
    pub host_id: String,
    pub label: String,
    pub files: u64,
    pub bytes: u64,
}

pub(crate) static RUNTIME: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("labterm-rt")
        .enable_all()
        .build()
        .expect("tokio runtime")
});

/// Route Rust `tracing` output to logcat (tag `labterm`) on Android, the
/// unified log (subsystem `dev.labdex.labterm`) on iOS, stderr elsewhere.
/// Idempotent. Never logs secrets: the core masks them.
#[uniffi::export]
pub fn init_logging(verbose: bool) {
    init_logging_with_files(verbose, None);
}

/// Target of the lines the app's own code hands over with [`log_line`].
const APP_TARGET: &str = "app";

/// Like [`init_logging`], and with a `log_dir` also into one redacted file
/// per launch there (the last ten are kept), for the in-app debug log
/// viewer ([`debug_log_files`], [`debug_log_read`]). Verbose adds debug
/// lines from Labterm's own crates, with timings for sync, VPN, opkssh and
/// SSH connects.
#[uniffi::export]
pub fn init_logging_with_files(verbose: bool, log_dir: Option<String>) {
    use tracing_subscriber::filter::{EnvFilter, filter_fn};
    use tracing_subscriber::prelude::*;
    let level = if verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    };
    // Lines from Kotlin / Swift already went to the platform log.
    let platform_filter = filter_fn(move |m| m.target() != APP_TARGET && *m.level() <= level);
    #[cfg(target_os = "android")]
    let layer = tracing_android::layer("labterm").ok();
    #[cfg(target_os = "ios")]
    let layer = Some(tracing_oslog::OsLogger::new("dev.labdex.labterm", "core"));
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let layer = Some(tracing_subscriber::fmt::layer().with_target(false));
    let platform = layer.map(|l| l.with_filter(platform_filter));

    let directives = if verbose {
        "info,labterm_core=debug,labterm_client=debug,labterm_netbird=debug,labterm_mobile=debug,app=debug"
    } else {
        "info"
    };
    let file = log_dir
        .and_then(|d| match labterm_core::debuglog::FileWriter::open(d) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("labterm: debug log files off: {e}");
                None
            }
        })
        .map(|w| {
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(w))
                .with_filter(EnvFilter::new(directives))
        });
    let started = file.is_some();
    if tracing_subscriber::registry()
        .with(platform)
        .with(file)
        .try_init()
        .is_ok()
        && started
    {
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            os = std::env::consts::OS,
            arch = std::env::consts::ARCH,
            verbose,
            "labterm: debug log started"
        );
    }
}

/// A line from the app's own code (Kotlin, Swift) for the debug log file,
/// so one file shows the whole story. `level` is `error`, `warn`, `info` or
/// `debug`; `tag` names the part of the app. Redacted like every line.
#[uniffi::export]
pub fn log_line(level: String, tag: String, message: String) {
    match level.as_str() {
        "error" | "e" => tracing::error!(target: APP_TARGET, %tag, "{message}"),
        "warn" | "w" => tracing::warn!(target: APP_TARGET, %tag, "{message}"),
        "info" | "i" => tracing::info!(target: APP_TARGET, %tag, "{message}"),
        _ => tracing::debug!(target: APP_TARGET, %tag, "{message}"),
    }
}

/// One debug log file for the viewer's picker.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DebugLogFile {
    /// File name; what [`debug_log_read`] takes.
    pub name: String,
    pub size: u64,
    /// Last write, Unix seconds.
    pub modified: i64,
    /// The file this launch writes.
    pub current: bool,
}

/// The debug log files, newest first; empty when files are off.
#[uniffi::export]
pub fn debug_log_files() -> Result<Vec<DebugLogFile>> {
    Ok(labterm_core::debuglog::list()?
        .into_iter()
        .map(|f| DebugLogFile {
            name: f.name,
            size: f.size,
            modified: f.modified,
            current: f.current,
        })
        .collect())
}

/// The end of one debug log file (the last 2 MiB), redacted, one entry per
/// line.
#[uniffi::export]
pub fn debug_log_read(name: String) -> Result<Vec<String>> {
    Ok(labterm_core::debuglog::read(&name)?)
}

/// Mask keys, tokens and passwords in `line`, the same way the log files
/// are masked (for lines the app shows from elsewhere, like logcat).
#[uniffi::export]
pub fn debug_log_redact(line: String) -> String {
    labterm_core::debuglog::redact(&line)
}

/// Crate version (`CARGO_PKG_VERSION`).
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The `mosh-server` command line used when a host sets none.
#[uniffi::export]
pub fn mosh_default_server_command() -> String {
    labterm_core::mosh::DEFAULT_SERVER_COMMAND.to_string()
}

/// A fresh 32-byte master key for a new profile. The caller wraps it with
/// the Android Keystore and hands it back to [`LabtermApp::open`] on every
/// launch; Rust never persists it.
#[uniffi::export]
pub fn generate_master_key() -> Vec<u8> {
    SymmetricKey::generate().as_bytes().to_vec()
}

/// Whether `profile_dir` already contains a vault.
#[uniffi::export]
pub fn profile_exists(profile_dir: String) -> bool {
    Path::new(&profile_dir).join(DB_FILE).is_file()
}

/// Parse `user@host:port`, `ssh://user@host:port`, `telnet://host:port` or
/// plain `host` into a target (defaults: port 22, telnet 23; the username
/// stays empty and is asked for on connect). Errors on an empty host.
#[uniffi::export]
pub fn parse_target(input: String) -> Result<QuickTarget> {
    let s = input.trim();
    let (protocol, s) = if let Some(rest) = s.strip_prefix("telnet://") {
        ("telnet", rest)
    } else {
        ("ssh", s.trim_start_matches("ssh://"))
    };
    let s = s.trim_end_matches('/');
    let (user, rest) = match s.rsplit_once('@') {
        Some((u, r)) if !u.is_empty() => (Some(u.to_string()), r),
        _ => (None, s),
    };
    let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
        // [v6]:port
        match stripped.split_once(']') {
            Some((h, p)) => (h.to_string(), p.trim_start_matches(':').parse::<u16>().ok()),
            None => (stripped.to_string(), None),
        }
    } else if rest.matches(':').count() == 1 {
        let (h, p) = rest.split_once(':').unwrap_or((rest, ""));
        (h.to_string(), p.parse::<u16>().ok())
    } else {
        (rest.to_string(), None)
    };
    if host.is_empty() {
        return Err(MobileError::invalid("host is empty"));
    }
    Ok(QuickTarget {
        host,
        port: port.unwrap_or(if protocol == "telnet" { 23 } else { 22 }),
        username: user.unwrap_or_default(),
        protocol: protocol.into(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct QuickTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// `ssh` | `telnet`.
    pub protocol: String,
}

/// What [`App::connect_local`] starts. Everything empty → the platform's
/// shell (`/system/bin/sh` on Android, `/bin/sh` on iOS, `$SHELL` elsewhere)
/// in `home`.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct LocalShell {
    /// Program and arguments.
    pub argv: Vec<String>,
    /// Working directory and `HOME`.
    pub home: String,
    /// Extra environment (`NAME=value`).
    pub env: Vec<String>,
}

/// Probe a server before sign-in. Nothing is contacted until the user
/// picked it.
#[uniffi::export]
pub fn server_info(url: String) -> Result<ServerCard> {
    RUNTIME.block_on(AccountRuntime::server_info(&url))
}

/// An open profile.
#[derive(uniffi::Object)]
pub struct LabtermApp {
    pub(crate) store: Arc<Store>,
    secrets: Arc<SecretCache>,
    profile_dir: PathBuf,
    pub(crate) account: Arc<AccountRuntime>,
    presence: Arc<presence::Tracker>,
}

impl LabtermApp {
    /// The profile directory (vault, `master.factors`, logs).
    pub(crate) fn profile_path(&self) -> &Path {
        &self.profile_dir
    }
}

impl Drop for LabtermApp {
    fn drop(&mut self) {
        self.account.shutdown(RUNTIME.handle());
    }
}

#[uniffi::export]
impl LabtermApp {
    /// Open (or create) the encrypted vault in `profile_dir` with the
    /// 32-byte master key from the Keystore.
    #[uniffi::constructor]
    pub fn open(profile_dir: String, master_key: Vec<u8>) -> Result<Arc<Self>> {
        let key: [u8; 32] = master_key
            .as_slice()
            .try_into()
            .map_err(|_| MobileError::invalid("master key must be 32 bytes"))?;
        let master = SymmetricKey::from_bytes(key);
        let dir = PathBuf::from(profile_dir);
        std::fs::create_dir_all(&dir)?;
        let store = Arc::new(Store::open(&dir.join(DB_FILE), master)?);
        labterm_client::vpn::set_data_dir(&dir.join("vpn").to_string_lossy());
        let presence = presence::Tracker::new(store.clone());
        Ok(Arc::new(Self {
            account: AccountRuntime::new(store.clone(), presence.clone(), dir.join("logs")),
            store,
            secrets: Arc::new(SecretCache::default()),
            profile_dir: dir,
            presence,
        }))
    }

    pub fn profile_dir(&self) -> String {
        self.profile_dir.to_string_lossy().into_owned()
    }

    /// Stable per-install id (not sent anywhere in phase 1).
    pub fn device_id(&self) -> Result<String> {
        Ok(self.store.device_id()?.to_string())
    }

    // ---- vaults -------------------------------------------------------

    pub fn vaults(&self) -> Result<Vec<VaultInfo>> {
        Ok(self
            .store
            .vaults()?
            .into_iter()
            .map(VaultInfo::from)
            .collect())
    }

    pub fn local_vault(&self) -> Result<VaultInfo> {
        Ok(self.store.local_vault()?.into())
    }

    // ---- hosts --------------------------------------------------------

    /// Hosts of one vault, or of all vaults when `vault_id` is `None`.
    pub fn hosts(&self, vault_id: Option<String>) -> Result<Vec<HostItem>> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(hosts::cards(&self.store, vault)?
            .into_iter()
            .map(HostItem::from)
            .collect())
    }

    pub fn host(&self, id: String) -> Result<HostItem> {
        let id = parse_id(&id)?;
        hosts::cards(&self.store, None)?
            .into_iter()
            .find(|c| c.id == id)
            .map(HostItem::from)
            .ok_or_else(|| MobileError::not_found("host"))
    }

    /// The hosts "Connect all" opens for a group: sub-groups included, in
    /// tree order, terminal hosts only.
    pub fn group_connect_all(&self, group_id: String) -> Result<Vec<HostItem>> {
        let id = parse_id(&group_id)?;
        Ok(hosts::connect_all(&self.store, id)?
            .into_iter()
            .map(HostItem::from)
            .collect())
    }

    pub fn groups(&self, vault_id: Option<String>) -> Result<Vec<GroupItem>> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(hosts::groups(&self.store, vault)?
            .into_iter()
            .map(GroupItem::from)
            .collect())
    }

    pub fn tags(&self, vault_id: Option<String>) -> Result<Vec<TagItem>> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(hosts::tags(&self.store, vault)?
            .into_iter()
            .map(TagItem::from)
            .collect())
    }

    /// Editor model for an existing host (no password: `has_password` says
    /// whether one is stored).
    pub fn host_draft(&self, id: String) -> Result<HostDraft> {
        Ok(labterm_client::access::host_form(&self.store, parse_id(&id)?)?.into())
    }

    /// Empty editor model for a new host.
    pub fn new_host_draft(&self, vault_id: String, group_id: Option<String>) -> Result<HostDraft> {
        Ok(HostDraft::blank(
            parse_id(&vault_id)?,
            parse_opt_id(&group_id)?,
        ))
    }

    /// What a host in `group_id` inherits (placeholders for the editor).
    pub fn inherited(&self, group_id: Option<String>) -> Result<InheritedInfo> {
        Ok(hosts::inherited(&self.store, parse_opt_id(&group_id)?)?.into())
    }

    /// What a host in `vault_id` and `group_id` carrying `tag_ids` inherits
    /// from its groups and tags (groups win over tags).
    pub fn inherited_for(
        &self,
        vault_id: String,
        group_id: Option<String>,
        tag_ids: Vec<String>,
    ) -> Result<InheritedInfo> {
        Ok(hosts::inherited_for(
            &self.store,
            parse_id(&vault_id)?,
            parse_opt_id(&group_id)?,
            &crate::dto::parse_ids(&tag_ids)?,
        )?
        .into())
    }

    /// Create or update a host. Sections the mobile editor does not show
    /// are preserved on update.
    pub fn save_host(&self, draft: HostDraft) -> Result<HostItem> {
        if draft.label.trim().is_empty() && draft.address.trim().is_empty() {
            return Err(MobileError::invalid("address is required"));
        }
        let base = match parse_opt_id(&draft.id)? {
            Some(id) => hosts::form(&self.store, id)?,
            None => blank_form(parse_id(&draft.vault_id)?),
        };
        let form = draft.apply(base)?;
        Ok(hosts::save(&self.store, &form)?.into())
    }

    pub fn delete_host(&self, id: String) -> Result<()> {
        let id = parse_id(&id)?;
        hosts::delete(&self.store, id)?;
        let _ = self.store.clear_file_cache(Some(id));
        Ok(())
    }

    pub fn delete_hosts(&self, ids: Vec<String>) -> Result<()> {
        for id in parse_ids(&ids)? {
            hosts::delete(&self.store, id)?;
            let _ = self.store.clear_file_cache(Some(id));
        }
        Ok(())
    }

    // ---- offline file cache -------------------------------------------------

    /// Offline-copy settings of a host. `allowed = false` when the team
    /// policy forbids offline copies: the UI hides the switch.
    pub fn file_cache_settings(&self, host_id: String) -> Result<FileCacheSettings> {
        let id = parse_id(&host_id)?;
        let cfg = self.store.file_cache_config(id)?;
        let allowed = self
            .store
            .get::<labterm_proto::entities::payload::Host>(id)?
            .is_none_or(|h| !labterm_core::policy::offline_cache_denied(&self.store, h.vault_id));
        Ok(FileCacheSettings {
            allowed,
            enabled: cfg.enabled && allowed,
            max_file_mib: (cfg.max_file_bytes / MIB) as u32,
            max_total_mib: (cfg.max_total_bytes / MIB) as u32,
            include_paths: cfg.include_paths,
            exclude_paths: cfg.exclude_paths,
            serve_offline_without_asking: cfg.saf_offline
                == labterm_core::store::SafOfflineMode::Serve,
        })
    }

    /// Save offline-copy settings; disabling drops the host's copies.
    pub fn set_file_cache_settings(&self, host_id: String, s: FileCacheSettings) -> Result<()> {
        let id = parse_id(&host_id)?;
        if s.enabled
            && let Some(h) = self
                .store
                .get::<labterm_proto::entities::payload::Host>(id)?
            && labterm_core::policy::offline_cache_denied(&self.store, h.vault_id)
        {
            return Err(MobileError::invalid(
                "team policy forbids offline copies of files from this host",
            ));
        }
        let cfg = labterm_core::store::FileCacheConfig {
            enabled: s.enabled,
            max_file_bytes: u64::from(s.max_file_mib.max(1)) * MIB,
            max_total_bytes: u64::from(s.max_total_mib.max(1)) * MIB,
            include_paths: s.include_paths,
            exclude_paths: s.exclude_paths,
            saf_offline: if s.serve_offline_without_asking {
                labterm_core::store::SafOfflineMode::Serve
            } else {
                labterm_core::store::SafOfflineMode::Ask
            },
        };
        Ok(self.store.set_file_cache_config(id, &cfg)?)
    }

    /// Footprint of one host's copies, or of all (`None`).
    pub fn file_cache_usage(&self, host_id: Option<String>) -> Result<FileCacheUsage> {
        let id = host_id.map(|h| parse_id(&h)).transpose()?;
        let u = self.store.file_cache_usage(id)?;
        Ok(FileCacheUsage {
            files: u.files,
            dirs: u.dirs,
            bytes: u.bytes,
        })
    }

    /// Hosts that have offline copies, with their footprint.
    pub fn file_cache_hosts(&self) -> Result<Vec<FileCacheHost>> {
        let mut out = Vec::new();
        for (id, u) in self.store.file_cache_hosts()? {
            let label = self
                .store
                .get::<labterm_proto::entities::payload::Host>(id)?
                .map(|h| h.data.label.clone())
                .unwrap_or_default();
            out.push(FileCacheHost {
                host_id: id.to_string(),
                label,
                files: u.files,
                bytes: u.bytes,
            });
        }
        Ok(out)
    }

    /// Delete the copies of one host, or of all hosts (`None`). Returns how
    /// many entries were removed.
    pub fn clear_file_cache(&self, host_id: Option<String>) -> Result<u64> {
        let id = host_id.map(|h| parse_id(&h)).transpose()?;
        let n = self.store.clear_file_cache(id)?;
        if id.is_none() {
            let _ = std::fs::remove_dir_all(self.profile_dir.join(FCACHE_DIR));
        }
        Ok(n)
    }

    /// Drop copies that a team policy no longer allows (called after sync).
    pub fn enforce_file_cache_policy(&self) -> Result<u64> {
        let mut n = 0;
        for (id, _) in self.store.file_cache_hosts()? {
            if let Some(h) = self
                .store
                .get::<labterm_proto::entities::payload::Host>(id)?
                && labterm_core::policy::offline_cache_denied(&self.store, h.vault_id)
            {
                n += self.store.clear_file_cache(Some(id))?;
            }
        }
        Ok(n)
    }

    pub fn duplicate_host(&self, id: String) -> Result<HostItem> {
        Ok(hosts::duplicate(&self.store, parse_id(&id)?)?.into())
    }

    pub fn move_hosts(&self, ids: Vec<String>, group_id: Option<String>) -> Result<()> {
        Ok(hosts::move_hosts(
            &self.store,
            &parse_ids(&ids)?,
            parse_opt_id(&group_id)?,
        )?)
    }

    // ---- proxies & jump chains -----------------------------------------

    /// Proxies of one vault, or of all vaults when `vault_id` is `None`.
    pub fn proxies(&self, vault_id: Option<String>) -> Result<Vec<ProxyItem>> {
        let vault = parse_opt_id(&vault_id)?;
        let identities = keychain::identities(&self.store, None)?;
        let label = |id: Option<uuid::Uuid>| {
            id.and_then(|i| {
                identities
                    .iter()
                    .find(|c| c.id == i)
                    .map(|c| c.label.clone())
            })
        };
        Ok(self
            .store
            .list::<labterm_core::model::Proxy>(vault)?
            .into_iter()
            .map(|e| ProxyItem {
                id: e.id.to_string(),
                vault_id: e.vault_id.to_string(),
                kind: e.data.kind.clone(),
                host: e.data.host.clone(),
                port: e.data.port,
                identity_id: e.data.identity_id.map(|i| i.to_string()),
                identity_label: label(e.data.identity_id),
                username: e.data.username.clone(),
                password: e.data.password.clone(),
            })
            .collect())
    }

    /// Create or update a proxy; returns its id.
    pub fn save_proxy(&self, draft: ProxyDraft) -> Result<String> {
        use labterm_core::ssh::proxy::ProxyKind;
        let kind = draft.kind.trim().to_ascii_lowercase();
        if ProxyKind::parse(&kind).is_none() {
            return Err(MobileError::invalid(format!(
                "unsupported proxy type {kind}"
            )));
        }
        let host = draft.host.trim().to_string();
        if host.is_empty() {
            return Err(MobileError::invalid("proxy host is required"));
        }
        let data = labterm_core::model::Proxy {
            kind,
            host,
            port: draft.port,
            identity_id: parse_opt_id(&draft.identity_id)?,
            username: draft
                .username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty()),
            password: draft.password.filter(|p| !p.is_empty()),
        };
        Ok(match parse_opt_id(&draft.id)? {
            Some(id) => {
                self.store.update(id, &data)?;
                id
            }
            None => self.store.insert(parse_id(&draft.vault_id)?, &data)?,
        }
        .to_string())
    }

    pub fn delete_proxy(&self, id: String) -> Result<()> {
        Ok(self.store.delete(parse_id(&id)?)?)
    }

    /// Jump chains of one vault, or of all vaults when `vault_id` is `None`.
    pub fn host_chains(&self, vault_id: Option<String>) -> Result<Vec<HostChainItem>> {
        let vault = parse_opt_id(&vault_id)?;
        let cards = hosts::cards(&self.store, None)?;
        Ok(self
            .store
            .list::<labterm_core::model::HostChain>(vault)?
            .into_iter()
            .map(|e| HostChainItem {
                id: e.id.to_string(),
                vault_id: e.vault_id.to_string(),
                label: e.data.label.clone(),
                host_ids: e.data.host_ids.iter().map(ToString::to_string).collect(),
                host_labels: e
                    .data
                    .host_ids
                    .iter()
                    .filter_map(|h| cards.iter().find(|c| c.id == *h).map(|c| c.label.clone()))
                    .collect(),
            })
            .collect())
    }

    /// Create or update a jump chain; returns its id.
    pub fn save_host_chain(&self, draft: HostChainDraft) -> Result<String> {
        let host_ids = parse_ids(&draft.host_ids)?;
        if host_ids.is_empty() {
            return Err(MobileError::invalid("a chain needs at least one host"));
        }
        let data = labterm_core::model::HostChain {
            label: draft.label.trim().to_string(),
            host_ids,
        };
        Ok(match parse_opt_id(&draft.id)? {
            Some(id) => {
                self.store.update(id, &data)?;
                id
            }
            None => self.store.insert(parse_id(&draft.vault_id)?, &data)?,
        }
        .to_string())
    }

    pub fn delete_host_chain(&self, id: String) -> Result<()> {
        Ok(self.store.delete(parse_id(&id)?)?)
    }

    /// Copy hosts into another vault. `with_credentials` copies keys /
    /// passwords along (team vault sharing); otherwise only the address book.
    /// Move hosts into another vault (copy, then delete the originals).
    pub fn move_hosts_to_vault(
        &self,
        ids: Vec<String>,
        vault_id: String,
        with_credentials: bool,
    ) -> Result<Vec<String>> {
        let creds = if with_credentials {
            CopyCredentials::Shared
        } else {
            CopyCredentials::Personal
        };
        Ok(
            hosts::move_to_vault(&self.store, &parse_ids(&ids)?, parse_id(&vault_id)?, creds)?
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
        )
    }

    pub fn copy_hosts_to_vault(
        &self,
        ids: Vec<String>,
        vault_id: String,
        with_credentials: bool,
    ) -> Result<Vec<String>> {
        let creds = if with_credentials {
            CopyCredentials::Shared
        } else {
            CopyCredentials::Personal
        };
        Ok(
            hosts::copy_to_vault(&self.store, &parse_ids(&ids)?, parse_id(&vault_id)?, creds)?
                .into_iter()
                .map(|u| u.to_string())
                .collect(),
        )
    }

    pub fn save_group(
        &self,
        vault_id: String,
        id: Option<String>,
        label: String,
        parent_id: Option<String>,
    ) -> Result<GroupItem> {
        Ok(hosts::save_group(
            &self.store,
            parse_id(&vault_id)?,
            parse_opt_id(&id)?,
            &label,
            parse_opt_id(&parent_id)?,
        )?
        .into())
    }

    /// Group editor model, with the SSH defaults the group hands down.
    pub fn group_draft(&self, id: String) -> Result<GroupDraft> {
        Ok(labterm_client::access::group_form(&self.store, parse_id(&id)?)?.into())
    }

    /// Save a group with its SSH defaults. A `None` id creates the group.
    pub fn save_group_draft(&self, draft: GroupDraft) -> Result<GroupItem> {
        let mut form = match parse_opt_id(&draft.id)? {
            Some(id) => hosts::group_form(&self.store, id)?,
            None => hosts::GroupForm {
                id: None,
                vault_id: parse_id(&draft.vault_id)?,
                label: String::new(),
                parent_id: None,
                icon: None,
                color: None,
                defaults: hosts::SshDefaultsForm::default(),
            },
        };
        form.label = draft.label;
        form.parent_id = parse_opt_id(&draft.parent_id)?;
        form.icon = draft
            .icon
            .map(|i| i.trim().to_string())
            .filter(|i| !i.is_empty());
        form.color = draft.color;
        draft.defaults.apply(&mut form.defaults)?;
        Ok(hosts::save_group_form(&self.store, &form)?.into())
    }

    /// Tag editor model, with the SSH defaults the tag hands down.
    pub fn tag_draft(&self, id: String) -> Result<TagDraft> {
        Ok(hosts::tag_form(&self.store, parse_id(&id)?)?.into())
    }

    /// Save a tag's name, priority and SSH defaults.
    pub fn save_tag_draft(&self, draft: TagDraft) -> Result<TagItem> {
        let mut form = hosts::tag_form(&self.store, parse_id(&draft.id)?)?;
        form.label = draft.label;
        form.color = draft.color;
        form.priority = draft.priority;
        draft.defaults.apply(&mut form.defaults)?;
        Ok(hosts::save_tag_form(&self.store, &form)?.into())
    }

    /// Delete a group; hosts and sub-groups move up one level.
    pub fn delete_group(&self, id: String) -> Result<()> {
        Ok(hosts::delete_group(&self.store, parse_id(&id)?)?)
    }

    /// Delete a group with all its hosts and sub-groups.
    pub fn delete_group_recursive(&self, id: String) -> Result<()> {
        Ok(hosts::delete_group_recursive(&self.store, parse_id(&id)?)?)
    }

    /// Copy a group with its settings, hosts and sub-groups next to it.
    pub fn duplicate_group(&self, id: String) -> Result<GroupItem> {
        Ok(hosts::duplicate_group(&self.store, parse_id(&id)?)?.into())
    }

    /// Find-or-create a tag by label in `vault_id`.
    pub fn create_tag(&self, vault_id: String, label: String) -> Result<TagItem> {
        let vault = parse_id(&vault_id)?;
        let label = label.trim();
        if label.is_empty() {
            return Err(MobileError::invalid("tag label is empty"));
        }
        if let Some(existing) = hosts::tags(&self.store, Some(vault))?
            .into_iter()
            .find(|t| t.label.eq_ignore_ascii_case(label))
        {
            return Ok(existing.into());
        }
        let id = self.store.insert(
            vault,
            &labterm_core::model::Tag {
                label: label.to_string(),
                color: None,
                ..Default::default()
            },
        )?;
        hosts::tags(&self.store, Some(vault))?
            .into_iter()
            .find(|t| t.id == id)
            .map(TagItem::from)
            .ok_or_else(|| MobileError::not_found("tag"))
    }

    pub fn save_tag(&self, id: String, label: String) -> Result<TagItem> {
        Ok(hosts::tag_update(&self.store, parse_id(&id)?, label, None)?.into())
    }

    pub fn delete_tag(&self, id: String) -> Result<()> {
        Ok(hosts::tag_delete(&self.store, parse_id(&id)?)?)
    }

    // ---- keychain -----------------------------------------------------

    pub fn keys(&self, vault_id: Option<String>) -> Result<Vec<KeyItem>> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(keychain::keys_list(&self.store, vault)?
            .into_iter()
            .map(KeyItem::from)
            .collect())
    }

    /// Generate a key pair into the vault. RSA 4096 takes a few seconds on
    /// a phone: call off the main thread.
    pub fn generate_key(&self, draft: KeyGenerateDraft) -> Result<KeyItem> {
        let form = keychain::GenerateForm {
            vault_id: parse_id(&draft.vault_id)?,
            label: draft.label,
            algorithm: draft.algorithm.into(),
            comment: draft.comment,
            passphrase: draft.passphrase,
            remember_passphrase: draft.remember_passphrase,
        };
        Ok(keychain::generate(&self.store, &form)?.into())
    }

    /// Inspect pasted private-key text before importing.
    pub fn inspect_private_key(&self, text: String) -> Result<KeyPreview> {
        Ok(keychain::inspect_private(&text)?.into())
    }

    /// Split a pasted / picked PEM file into the WebDAV editor's certificate
    /// and private-key fields (either may come back empty).
    pub fn split_client_pem(&self, text: String) -> Result<PemParts> {
        let p = labterm_core::webdav::split_client_pem(&text)?;
        Ok(PemParts {
            certificate: p.certificate,
            private_key: p.private_key,
        })
    }

    /// Validate a WebDAV client certificate + key pair; returns the leaf
    /// SHA-256 fingerprint.
    pub fn inspect_client_certificate(
        &self,
        certificate: String,
        private_key: String,
    ) -> Result<String> {
        Ok(
            labterm_core::webdav::ClientIdentity::from_pem(&certificate, &private_key)?
                .fingerprint(),
        )
    }

    /// Parse pasted text or a picked file (ssh_config, PuTTY .reg, MobaXterm,
    /// SecureCRT, ZOC, CSV) into a host preview; `source` overrides detection.
    pub fn import_parse(
        &self,
        text: String,
        file_name: String,
        source: Option<String>,
    ) -> Result<ImportPreviewItem> {
        host_import::parse(&text, &file_name, source)
    }

    pub fn import_key(&self, draft: KeyImportDraft) -> Result<KeyItem> {
        let form = keychain::ImportForm {
            vault_id: parse_id(&draft.vault_id)?,
            label: draft.label,
            private_key: draft.private_key,
            passphrase: draft.passphrase,
            remember_passphrase: draft.remember_passphrase,
            certificate: draft.certificate,
        };
        Ok(keychain::import(&self.store, &form)?.into())
    }

    pub fn rename_key(&self, id: String, label: String) -> Result<KeyItem> {
        Ok(keychain::rename(&self.store, parse_id(&id)?, &label)?.into())
    }

    /// Save a key's uses, tags (of its own vault), colour, icon and notes.
    pub fn organize_key(&self, id: String, draft: KeyOrganizeDraft) -> Result<KeyItem> {
        let form = labterm_client::keyorg::KeyOrganizeForm {
            uses: draft.uses,
            tag_ids: draft
                .tag_ids
                .iter()
                .map(|t| parse_id(t))
                .collect::<Result<_>>()?,
            color: draft.color,
            icon: draft.icon,
            notes: draft.notes,
        };
        Ok(labterm_client::keyorg::organize(&self.store, parse_id(&id)?, &form)?.into())
    }

    /// The Keychain list: keys matching `query` (`use:`, `tag:`, `type:`, words), grouped,
    /// plus the use chips over all keys.
    pub fn keychain_view(
        &self,
        vault_id: Option<String>,
        query: String,
        group_by: KeyGroupBy,
    ) -> Result<KeychainViewItem> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(labterm_client::keyorg::view(&self.store, vault, &query, group_by.into())?.into())
    }

    /// `authorized_keys` line for the key.
    pub fn public_key(&self, id: String) -> Result<String> {
        Ok(keychain::public_key(&self.store, parse_id(&id)?)?)
    }

    /// Export the private key as OpenSSH text — the only call that returns
    /// private material; the UI asks for confirmation first. `passphrase`
    /// unlocks the stored key when it is not remembered; `export_passphrase`
    /// re-encrypts the export (`None` = plain).
    pub fn export_private_key(
        &self,
        id: String,
        passphrase: Option<String>,
        export_passphrase: Option<String>,
    ) -> Result<String> {
        let id = parse_id(&id)?;
        let key = self.store.require::<labterm_core::model::SshKey>(id)?;
        if labterm_core::policy::export_denied(&self.store, key.vault_id) {
            return Err(MobileError::Invalid {
                detail: labterm_core::policy::Denied::Export.message(),
            });
        }
        let text: Zeroizing<String> =
            keychain::export(&self.store, id, passphrase, export_passphrase)?;
        Ok(text.to_string())
    }

    pub fn change_key_passphrase(
        &self,
        id: String,
        current: Option<String>,
        next: Option<String>,
        remember: bool,
    ) -> Result<KeyItem> {
        let id = parse_id(&id)?;
        self.secrets.forget_passphrase(id);
        Ok(keychain::change_passphrase(&self.store, id, current, next, remember)?.into())
    }

    pub fn set_key_certificate(&self, id: String, certificate: Option<String>) -> Result<KeyItem> {
        Ok(keychain::set_certificate(&self.store, parse_id(&id)?, certificate)?.into())
    }

    // ---- OpenID (opkssh) keys ---------------------------------------

    /// OpenID providers of a vault (all vaults with `None`), default first.
    pub fn oidc_providers(&self, vault_id: Option<String>) -> Result<Vec<crate::OidcProviderItem>> {
        crate::oidc::providers(&self.store, vault_id)
    }

    /// Add (`id = None`) or update a provider of `provider.vault_id`.
    pub fn save_oidc_provider(
        &self,
        provider: crate::OidcProviderItem,
    ) -> Result<crate::OidcProviderItem> {
        crate::oidc::save_provider(&self.store, provider)
    }

    /// Delete a provider; its keys fall back to the vault default.
    pub fn delete_oidc_provider(&self, id: String) -> Result<()> {
        crate::oidc::delete_provider(&self.store, &id)
    }

    // ---- NetBird networks ---------------------------------------------

    /// NetBird networks of a vault (all vaults with `None`).
    pub fn transports(&self, vault_id: Option<String>) -> Result<Vec<crate::TransportItem>> {
        crate::netbird::list(&self.store, vault_id)
    }

    /// Add (`id = None`) or update a network of `item.vault_id`.
    pub fn save_transport(&self, item: crate::TransportItem) -> Result<crate::TransportItem> {
        crate::netbird::save(&self.store, item)
    }

    /// Delete a network; its hosts and groups connect directly again.
    pub fn delete_transport(&self, id: String) -> Result<()> {
        RUNTIME.block_on(crate::netbird::delete(&self.store, &id))
    }

    /// Network a host's own SSH settings name (not the group's).
    pub fn host_transport(&self, host_id: String) -> Result<Option<String>> {
        let form = labterm_client::hosts::form(&self.store, parse_id(&host_id)?)?;
        Ok(form.transport_id.map(|id| id.to_string()))
    }

    /// Network a host gets from its group chain, when its own settings name none.
    pub fn host_inherited_transport(&self, host_id: String) -> Result<Option<String>> {
        let form = labterm_client::hosts::form(&self.store, parse_id(&host_id)?)?;
        let inherited = labterm_client::hosts::inherited(&self.store, form.group_id)?;
        Ok(inherited.transport_id.map(|id| id.to_string()))
    }

    /// Set or clear the network a host is reached through.
    pub fn set_host_transport(&self, host_id: String, transport_id: Option<String>) -> Result<()> {
        let t = parse_opt_id(&transport_id.filter(|t| !t.is_empty()))?;
        labterm_client::hosts::set_transport(&self.store, parse_id(&host_id)?, t)?;
        Ok(())
    }

    /// Network a group's own SSH settings name.
    pub fn group_transport(&self, group_id: String) -> Result<Option<String>> {
        let form = labterm_client::hosts::group_form(&self.store, parse_id(&group_id)?)?;
        Ok(form.defaults.transport_id.map(|id| id.to_string()))
    }

    /// Set or clear the network hosts of a group are reached through.
    pub fn set_group_transport(
        &self,
        group_id: String,
        transport_id: Option<String>,
    ) -> Result<()> {
        let t = parse_opt_id(&transport_id.filter(|t| !t.is_empty()))?;
        labterm_client::hosts::set_group_transport(&self.store, parse_id(&group_id)?, t)?;
        Ok(())
    }

    /// Whether networks of this vault are joined by each member signing in
    /// (team vaults: no setup key) rather than with a setup key.
    pub fn transport_sign_in_only(&self, vault_id: String) -> Result<bool> {
        crate::netbird::sign_in_only(&self.store, &vault_id)
    }

    /// The VPN network to sign in to before this host can connect, if any:
    /// this device never joined it, or its login expired and could not
    /// renew itself. Starts the network on the way (blocks while it does),
    /// so call it off the main thread.
    pub fn host_transport_sign_in(
        &self,
        host_id: String,
        vault_id: String,
    ) -> Result<Option<crate::TransportItem>> {
        let resolved = self.resolve_host_in(&host_id, &vault_id)?;
        RUNTIME.block_on(crate::netbird::prepare(&self.store, &resolved))
    }

    /// Start signing in to a VPN network, then call
    /// `transport_sign_in_finish`. `in_app`: show the page in the app's own
    /// private web view (see `TransportSignIn::redirect_url`); otherwise
    /// open it in a browser (Custom Tab).
    pub fn transport_sign_in_begin(
        &self,
        transport_id: String,
        account: Option<String>,
        in_app: bool,
    ) -> Result<crate::TransportSignIn> {
        RUNTIME.block_on(crate::netbird::sign_in_begin(
            &self.store,
            &transport_id,
            account,
            in_app,
        ))
    }

    /// A URL the sign-in web view is about to load: true when it is the
    /// sign-in's redirect, which the web view must not load.
    pub fn transport_sign_in_redirect(&self, transport_id: String, url: String) -> bool {
        crate::netbird::sign_in_redirect(&transport_id, &url)
    }

    /// Move a sign-in from the app's web view to a browser (Custom Tab):
    /// returns the page to open there.
    pub fn transport_sign_in_in_browser(&self, transport_id: String) -> Result<String> {
        crate::netbird::sign_in_in_browser(&transport_id)
    }

    /// Wait (up to 5 minutes) for the browser to come back and join the
    /// network as this user's own peer. Returns the signed-in email if known.
    pub fn transport_sign_in_finish(&self, transport_id: String) -> Result<Option<String>> {
        RUNTIME.block_on(crate::netbird::sign_in_finish(&self.store, &transport_id))
    }

    /// Join a NetBird network now, without connecting to a host. Needs a
    /// sign-in first when `transport_sign_in_needed`-style checks say so.
    pub fn transport_connect(&self, transport_id: String) -> Result<()> {
        RUNTIME.block_on(crate::netbird::connect(&self.store, &transport_id))
    }

    /// Whether the app has joined this network right now.
    pub fn transport_running(&self, transport_id: String) -> bool {
        RUNTIME.block_on(crate::netbird::is_running(&transport_id))
    }

    /// This device's state of a network (off, connecting, connected, ...).
    /// Cheap: fine to call for every host row.
    pub fn transport_state(&self, transport_id: String) -> Result<crate::TransportState> {
        crate::netbird::state(&self.store, &transport_id)
    }

    /// Reachability of hosts whose VPN network connects directly on the
    /// host's LAN: answers from a cache at once and checks stale hosts in
    /// the background (each at most every 30 s, four at a time; it never
    /// starts a network). Hosts without such a network are left out. Cheap:
    /// fine to call every few seconds.
    pub fn host_reach(&self, host_ids: Vec<String>) -> Vec<crate::HostReachItem> {
        let pq = MobileSettings::load(&self.store)
            .map(|s| s.post_quantum_kex)
            .unwrap_or(true);
        crate::netbird::host_reach(&self.store, &host_ids, pq)
    }

    /// Check a host's reachability again on the next [`Self::host_reach`].
    pub fn host_reach_recheck(&self, host_id: String) -> Result<()> {
        crate::netbird::host_reach_recheck(&host_id)
    }

    /// The networks in use on this device (connecting, connected, failed),
    /// for the status strip. Cheap: fine to call every second.
    pub fn transport_active(&self) -> Vec<crate::TransportActive> {
        crate::netbird::active(&self.store)
    }

    /// Networks that stopped by themselves after `seq`, for a notice. Keep
    /// the last `seq` shown; start from [`Self::transport_idle_stop_seq`].
    pub fn transport_idle_stops_since(&self, seq: u64) -> Vec<crate::TransportIdleStop> {
        crate::netbird::idle_stops_since(seq)
    }

    /// The newest idle stop's sequence number (0 = none yet).
    pub fn transport_idle_stop_seq(&self) -> u64 {
        labterm_client::vpn::idle_stop_seq()
    }

    /// Everything the network details page shows: state, this device's
    /// address, the peers it sees and the hosts that use the network.
    pub fn transport_details(&self, transport_id: String) -> Result<crate::TransportDetails> {
        RUNTIME.block_on(crate::netbird::details(&self.store, &transport_id))
    }

    /// The connection test for a host that uses a VPN network: join, look
    /// the name up, dial, read the SSH banner. No login.
    pub fn transport_test_host(&self, host_id: String) -> Result<crate::TransportHostTest> {
        RUNTIME.block_on(crate::netbird::test_host(&self.store, &host_id))
    }

    /// Leave a network now; the next connection through it joins again.
    pub fn transport_disconnect(&self, transport_id: String) -> Result<()> {
        RUNTIME.block_on(crate::netbird::disconnect(&transport_id))
    }

    /// Leave a network and forget this device's peer key: the next
    /// connection asks to sign in again.
    pub fn transport_sign_out(&self, transport_id: String) -> Result<()> {
        RUNTIME.block_on(crate::netbird::sign_out(&self.store, &transport_id))
    }

    /// Give up a sign-in in progress.
    pub fn transport_sign_in_cancel(&self, transport_id: String) {
        crate::netbird::sign_in_cancel(&transport_id);
    }

    /// Stop the embedded NetBird peers now (they start again on the next
    /// connection through them).
    pub fn stop_transports(&self) {
        RUNTIME.block_on(crate::netbird::stop_all());
    }

    /// Create an OpenID (opkssh) key: no key material is stored.
    pub fn create_opkssh_key(
        &self,
        vault_id: String,
        label: String,
        choice: crate::OidcKeyChoice,
    ) -> Result<KeyItem> {
        crate::oidc::create_key(&self.store, &vault_id, &label, choice)
    }

    /// Provider choice of an opkssh key; `None` for other keys.
    pub fn key_oidc_choice(&self, id: String) -> Result<Option<crate::OidcKeyChoice>> {
        crate::oidc::key_choice(&self.store, &id)
    }

    pub fn set_key_oidc_choice(&self, id: String, choice: crate::OidcKeyChoice) -> Result<KeyItem> {
        crate::oidc::set_key_choice(&self.store, &id, choice)
    }

    /// The sign-in of an opkssh key on this device, if still usable.
    pub fn key_oidc_session(&self, id: String) -> Result<Option<crate::OidcSessionItem>> {
        crate::oidc::session(&self.store, &id)
    }

    /// Sign in now through the browser. Blocks until the provider sends
    /// the user back (or five minutes pass): call off the main thread.
    pub fn key_oidc_sign_in(&self, id: String) -> Result<crate::OidcSessionItem> {
        let id = parse_id(&id)?;
        RUNTIME.block_on(crate::oidc::sign_in(&self.store, id))
    }

    pub fn key_oidc_sign_out(&self, id: String) -> Result<()> {
        crate::oidc::sign_out(&self.store, &id)
    }

    /// OpenID key a host's own SSH settings name (not the group's).
    pub fn host_oidc_key(&self, host_id: String) -> Result<Option<String>> {
        let form = labterm_client::hosts::form(&self.store, parse_id(&host_id)?)?;
        Ok(form.oidc_key_id.map(|id| id.to_string()))
    }

    /// Set or clear the OpenID key a host tries before its credentials.
    pub fn set_host_oidc_key(&self, host_id: String, key_id: Option<String>) -> Result<()> {
        let key = match key_id.filter(|k| !k.is_empty()) {
            Some(k) => Some(parse_id(&k)?),
            None => None,
        };
        labterm_client::hosts::set_oidc_key(&self.store, parse_id(&host_id)?, key)?;
        Ok(())
    }

    pub fn delete_key(&self, id: String) -> Result<()> {
        let id = parse_id(&id)?;
        self.secrets.forget_passphrase(id);
        Ok(keychain::delete(&self.store, id)?)
    }

    // ---- FIDO2 security keys ------------------------------------------

    /// Create a credential on an attached security key (see
    /// [`crate::Fido2Devices`]) and store the `sk-*` handle. Blocks until
    /// the token is touched: call off the main thread.
    pub fn fido2_generate(
        &self,
        draft: Fido2GenerateDraft,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<KeyItem> {
        fido2::generate(&fido2::registry(), &self.store, draft, listener)
    }

    /// Import the resident SSH credentials of an attached token
    /// (`ssh-keygen -K`). Blocking; needs the token PIN.
    pub fn fido2_load_resident(
        &self,
        draft: Fido2LoadDraft,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<Vec<KeyItem>> {
        fido2::load_resident(&fido2::registry(), &self.store, draft, listener)
    }

    /// Security-key facts about a stored key; `None` for ordinary keys.
    pub fn security_key_info(&self, id: String) -> Result<Option<SecurityKeyCard>> {
        fido2::describe(&self.store, parse_id(&id)?)
    }

    pub fn identities(&self, vault_id: Option<String>) -> Result<Vec<IdentityItem>> {
        let vault = parse_opt_id(&vault_id)?;
        Ok(keychain::identities(&self.store, vault)?
            .into_iter()
            .map(IdentityItem::from)
            .collect())
    }

    pub fn save_identity(&self, draft: IdentityDraft) -> Result<IdentityItem> {
        let mut form = draft.into_form()?;
        if let Some(id) = form.id {
            // Keep the certificate the mobile editor does not show.
            if let Some(existing) = keychain::identities(&self.store, None)?
                .into_iter()
                .find(|i| i.id == id)
            {
                form.ssh_certificate_id = existing.ssh_certificate_id;
            }
        }
        Ok(keychain::save_identity(&self.store, &form)?.into())
    }

    pub fn delete_identity(&self, id: String) -> Result<()> {
        Ok(keychain::delete_identity(&self.store, parse_id(&id)?)?)
    }

    /// Move or copy several keys and credentials into one vault at once.
    /// Returns how many keys and credentials went (in that order).
    pub fn transfer_keychain(
        &self,
        key_ids: Vec<String>,
        identity_ids: Vec<String>,
        vault_id: String,
        move_items: bool,
    ) -> Result<Vec<u32>> {
        let r = keychain::transfer(
            &self.store,
            &keychain::KeychainTransfer {
                key_ids: parse_ids(&key_ids)?,
                identity_ids: parse_ids(&identity_ids)?,
                vault_id: parse_id(&vault_id)?,
                mv: move_items,
            },
        )?;
        Ok(vec![r.keys, r.identities])
    }

    // ---- pinned vaults (synced per user, never per team) ----------------

    /// Pinned vault ids, first pin first.
    pub fn vault_pins(&self) -> Result<Vec<String>> {
        Ok(labterm_client::pins::pinned(&self.store)?
            .into_iter()
            .map(|id| id.to_string())
            .collect())
    }

    /// Pin or unpin a vault; returns whether it is pinned now.
    pub fn toggle_vault_pin(&self, vault_id: String) -> Result<bool> {
        Ok(labterm_client::pins::toggle(
            &self.store,
            parse_id(&vault_id)?,
        )?)
    }

    /// Reorder the pins to follow `vault_ids`.
    pub fn reorder_vault_pins(&self, vault_ids: Vec<String>) -> Result<()> {
        let ids = vault_ids
            .iter()
            .map(|id| parse_id(id))
            .collect::<Result<Vec<_>>>()?;
        Ok(labterm_client::pins::reorder(&self.store, &ids)?)
    }

    // ---- own credentials on team hosts (personal overlays) -------------

    /// Every link from the member's vaults to team hosts, groups and tags.
    pub fn overlays(&self) -> Result<Vec<OverlayItem>> {
        Ok(labterm_client::overlays::list(&self.store)?
            .into_iter()
            .map(OverlayItem::from)
            .collect())
    }

    /// The link for one team host, group or tag (`target_id` `None` = the
    /// whole team vault).
    pub fn overlay_for(
        &self,
        target_vault_id: String,
        scope: String,
        target_id: Option<String>,
    ) -> Result<Option<OverlayItem>> {
        Ok(labterm_client::overlays::for_target(
            &self.store,
            parse_id(&target_vault_id)?,
            &scope,
            parse_opt_id(&target_id)?,
        )?
        .map(OverlayItem::from))
    }

    pub fn save_overlay(&self, draft: OverlayDraft) -> Result<OverlayItem> {
        let form = labterm_client::overlays::OverlayForm {
            id: parse_opt_id(&draft.id)?,
            vault_id: parse_id(&draft.vault_id)?,
            target_vault_id: parse_id(&draft.target_vault_id)?,
            scope: draft.scope,
            target_id: parse_opt_id(&draft.target_id)?,
            identity_id: parse_opt_id(&draft.identity_id)?,
            admin_identity_id: parse_opt_id(&draft.admin_identity_id)?,
            oidc_key_id: parse_opt_id(&draft.oidc_key_id)?,
            agent_forwarding: draft.agent_forwarding,
            forward_x11: draft.forward_x11,
        };
        Ok(labterm_client::overlays::save(&self.store, &form)?.into())
    }

    /// The team's member credential connecting to `host_id` (as admin when
    /// `admin`) still waits for a link for, after a `credential_not_linked`
    /// error.
    pub fn unlinked_for_host(
        &self,
        host_id: String,
        admin: bool,
    ) -> Result<Option<UnlinkedCredentialItem>> {
        Ok(
            labterm_client::overlays::unlinked_for_host(&self.store, parse_id(&host_id)?, admin)?
                .map(Into::into),
        )
    }

    /// Use a paused host link again after the team changed the address.
    pub fn confirm_overlay(&self, id: String) -> Result<OverlayItem> {
        Ok(labterm_client::overlays::confirm(&self.store, parse_id(&id)?)?.into())
    }

    pub fn delete_overlay(&self, id: String) -> Result<()> {
        Ok(labterm_client::overlays::delete(
            &self.store,
            parse_id(&id)?,
        )?)
    }

    // ---- known hosts --------------------------------------------------

    pub fn known_hosts(&self) -> Result<Vec<KnownHostItem>> {
        let kh = KnownHosts::new(self.store.clone(), self.store.local_vault()?.id);
        let mut filter = labterm_client::access::KnownHostsFilter::default();
        let mut entries = Vec::new();
        for e in kh.all()? {
            if filter.visible(&self.store, &e)? {
                entries.push(e);
            }
        }
        Ok(entries
            .into_iter()
            .map(|e| KnownHostItem {
                id: e.id.to_string(),
                hostname: e.data.hostname,
                key_type: e.data.key_type,
                fingerprint: e.data.fingerprint,
                updated_at: millis(e.updated_at),
            })
            .collect())
    }

    pub fn forget_known_host(&self, id: String) -> Result<()> {
        Ok(self.store.delete(parse_id(&id)?)?)
    }

    /// Server keys pinned for `host:port` across all unlocked vaults.
    pub fn host_key_pins(&self, host: String, port: u16) -> Result<Vec<HostKeyPinItem>> {
        Ok(labterm_client::trust::pins(&self.store, &host, port)?
            .into_iter()
            .map(HostKeyPinItem::from)
            .collect())
    }

    /// Pin a server key into `vault_id`: a pasted OpenSSH public-key line, or
    /// (with `public_key` empty) the keys already trusted in other vaults.
    pub fn pin_host_key(
        &self,
        vault_id: String,
        host: String,
        port: u16,
        public_key: Option<String>,
    ) -> Result<Vec<HostKeyPinItem>> {
        Ok(labterm_client::trust::pin(
            &self.store,
            parse_id(&vault_id)?,
            &host,
            port,
            public_key.as_deref().filter(|s| !s.trim().is_empty()),
        )?
        .into_iter()
        .map(HostKeyPinItem::from)
        .collect())
    }

    pub fn unpin_host_key(&self, id: String) -> Result<()> {
        Ok(labterm_client::trust::unpin(&self.store, parse_id(&id)?)?)
    }

    // ---- history ------------------------------------------------------

    /// Past connections, newest first. `vault_id` is the vault the saved
    /// host lives in today (locked or not); quick connects, local shells and
    /// deleted hosts have none and belong to the local vault.
    pub fn history(&self, limit: u32) -> Result<Vec<HistoryItem>> {
        Ok(self
            .store
            .connections_by_vault(limit.clamp(1, 1000) as usize)?
            .into_iter()
            .map(|c| (c.vault_id.map(|u| u.to_string()), c.item))
            .map(|(vault_id, h)| HistoryItem {
                id: h.id.to_string(),
                vault_id,
                host_id: h.data.host_id.map(|u| u.to_string()),
                label: h.data.label,
                target: h.data.target,
                protocol: h.data.protocol,
                started_at: millis(h.created_at),
                duration_secs: h.data.duration_secs,
                error: h.data.error,
                connect_ms: h.data.connect_ms,
                path: h.data.path,
                via: h.data.via,
                failure: h.data.failure,
                identity: h.data.identity,
            })
            .collect())
    }

    /// The connection log as JSON lines (oldest first, metadata only), for
    /// "Export connection log".
    pub fn connection_log_jsonl(&self) -> Result<String> {
        Ok(self.store.connections_jsonl()?)
    }

    pub fn clear_history(&self) -> Result<()> {
        Ok(self
            .store
            .clear_history(Some(labterm_proto::sync::HistoryKind::Connection))?)
    }

    /// Forget one past connection (the history row's quick menu).
    pub fn delete_history_entry(&self, id: String) -> Result<()> {
        Ok(self.store.delete_history(parse_id(&id)?)?)
    }

    /// Commands entered at shell prompts, newest first. Lines that carried
    /// an inline credential were never stored (see the session module).
    pub fn command_history(&self, limit: u32) -> Result<Vec<CommandHistoryItem>> {
        Ok(self
            .store
            .commands(limit.clamp(1, 1000) as usize)?
            .into_iter()
            .map(|h| CommandHistoryItem {
                id: h.id.to_string(),
                host_id: h.data.host_id.map(|u| u.to_string()),
                command: h.data.command,
                at: millis(h.created_at),
            })
            .collect())
    }

    pub fn delete_command_history(&self, id: String) -> Result<()> {
        Ok(self.store.delete_history(parse_id(&id)?)?)
    }

    pub fn clear_command_history(&self) -> Result<()> {
        Ok(self
            .store
            .clear_history(Some(labterm_proto::sync::HistoryKind::Command))?)
    }

    // ---- session logs -------------------------------------------------

    /// Recordings this device can read: its own and, for team vaults with
    /// session logging on, teammates' (once synced). Newest first.
    pub fn session_logs(&self) -> Result<Vec<SessionLogCard>> {
        let mut out: Vec<SessionLogCard> = self
            .store
            .logs()?
            .into_iter()
            .map(|item| SessionLogCard {
                id: item.id.to_string(),
                vault_id: item.vault_id.to_string(),
                host_id: item.meta.host_id.map(|u| u.to_string()),
                label: item.meta.label,
                target: item.meta.target,
                protocol: item.meta.protocol,
                started_at: millis(item.meta.started_at),
                ended_at: item.meta.ended_at.map(millis),
                bytes: item.size_bytes.max(0) as u64,
                mine: item.mine,
                author: item.author.map(|a| a.display_name.unwrap_or(a.email)),
                completed: item.completed,
                downloaded: item.cached,
                pinned: item.pinned,
                note: item.note,
            })
            .collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.started_at));
        Ok(out)
    }

    /// Decrypted recording as text (invalid UTF-8 replaced). Fetches a
    /// teammate's body from the server when it is not on this device yet.
    pub fn session_log_text(&self, id: String) -> Result<String> {
        let body = self.session_log_body(parse_id(&id)?)?;
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    /// The recording replayed through a terminal at its recorded size, as
    /// coloured lines (colours resolved through `palette`). Fetches the body
    /// like [`Self::session_log_text`].
    pub fn session_log_lines(
        &self,
        id: String,
        palette: TerminalPalette,
    ) -> Result<Vec<StyledLine>> {
        let id = parse_id(&id)?;
        let item = self
            .store
            .logs()?
            .into_iter()
            .find(|l| l.id == id)
            .ok_or_else(|| MobileError::not_found("recording"))?;
        let body = self.session_log_body(id)?;
        Ok(crate::terminal::replay(
            &body,
            item.meta.cols,
            item.meta.rows,
            palette,
        ))
    }

    /// Pin a recording so it survives per-host overwrite / cleanup, or leave a
    /// note on it. Synced logs go through the server (editor role); local-only
    /// logs are updated in the store.
    pub fn annotate_session_log(
        &self,
        id: String,
        pinned: Option<bool>,
        note: Option<String>,
    ) -> Result<SessionLogCard> {
        let uuid = parse_id(&id)?;
        let item = self
            .store
            .logs()?
            .into_iter()
            .find(|l| l.id == uuid)
            .ok_or_else(|| MobileError::not_found("recording"))?;
        let note = note.map(|n| n.trim().to_string());
        let synced = item.uploaded
            && RUNTIME
                .block_on(self.account.annotate_log(uuid, pinned, note.clone()))
                .is_ok();
        if !synced {
            let pinned = pinned.unwrap_or(item.pinned);
            let (note, note_by) = match note {
                Some(n) if n != item.note => (n, None),
                _ => (item.note.clone(), item.note_by),
            };
            self.store.annotate_log(uuid, pinned, &note, note_by)?;
            if item.uploaded {
                self.account.sync_in_background();
            }
        }
        self.session_logs()?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| MobileError::not_found("recording"))
    }

    pub fn delete_session_log(&self, id: String) -> Result<()> {
        let id = parse_id(&id)?;
        let item = self
            .store
            .logs()?
            .into_iter()
            .find(|l| l.id == id)
            .ok_or_else(|| MobileError::not_found("recording"))?;
        if !item.mine {
            return Err(MobileError::invalid(
                "Only the author can delete this recording from here",
            ));
        }
        self.store.delete_log(id)?;
        self.account.sync_in_background();
        Ok(())
    }

    /// Forget the connections shown under one vault: those of its hosts,
    /// plus the vault-less ones (quick connect, local shell, deleted host)
    /// when it is the local vault.
    pub fn clear_vault_history(&self, vault_id: String) -> Result<()> {
        let vault = vault_id.clone();
        let is_local = self.store.local_vault()?.id == parse_id(&vault_id)?;
        for item in self.history(1000)? {
            let mine = match &item.vault_id {
                Some(v) => *v == vault,
                None => is_local,
            };
            if mine {
                self.store.delete_history(parse_id(&item.id)?)?;
            }
        }
        Ok(())
    }

    // ---- settings -----------------------------------------------------

    pub fn settings(&self) -> Result<MobileSettings> {
        MobileSettings::load(&self.store)
    }

    pub fn save_settings(&self, settings: MobileSettings) -> Result<()> {
        if !settings.cache_passphrases {
            self.secrets.clear();
        }
        settings.save(&self.store)
    }

    /// Drop every key passphrase held in memory (see
    /// `MobileSettings::cache_passphrases`). Called before the vault is
    /// locked; closing the profile clears them as well.
    pub fn forget_cached_passphrases(&self) {
        self.secrets.clear();
    }

    /// How many key passphrases are currently held in memory.
    pub fn cached_passphrase_count(&self) -> u32 {
        self.secrets.len() as u32
    }

    // ---- account & sync -----------------------------------------------

    /// Receive sync status / change notifications. Replace with `None` to
    /// stop.
    pub fn set_sync_listener(&self, listener: Option<Arc<dyn SyncListener>>) {
        self.account.set_listener(listener);
    }

    /// Name this installation registers under (shown in the devices list).
    pub fn set_device_name(&self, name: String) {
        crate::netbird::set_device_name(&name);
        self.account.set_device_name(name);
    }

    /// Security facts about this device, sent with every sign-in / refresh so
    /// team posture policies can be checked server-side.
    pub fn set_posture(
        &self,
        os_version: String,
        disk_encryption: Option<bool>,
        screen_lock: Option<bool>,
        secure_key_storage: Option<bool>,
    ) {
        self.account
            .set_posture(os_version, disk_encryption, screen_lock, secure_key_storage);
    }

    pub fn account_status(&self) -> Result<AccountStatus> {
        RUNTIME.block_on(self.account.status())
    }

    /// Restore a persisted session and start syncing. Returns the account
    /// even when the server is unreachable (the engine reconnects).
    pub fn account_resume(&self) -> Result<Option<AccountCard>> {
        RUNTIME.block_on(self.account.resume())
    }

    pub fn account_login(&self, form: LoginForm) -> Result<LoginOutcome> {
        RUNTIME.block_on(self.account.login(form))
    }

    pub fn account_register(&self, form: RegisterForm) -> Result<Registered> {
        RUNTIME.block_on(self.account.register(form))
    }

    /// Second factor for a pending sign-in.
    pub fn account_mfa(&self, method: MfaMethod, code: String) -> Result<LoginOutcome> {
        RUNTIME.block_on(self.account.mfa(method, code))
    }

    /// Second factor with an attached security key (no code). Blocks until
    /// the token is touched: call off the main thread.
    pub fn account_mfa_security_key(
        &self,
        req: SecurityKeyRequest,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<LoginOutcome> {
        RUNTIME.block_on(self.account.mfa_security_key(req, listener))
    }

    pub fn account_mfa_email_send(&self) -> Result<()> {
        RUNTIME.block_on(self.account.mfa_email_send())
    }

    /// Code from the device-approval email for a pending sign-in.
    pub fn account_approve_device(&self, code: String) -> Result<LoginOutcome> {
        RUNTIME.block_on(self.account.approve_device(code))
    }

    pub fn account_resend_device_code(&self) -> Result<()> {
        RUNTIME.block_on(self.account.resend_device_code())
    }

    pub fn account_cancel_login(&self) -> Result<()> {
        RUNTIME.block_on(self.account.cancel_login())
    }

    /// Start a browser-based single sign-on; the UI opens
    /// `authorization_url` in a Custom Tab.
    pub fn account_sso_start(&self, server_url: String, provider: String) -> Result<SsoStarted> {
        RUNTIME.block_on(self.account.sso_start(&server_url, &provider))
    }

    pub fn account_sso_discover(
        &self,
        server_url: String,
        email: String,
    ) -> Result<SsoDiscoverCard> {
        RUNTIME.block_on(self.account.sso_discover(&server_url, &email))
    }

    pub fn account_sso_poll(&self) -> Result<SsoOutcome> {
        RUNTIME.block_on(self.account.sso_poll())
    }

    /// `termoso://sso?flow=<id>` came back from the browser.
    pub fn account_sso_callback(&self, flow_id: String) -> Result<SsoOutcome> {
        RUNTIME.block_on(self.account.sso_callback(&flow_id))
    }

    pub fn account_sso_cancel(&self) -> Result<()> {
        RUNTIME.block_on(self.account.sso_cancel())
    }

    /// Step-up for sensitive account changes: prove the password again
    /// (the server answered `ReauthRequired`). Continues with
    /// `reauth_mfa` / `reauth_security_key` / `reauth_email_code`.
    pub fn reauth_start(&self, password: String) -> Result<ReauthOutcome> {
        RUNTIME.block_on(self.account.reauth_start(password))
    }

    pub fn reauth_mfa(&self, method: MfaMethod, code: String) -> Result<ReauthOutcome> {
        RUNTIME.block_on(self.account.reauth_mfa(method, code))
    }

    pub fn reauth_security_key(
        &self,
        req: SecurityKeyRequest,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<ReauthOutcome> {
        RUNTIME.block_on(self.account.reauth_security_key(req, listener))
    }

    pub fn reauth_email_code(&self, code: String) -> Result<ReauthOutcome> {
        RUNTIME.block_on(self.account.reauth_email_code(code))
    }

    pub fn reauth_mfa_email_send(&self) -> Result<()> {
        RUNTIME.block_on(self.account.reauth_mfa_email_send())
    }

    pub fn reauth_cancel(&self) -> Result<()> {
        RUNTIME.block_on(self.account.reauth_cancel())
    }

    /// Revoke this device on the server and forget the account, synced
    /// vaults and keys locally. The local vault stays.
    pub fn account_sign_out(&self) -> Result<()> {
        self.secrets.clear();
        let _ = std::fs::remove_dir_all(self.profile_dir.join(AVATARS_DIR));
        let _ = self.store.clear_file_cache(None);
        let _ = std::fs::remove_dir_all(self.profile_dir.join(FCACHE_DIR));
        RUNTIME.block_on(self.account.sign_out())
    }

    pub fn sync_now(&self) -> Result<SyncStatus> {
        RUNTIME.block_on(self.account.sync_now())
    }

    /// Turn Personal-vault credential sync on (push + re-pull) or off
    /// (server tombstones, local rows kept). Also persisted in settings.
    pub fn set_credential_sync(&self, on: bool) -> Result<AccountStatus> {
        RUNTIME.block_on(self.account.set_credential_sync(on))
    }

    pub fn sync_status(&self) -> SyncStatus {
        self.account.sync_status()
    }

    pub fn account_devices(&self) -> Result<Vec<DeviceCard>> {
        RUNTIME.block_on(self.account.devices())
    }

    pub fn account_revoke_device(&self, id: String) -> Result<()> {
        RUNTIME.block_on(self.account.revoke_device(id))
    }

    /// Second-factor setup of the signed-in account (security keys, TOTP,
    /// backup codes left).
    pub fn account_mfa_status(&self) -> Result<MfaCard> {
        RUNTIME.block_on(self.account.mfa_status())
    }

    /// Register an attached security key as a second factor. Blocks until
    /// the token is touched: call off the main thread.
    pub fn account_register_security_key(
        &self,
        name: String,
        req: SecurityKeyRequest,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<SecurityKeyCredential> {
        RUNTIME.block_on(self.account.register_security_key(name, req, listener))
    }

    pub fn account_remove_security_key(&self, id: String) -> Result<()> {
        RUNTIME.block_on(self.account.remove_security_key(id))
    }

    /// Turn "security keys only" on or off; needs a fresh step-up
    /// (`ReauthRequired` otherwise).
    pub fn account_set_security_keys_only(&self, enabled: bool) -> Result<MfaCard> {
        RUNTIME.block_on(self.account.set_security_keys_only(enabled))
    }

    /// Cancel a waiting recovery-phrase reset of this account.
    pub fn account_cancel_recovery_wait(&self) -> Result<()> {
        RUNTIME.block_on(self.account.cancel_recovery_wait())
    }

    // ---- SSH ID -------------------------------------------------------

    /// Handle, published keys and this device's passkeys. Signed in, it
    /// also (re)publishes the device keys when the server is behind and
    /// the session is allowed to; otherwise they show as not published.
    pub fn sshid(&self) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_view())
    }

    /// (Re)publish this device's passkeys under the handle. Unlike
    /// [`Self::sshid`], a `ReauthRequired` answer is surfaced.
    pub fn sshid_publish(&self) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_publish())
    }

    /// Claim `handle` (`@` and case are tolerated) and publish this device's
    /// passkeys under it.
    pub fn sshid_create(&self, handle: String) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_create(handle))
    }

    /// Replace this device's passkeys with fresh ones.
    pub fn sshid_rotate(&self) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_rotate())
    }

    /// Remove one published key (another device's, or a FIDO2 key).
    pub fn sshid_remove_key(&self, id: String) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_remove_key(id))
    }

    /// Publish a keychain security key under the SSH ID (see
    /// [`AccountRuntime::sshid_attach_security_key`]).
    pub fn sshid_attach_security_key(&self, key_id: String) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_attach_security_key(key_id))
    }

    /// Publish a public key generated elsewhere under the SSH ID (see
    /// [`AccountRuntime::sshid_add_public_key`]).
    pub fn sshid_add_public_key(&self, label: String, public_key: String) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_add_public_key(label, public_key))
    }

    /// Create a credential on an attached security key and publish it
    /// under the SSH ID in one go. The handle is kept unencrypted in the
    /// personal vault (the local one when signed out of sync) so it
    /// follows the account like the desktop does. Blocks until the token
    /// is touched: call off the main thread.
    pub fn sshid_add_fido2(
        &self,
        mut draft: Fido2GenerateDraft,
        listener: Option<Arc<dyn Fido2Listener>>,
    ) -> Result<SshIdView> {
        let view = RUNTIME.block_on(self.account.sshid_view())?;
        let handle = match (&view.signed_in, &view.handle) {
            (true, Some(h)) => h.clone(),
            (false, _) => return Err(MobileError::invalid("sign in to use SSH ID")),
            (true, None) => return Err(MobileError::invalid("SSH ID is not set up")),
        };
        draft.vault_id = match self.store.personal_vault()? {
            Some(v) => v.id.to_string(),
            None => self.store.local_vault()?.id.to_string(),
        };
        draft.passphrase = None;
        draft.remember_passphrase = false;
        if draft.comment.trim().is_empty() {
            draft.comment = format!("{handle}@labterm");
        }
        let key = fido2::generate(&fido2::registry(), &self.store, draft, listener)?;
        RUNTIME.block_on(self.account.sshid_attach_security_key(key.id))
    }

    /// Delete the SSH ID and every key published under it; identities that
    /// used it fall back to their other credentials.
    pub fn sshid_delete(&self) -> Result<SshIdView> {
        RUNTIME.block_on(self.account.sshid_delete())
    }

    // ---- teams --------------------------------------------------------

    pub fn teams(&self) -> Result<Vec<TeamCard>> {
        RUNTIME.block_on(self.account.teams())
    }

    pub fn create_team(&self, name: String) -> Result<TeamCard> {
        RUNTIME.block_on(self.account.create_team(name))
    }

    pub fn rename_team(&self, team_id: String, name: String) -> Result<TeamCard> {
        RUNTIME.block_on(self.account.rename_team(team_id, name))
    }

    pub fn set_team_security(
        &self,
        team_id: String,
        multiplayer_enabled: Option<bool>,
        require_mfa: Option<bool>,
        presence_enabled: Option<bool>,
    ) -> Result<TeamCard> {
        RUNTIME.block_on(self.account.set_team_security(
            team_id,
            multiplayer_enabled,
            require_mfa,
            presence_enabled,
        ))
    }

    pub fn delete_team(&self, team_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.delete_team(team_id))
    }

    /// Who is connected to the team's hosts right now.
    pub fn team_presence(&self, team_id: String) -> Result<TeamPresenceCard> {
        RUNTIME.block_on(self.account.team_presence(team_id))
    }

    /// Profile picture `tag` of `user_id` as WebP bytes, from the on-disk
    /// cache or the server; `None` when the server no longer has one. The
    /// tag changes with the picture, so a cached file is never stale.
    pub fn user_avatar(&self, user_id: String, tag: String) -> Result<Option<Vec<u8>>> {
        if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Ok(None);
        }
        let dir = self.profile_dir.join(AVATARS_DIR);
        let path = dir.join(format!("{user_id}-{tag}.webp"));
        if let Ok(bytes) = std::fs::read(&path) {
            return Ok(Some(bytes));
        }
        let Some(bytes) = RUNTIME.block_on(self.account.user_avatar(user_id.clone()))? else {
            return Ok(None);
        };
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&path, &bytes)?;
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let prefix = format!("{user_id}-");
            for e in entries.flatten() {
                let name = e.file_name();
                if name.to_string_lossy().starts_with(&prefix) && e.path() != path {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Ok(Some(bytes))
    }

    /// Whether the server offers AI command suggestions and whether this
    /// account turned them on.
    pub fn ai_status(&self) -> Result<AiStatusCard> {
        RUNTIME.block_on(self.account.ai_status())
    }

    /// Opt in to (or out of) AI command suggestions for this account.
    pub fn set_ai_enabled(&self, enabled: bool) -> Result<AiStatusCard> {
        RUNTIME.block_on(self.account.set_ai_enabled(enabled))
    }

    /// One shell command for a short request. Sends the request text and the
    /// target's OS label only; the answer is returned, never typed.
    pub fn ai_ask(&self, prompt: String, target: AiTarget) -> Result<AiSuggestionCard> {
        RUNTIME.block_on(self.account.ai_ask(prompt, target))
    }

    /// Whether this account hides itself from teammates' presence views.
    pub fn presence_hidden(&self) -> Result<bool> {
        RUNTIME.block_on(self.account.presence_hidden())
    }

    /// Hide (or show again) this account in teammates' presence views.
    pub fn set_presence_hidden(&self, hidden: bool) -> Result<bool> {
        RUNTIME.block_on(self.account.set_presence_hidden(hidden))
    }

    pub fn leave_team(&self, team_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.leave_team(team_id))
    }

    /// Join a team from an invitation link or token.
    pub fn accept_team_invite(&self, link: String) -> Result<TeamCard> {
        RUNTIME.block_on(self.account.accept_invite(link))
    }

    pub fn team_members(&self, team_id: String) -> Result<Vec<TeamMemberCard>> {
        RUNTIME.block_on(self.account.team_members(team_id))
    }

    pub fn set_team_member_role(
        &self,
        team_id: String,
        user_id: String,
        role: TeamRole,
    ) -> Result<()> {
        RUNTIME.block_on(self.account.set_team_member_role(team_id, user_id, role))
    }

    pub fn remove_team_member(&self, team_id: String, user_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.remove_team_member(team_id, user_id))
    }

    pub fn team_invites(&self, team_id: String) -> Result<Vec<InviteCard>> {
        RUNTIME.block_on(self.account.team_invites(team_id))
    }

    pub fn team_invite(
        &self,
        team_id: String,
        emails: Vec<String>,
        role: TeamRole,
        vault_ids: Vec<String>,
    ) -> Result<Vec<InviteSent>> {
        RUNTIME.block_on(self.account.invite(team_id, emails, role, vault_ids))
    }

    pub fn revoke_team_invite(&self, team_id: String, invite_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.revoke_invite(team_id, invite_id))
    }

    pub fn team_audit(
        &self,
        team_id: String,
        before: Option<i64>,
        limit: Option<u32>,
    ) -> Result<AuditPage> {
        RUNTIME.block_on(self.account.team_audit(team_id, before, limit))
    }

    pub fn team_roles(&self, team_id: String) -> Result<Vec<TeamRoleCard>> {
        RUNTIME.block_on(self.account.team_roles(team_id))
    }

    pub fn team_permissions(&self, team_id: String) -> Result<Vec<PermissionCard>> {
        RUNTIME.block_on(self.account.team_permissions(team_id))
    }

    pub fn team_policies(&self, team_id: String) -> Result<TeamPoliciesCard> {
        RUNTIME.block_on(self.account.team_policies(team_id))
    }

    pub fn team_devices(&self, team_id: String) -> Result<TeamDevicesCard> {
        RUNTIME.block_on(self.account.team_devices(team_id))
    }

    pub fn team_approve_device(&self, team_id: String, device_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.team_approve_device(team_id, device_id))
    }

    pub fn team_reject_device(&self, team_id: String, device_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.team_reject_device(team_id, device_id))
    }

    pub fn team_access_requests(&self, team_id: String) -> Result<AccessRequestsCard> {
        RUNTIME.block_on(self.account.team_access_requests(team_id))
    }

    pub fn team_request_access(
        &self,
        team_id: String,
        vault_id: String,
        role: String,
        hours: i32,
        reason: String,
    ) -> Result<AccessRequestCard> {
        RUNTIME.block_on(
            self.account
                .team_request_access(team_id, vault_id, role, hours, reason),
        )
    }

    pub fn team_cancel_access_request(&self, team_id: String, request_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.team_cancel_access_request(team_id, request_id))
    }

    pub fn team_decide_access_request(
        &self,
        team_id: String,
        request_id: String,
        action: String,
        hours: Option<i32>,
        note: Option<String>,
    ) -> Result<AccessRequestCard> {
        RUNTIME.block_on(
            self.account
                .team_decide_access_request(team_id, request_id, action, hours, note),
        )
    }

    pub fn team_acl(&self, team_id: String, vault_id: String) -> Result<Vec<AclRuleCard>> {
        RUNTIME.block_on(self.account.team_acl(team_id, vault_id))
    }

    pub fn team_rotation(&self, team_id: String) -> Result<RotationCard> {
        RUNTIME.block_on(self.account.team_rotation(team_id))
    }

    pub fn team_data(&self, team_id: String) -> Result<TeamDataCard> {
        RUNTIME.block_on(self.account.team_data(team_id))
    }

    pub fn team_pending_keys(&self, team_id: String) -> Result<Vec<PendingKeyCard>> {
        RUNTIME.block_on(self.account.pending_keys(team_id))
    }

    /// Returns the new vault's id.
    pub fn create_team_vault(
        &self,
        team_id: String,
        name: String,
        access: Vec<VaultAccessDraft>,
    ) -> Result<String> {
        RUNTIME.block_on(self.account.create_team_vault(team_id, name, access))
    }

    pub fn rename_team_vault(&self, vault_id: String, name: String) -> Result<()> {
        RUNTIME.block_on(self.account.rename_team_vault(vault_id, name))
    }

    /// Tile colour and icon of a vault (manager; anyone for the local vault).
    pub fn set_vault_style(
        &self,
        vault_id: String,
        color: Option<String>,
        icon: Option<String>,
    ) -> Result<()> {
        RUNTIME.block_on(self.account.set_vault_style(vault_id, color, icon))
    }

    /// Tile colour and icon of a team (admins).
    pub fn set_team_style(
        &self,
        team_id: String,
        color: Option<String>,
        icon: Option<String>,
    ) -> Result<TeamCard> {
        RUNTIME.block_on(self.account.set_team_style(team_id, color, icon))
    }

    pub fn delete_team_vault(&self, vault_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.delete_team_vault(vault_id))
    }

    pub fn team_vault_members(&self, vault_id: String) -> Result<Vec<VaultMemberCard>> {
        RUNTIME.block_on(self.account.team_vault_members(vault_id))
    }

    pub fn set_team_vault_access(
        &self,
        vault_id: String,
        user_id: String,
        access: VaultAccess,
    ) -> Result<()> {
        RUNTIME.block_on(self.account.set_vault_access(vault_id, user_id, access))
    }

    pub fn remove_team_vault_access(&self, vault_id: String, user_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.remove_vault_access(vault_id, user_id))
    }

    pub fn restricted_groups(&self, vault_id: String) -> Result<Vec<RestrictedGroupCard>> {
        RUNTIME.block_on(self.account.restricted_groups(vault_id))
    }

    /// Restricted groups that would have no manager left if `user_id` left
    /// the vault. Blocks on the network: call off the main thread.
    pub fn restricted_groups_orphaned_by(
        &self,
        vault_id: String,
        user_id: String,
    ) -> Result<Vec<RestrictedGroupCard>> {
        RUNTIME.block_on(
            self.account
                .restricted_groups_orphaned_by(vault_id, user_id),
        )
    }

    /// Take over a restricted group whose managers all left the vault.
    pub fn take_over_restricted_group(&self, vault_id: String, id: String) -> Result<()> {
        RUNTIME.block_on(self.account.take_over_restricted_group(vault_id, id))
    }

    pub fn rotate_restricted_group(&self, vault_id: String, id: String) -> Result<()> {
        RUNTIME.block_on(self.account.rotate_restricted_group(vault_id, id))
    }

    pub fn restrict_group(&self, group_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.restrict_group(group_id))
    }

    pub fn restricted_group_members(
        &self,
        vault_id: String,
        id: String,
    ) -> Result<Vec<RestrictedMemberCard>> {
        RUNTIME.block_on(self.account.restricted_group_members(vault_id, id))
    }

    pub fn add_restricted_member(
        &self,
        vault_id: String,
        id: String,
        user_id: String,
        mode: String,
        fingerprint: String,
    ) -> Result<()> {
        RUNTIME.block_on(self.account.add_restricted_member(
            vault_id,
            id,
            user_id,
            mode,
            fingerprint,
        ))
    }

    pub fn remove_restricted_member(
        &self,
        vault_id: String,
        id: String,
        user_id: String,
    ) -> Result<()> {
        RUNTIME.block_on(self.account.remove_restricted_member(vault_id, id, user_id))
    }

    pub fn set_restricted_member_mode(
        &self,
        vault_id: String,
        id: String,
        user_id: String,
        mode: String,
    ) -> Result<()> {
        RUNTIME.block_on(
            self.account
                .set_restricted_member_mode(vault_id, id, user_id, mode),
        )
    }

    pub fn set_restricted_manager(
        &self,
        vault_id: String,
        id: String,
        user_id: String,
        manager: bool,
    ) -> Result<()> {
        RUNTIME.block_on(
            self.account
                .set_restricted_manager(vault_id, id, user_id, manager),
        )
    }

    pub fn my_signing_fingerprint(&self) -> Result<String> {
        RUNTIME.block_on(self.account.my_signing_fingerprint())
    }

    /// The account's CNSA 2.0 fingerprint; `None` signed out or before the
    /// account has suite 2 keys.
    pub fn suite2_status(&self) -> Result<Option<Suite2Status>> {
        match labterm_core::account::suite2_status(&self.store) {
            Err(labterm_core::CoreError::NotSignedIn) => Ok(None),
            r => Ok(r?.map(|s| Suite2Status {
                short_fingerprint: s.short_fingerprint,
                recovery_nudge: s.recovery_nudge,
            })),
        }
    }

    /// Hide the "make a new recovery key" suggestion.
    pub fn suite2_dismiss_nudge(&self) -> Result<()> {
        Ok(labterm_core::account::dismiss_suite2_nudge(&self.store)?)
    }

    pub fn rotate_team_vault_key(&self, vault_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.rotate_team_vault_key(vault_id))
    }

    /// Our suite 1 vaults that can move to CNSA 2.0 keys.
    pub fn vault_upgrades(&self) -> Result<Vec<crate::team::VaultUpgrade>> {
        RUNTIME.block_on(self.account.vault_upgrades())
    }

    /// Move a vault to CNSA 2.0 keys: new key, every item re-encrypted.
    pub fn upgrade_vault(&self, vault_id: String) -> Result<()> {
        RUNTIME.block_on(self.account.upgrade_vault(vault_id))
    }

    // ---- sessions -----------------------------------------------------

    /// Open a terminal to a saved host. Returns at once; progress, prompts
    /// and output arrive on `listener`. `vault_id` is the vault the caller
    /// took the host from; a host of any other vault is refused before any
    /// credential is read.
    pub fn connect_host(
        &self,
        host_id: String,
        vault_id: String,
        options: TerminalOptions,
        listener: Arc<dyn SessionListener>,
    ) -> Result<Arc<SshSession>> {
        let resolved = if options.admin {
            self.store
                .resolve_host_to_connect_as_admin(parse_id(&host_id)?, Some(parse_id(&vault_id)?))?
        } else {
            self.resolve_host_in(&host_id, &vault_id)?
        };
        if options.admin && matches!(options.transport, Transport::Telnet) {
            return Err(MobileError::invalid("admin credentials are for SSH"));
        }
        let protocol = match (options.transport, resolved.telnet.is_some()) {
            (Transport::Telnet, true) => "telnet",
            (Transport::Telnet, false) => {
                return Err(MobileError::invalid("this host has no Telnet section"));
            }
            _ => resolved.protocol(),
        };
        let mosh = match options.transport {
            Transport::Mosh => true,
            Transport::Ssh | Transport::Telnet => false,
            Transport::Auto => resolved.ssh.use_mosh,
        } && resolved.transport.is_none();
        let presence = Some(self.presence.slot(
            resolved.host.id,
            match (protocol, mosh) {
                ("telnet", _) => "telnet",
                (_, true) => "mosh",
                (_, false) => "ssh",
            },
        ));
        let target = match protocol {
            "telnet" => LaunchTarget::Telnet {
                host: resolved.host.data.address.clone(),
                port: resolved.telnet.as_ref().and_then(|t| t.port).unwrap_or(23),
                ip_version: IpVersion::parse(&resolved.host.data.ip_version),
                extra_addresses: resolved.host.data.extra_addresses.clone(),
                host_id: Some(resolved.host.id),
                vault_id: Some(resolved.host.vault_id),
                label: resolved.host.data.label.clone(),
                proxy: match &resolved.proxy {
                    Some(p) => Some(crate::connect::proxy_config(&self.store, &p.data)?),
                    None => None,
                },
            },
            "ssh" => LaunchTarget::Ssh {
                target: ssh_target(&resolved),
                resolved: Some(Box::new(resolved)),
            },
            "none" => {
                return Err(MobileError::invalid(
                    "this host has no connection yet: add SSH or Telnet in its settings",
                ));
            }
            "rdp" => {
                return Err(MobileError::invalid(
                    "this host's remote desktop opens in Labterm on desktop for now",
                ));
            }
            other => {
                return Err(MobileError::invalid(format!(
                    "{other} hosts are not supported on mobile yet"
                )));
            }
        };
        Ok(SshSession::launch(
            RUNTIME.handle().clone(),
            Launch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                target,
                settings: MobileSettings::load(&self.store)?,
                options,
                listener,
                presence,
                logs_dir: self.profile_dir.join("logs"),
                account: Some(self.account.clone()),
            },
        ))
    }

    /// Open a shell on this device. Nothing is saved except the connection
    /// history.
    pub fn connect_local(
        &self,
        shell: LocalShell,
        options: TerminalOptions,
        listener: Arc<dyn SessionListener>,
    ) -> Result<Arc<SshSession>> {
        let argv = if shell.argv.is_empty() {
            vec![default_local_shell()]
        } else {
            shell.argv
        };
        let home = shell.home.trim();
        let mut env: Vec<(String, String)> = shell
            .env
            .iter()
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        if !home.is_empty() {
            env.push(("HOME".into(), home.to_string()));
        }
        Ok(SshSession::launch(
            RUNTIME.handle().clone(),
            Launch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                target: LaunchTarget::Local {
                    argv,
                    cwd: (!home.is_empty()).then(|| home.into()),
                    env,
                },
                settings: MobileSettings::load(&self.store)?,
                options,
                listener,
                presence: None,
                logs_dir: self.profile_dir.join("logs"),
                account: Some(self.account.clone()),
            },
        ))
    }

    /// A serial console over a USB-UART adapter the app drives: Kotlin
    /// opens the device and moves bytes through the returned [`SerialPipe`]
    /// and the [`SerialLink`] it passes in.
    pub fn connect_serial(
        &self,
        device: String,
        label: String,
        line: SerialLine,
        link: Arc<dyn SerialLink>,
        options: TerminalOptions,
        listener: Arc<dyn SessionListener>,
    ) -> Result<SerialSession> {
        let (terminal, events) = PipeTerminal::open(&line, link)?;
        let session = SshSession::launch(
            RUNTIME.handle().clone(),
            Launch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                target: LaunchTarget::Serial {
                    label,
                    device,
                    terminal: terminal.clone(),
                    events,
                },
                settings: MobileSettings::load(&self.store)?,
                options,
                listener,
                presence: None,
                logs_dir: self.profile_dir.join("logs"),
                account: Some(self.account.clone()),
            },
        );
        Ok(SerialSession {
            session,
            pipe: Arc::new(SerialPipe::new(terminal)),
        })
    }

    /// Open a terminal to an ad-hoc target (`user@host:port`); nothing is
    /// saved except the connection history and any trusted host key.
    pub fn connect_quick(
        &self,
        target: QuickTarget,
        options: TerminalOptions,
        listener: Arc<dyn SessionListener>,
    ) -> Result<Arc<SshSession>> {
        let launch = match target.protocol.as_str() {
            "telnet" => {
                let host = target.host.trim();
                if host.is_empty() {
                    return Err(MobileError::invalid("host is empty"));
                }
                LaunchTarget::Telnet {
                    host: host.to_string(),
                    port: target.port,
                    ip_version: IpVersion::Auto,
                    extra_addresses: Vec::new(),
                    host_id: None,
                    vault_id: None,
                    label: host.to_string(),
                    proxy: None,
                }
            }
            _ => LaunchTarget::Ssh {
                target: quick_target(&target)?,
                resolved: None,
            },
        };
        Ok(SshSession::launch(
            RUNTIME.handle().clone(),
            Launch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                target: launch,
                settings: MobileSettings::load(&self.store)?,
                options,
                listener,
                presence: None,
                logs_dir: self.profile_dir.join("logs"),
                account: Some(self.account.clone()),
            },
        ))
    }

    // ---- multiplayer --------------------------------------------------

    /// Share an open terminal with teammates. Needs a signed-in account;
    /// the link the returned handle exposes is what other people join with.
    /// `label` names the share until the remote sets a title.
    pub fn share_session(
        &self,
        session: Arc<SshSession>,
        label: String,
        listener: Arc<dyn LiveListener>,
    ) -> Result<Arc<LiveShare>> {
        RUNTIME.block_on(async {
            let api = self.account.api().await?;
            session.share(api, listener, label).await
        })
    }

    /// Join somebody's share from a `labterm://join/…` link. Returns a
    /// terminal that mirrors theirs; `live_listener` gets participants,
    /// control grants and the end of the share.
    pub fn join_live(
        &self,
        link: String,
        options: TerminalOptions,
        listener: Arc<dyn SessionListener>,
        live_listener: Arc<dyn LiveListener>,
    ) -> Result<Arc<SshSession>> {
        let parsed = labterm_core::live::LiveLink::parse(&link)?;
        let settings = MobileSettings::load(&self.store)?;
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let joined = RUNTIME.block_on(async {
            let api = self.account.api().await?;
            labterm_core::live::join(api, &parsed, tx)
                .await
                .map_err(MobileError::from)
        })?;
        Ok(SshSession::launch_viewer(
            RUNTIME.handle().clone(),
            ViewerLaunch {
                store: self.store.clone(),
                settings,
                options,
                listener,
                joined,
                live_events: rx,
                live_listener,
            },
        ))
    }

    /// Open SFTP to a saved host. Returns at once; state, prompts and
    /// transfers arrive on `listener`. `vault_id` as in [`Self::connect_host`].
    pub fn sftp_host(
        &self,
        host_id: String,
        vault_id: String,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        let (resolved, target) = self.ssh_host(&host_id, &vault_id)?;
        let presence = Some(self.presence.slot(resolved.host.id, "sftp"));
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::Sftp {
                    target,
                    resolved: Some(resolved),
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    /// Open the WebDAV share of a saved host (its WebDAV section). Same
    /// session type as SFTP; `capabilities()` tells the UI what to hide.
    /// Write-mode files spool under the profile directory before the PUT.
    /// `vault_id` as in [`Self::connect_host`].
    /// Open SFTP over the SSH connection of an open terminal — the same
    /// login, no prompts, like the desktop's "Open SFTP for this
    /// connection". `label`/`target` are what the files tab shows. Fails for
    /// Mosh, Telnet, local and shared-view terminals.
    pub fn sftp_session(
        &self,
        session: Arc<SshSession>,
        label: String,
        target: String,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        let client = session
            .ssh_client()
            .ok_or_else(|| MobileError::invalid("This terminal has no SSH connection to reuse"))?;
        let host_id = session.saved_host_id();
        let presence = host_id.map(|id| self.presence.slot(id, "sftp"));
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::Session {
                    client,
                    host_id,
                    label,
                    target_display: target,
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    pub fn webdav_host(
        &self,
        host_id: String,
        vault_id: String,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        let resolved = self.resolve_host_in(&host_id, &vault_id)?;
        if resolved.webdav.is_none() {
            return Err(MobileError::invalid("this host has no WebDAV section"));
        }
        let presence = Some(self.presence.slot(resolved.host.id, "webdav"));
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::WebDav {
                    resolved,
                    spool_dir: self.profile_dir.join("webdav-spool"),
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    /// Open the S3 section of a saved host as a file session. Same session
    /// type as SFTP; `capabilities()` tells the UI what to hide (no
    /// permissions, owners or symlinks). `vault_id` as in
    /// [`Self::connect_host`].
    pub fn s3_host(
        &self,
        host_id: String,
        vault_id: String,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        let resolved = self.resolve_host_in(&host_id, &vault_id)?;
        if resolved.s3.is_none() {
            return Err(MobileError::invalid("this host has no S3 section"));
        }
        let presence = Some(self.presence.slot(resolved.host.id, "s3"));
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::S3 {
                    resolved,
                    spool_dir: self.profile_dir.join("s3-spool"),
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    /// Browse `root` — what the local shell sees as `/` (an installed Linux
    /// system's tree, or the Android shell's home) — as a file session that
    /// starts in `start`, a path inside it. Paths are relative to the root
    /// and never leave it (symlinks pointing out are dangling), so the rest
    /// of the app's private data stays private.
    pub fn local_files(
        &self,
        root: String,
        start: String,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        let home = root.trim();
        if home.is_empty() {
            return Err(MobileError::invalid("local root is empty"));
        }
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::Local {
                    root: PathBuf::from(home),
                    home: start,
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence: None,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    /// Open SFTP to an ad-hoc target.
    pub fn sftp_quick(
        &self,
        target: QuickTarget,
        listener: Arc<dyn SftpListener>,
    ) -> Result<Arc<SftpSession>> {
        Ok(SftpSession::launch(
            RUNTIME.handle().clone(),
            SftpLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                backend: FileBackend::Sftp {
                    target: quick_target(&target)?,
                    resolved: None,
                },
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence: None,
                cache_dir: self.profile_dir.join(FCACHE_DIR),
            },
        ))
    }

    // ── port forwarding ──

    /// Stored forwarding rules of one vault (all when `None`), labelled first.
    pub fn pf_rules(&self, vault_id: Option<String>) -> Result<Vec<PfRuleItem>> {
        forward::rules(&self.store, &vault_id)
    }

    pub fn pf_rule(&self, id: String) -> Result<PfRuleItem> {
        forward::rule(&self.store, parse_id(&id)?)
    }

    /// Create (`draft.id == None`) or update a rule after validating it.
    pub fn save_pf_rule(&self, draft: PfRuleDraft) -> Result<PfRuleItem> {
        forward::save(&self.store, &draft)
    }

    pub fn duplicate_pf_rule(&self, id: String) -> Result<PfRuleItem> {
        forward::duplicate(&self.store, parse_id(&id)?)
    }

    /// Remove a rule; the caller stops its tunnel first.
    pub fn delete_pf_rule(&self, id: String) -> Result<()> {
        forward::delete(&self.store, parse_id(&id)?)
    }

    /// Start a rule's tunnel. Returns at once; state and prompts arrive on
    /// `listener`. Fails synchronously only when the rule or its host is gone.
    /// `ssh-copy-id`: put the key's public half into `~/.ssh/authorized_keys`
    /// of a saved host. Keep the returned object until the listener fires.
    pub fn start_key_export(
        &self,
        key_id: String,
        host_id: String,
        vault_id: Option<String>,
        listener: Arc<dyn KeyExportListener>,
    ) -> Result<Arc<KeyExport>> {
        let vault_id = match vault_id {
            Some(v) => Some(parse_id(&v)?),
            None => None,
        };
        Ok(KeyExport::launch(
            RUNTIME.handle().clone(),
            KeyExportLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                key_id: parse_id(&key_id)?,
                host_id: parse_id(&host_id)?,
                vault_id,
                listener,
                opkssh: None,
            },
        ))
    }

    /// Install opkssh on a saved host (its current credentials, like
    /// [`Self::start_key_export`]), add the key's provider and allow
    /// `identity` (default: the signed-in email) to log in as `principal`
    /// (default: the user the app logs in as). Signs in first if needed.
    #[allow(clippy::too_many_arguments)]
    pub fn start_opkssh_setup(
        &self,
        key_id: String,
        host_id: String,
        vault_id: Option<String>,
        principal: Option<String>,
        identity: Option<String>,
        listener: Arc<dyn KeyExportListener>,
    ) -> Result<Arc<KeyExport>> {
        let vault_id = match vault_id {
            Some(v) => Some(parse_id(&v)?),
            None => None,
        };
        Ok(KeyExport::launch(
            RUNTIME.handle().clone(),
            KeyExportLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                key_id: parse_id(&key_id)?,
                host_id: parse_id(&host_id)?,
                vault_id,
                listener,
                opkssh: Some(crate::keyexport::OpksshSetup {
                    principal,
                    identity,
                }),
            },
        ))
    }

    pub fn start_pf(
        &self,
        rule_id: String,
        listener: Arc<dyn TunnelListener>,
    ) -> Result<Arc<PfTunnel>> {
        let rule = forward::resolve_for_tunnel(&self.store, parse_id(&rule_id)?)?;
        let presence = self.presence.slot(rule.data.host_id, "forward");
        Ok(PfTunnel::launch(
            RUNTIME.handle().clone(),
            TunnelLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                rule,
                settings: MobileSettings::load(&self.store)?,
                listener,
                presence,
                account: Some(self.account.clone()),
            },
        ))
    }

    // ── web links ──

    /// The web links a host's menu offers (its own merged with its tags'
    /// and groups').
    pub fn web_links(&self, host_id: String) -> Result<Vec<WebLinkItem>> {
        crate::web::effective(&self.store, parse_id(&host_id)?)
    }

    /// The links stored on a host, group or tag itself, for its editor.
    pub fn web_links_own(&self, kind: WebLinkOwnerKind, id: String) -> Result<Vec<WebLinkItem>> {
        crate::web::own(&self.store, crate::web::owner(kind, &id)?)
    }

    /// Replace a host's, group's or tag's own links; returns them tidied.
    pub fn web_links_save(
        &self,
        kind: WebLinkOwnerKind,
        id: String,
        links: Vec<WebLinkItem>,
    ) -> Result<Vec<WebLinkItem>> {
        crate::web::save(&self.store, crate::web::owner(kind, &id)?, links)
    }

    /// A pasted certificate (PEM) as the pin a link stores.
    pub fn web_cert_paste(&self, text: String) -> Result<crate::web::WebCertItem> {
        Ok(labterm_client::webcert::parse_pasted(&text)?.into())
    }

    /// "Find web UIs": which common web ports answer, through the host's
    /// path. Blocks for a few seconds; call off the main thread.
    pub fn web_find(&self, host_id: String) -> Result<Vec<WebFoundItem>> {
        RUNTIME.block_on(crate::web::find(self.store.clone(), parse_id(&host_id)?))
    }

    /// Open one of a host's web links: starts the tab's proxy (and SSH when
    /// the link needs it) and reports through `listener`.
    pub fn web_open(
        &self,
        host_id: String,
        vault_id: Option<String>,
        scheme: String,
        port: u16,
        listener: Arc<dyn WebTabListener>,
    ) -> Result<Arc<WebTab>> {
        let host_id = parse_id(&host_id)?;
        Ok(WebTab::launch(
            RUNTIME.handle().clone(),
            WebLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                host_id,
                item_id: None,
                vault_id: parse_opt_id(&vault_id)?,
                scheme,
                port,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    /// Web link items (vault kind `web_link`) of one vault, or of every
    /// unlocked one; links still on hosts move over first.
    pub fn web_items(&self, vault_id: Option<String>) -> Result<Vec<crate::web::WebItem>> {
        crate::web::items(&self.store, parse_opt_id(&vault_id)?)
    }

    /// Add or change a web link item.
    pub fn web_item_save(&self, draft: crate::web::WebItemDraft) -> Result<crate::web::WebItem> {
        crate::web::item_save(&self.store, draft)
    }

    pub fn web_item_delete(&self, id: String) -> Result<()> {
        crate::web::item_delete(&self.store, &id)
    }

    /// Open a web link item in a tab: its routes are tried in order.
    pub fn web_open_item(
        &self,
        item_id: String,
        listener: Arc<dyn WebTabListener>,
    ) -> Result<Arc<WebTab>> {
        Ok(WebTab::launch(
            RUNTIME.handle().clone(),
            WebLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                host_id: uuid::Uuid::nil(),
                item_id: Some(parse_id(&item_id)?),
                vault_id: None,
                scheme: String::new(),
                port: 0,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    // ── clusters ──

    /// Kubernetes clusters of one vault (all when `None`), for the Clusters list.
    pub fn clusters(&self, vault_id: Option<String>) -> Result<Vec<ClusterItem>> {
        crate::clusters::list(&self.store, &vault_id)
    }

    pub fn cluster(&self, id: String) -> Result<ClusterItem> {
        crate::clusters::get(&self.store, parse_id(&id)?)
    }

    /// Create (`draft.id == None`) or update a cluster.
    pub fn cluster_save(&self, draft: ClusterDraft) -> Result<ClusterItem> {
        crate::clusters::save(&self.store, draft)
    }

    pub fn cluster_delete(&self, id: String) -> Result<()> {
        crate::clusters::delete(&self.store, parse_id(&id)?)
    }

    /// The contexts of a pasted or opened kubeconfig, without credentials.
    pub fn cluster_import_parse(&self, text: String) -> Result<Vec<KubeContextItem>> {
        crate::clusters::import_parse(&text)
    }

    /// Save the picked contexts of `text` as clusters read from the API.
    pub fn cluster_import(
        &self,
        vault_id: Option<String>,
        group_id: Option<String>,
        text: String,
        contexts: Vec<String>,
    ) -> Result<Vec<ClusterItem>> {
        crate::clusters::import(&self.store, &vault_id, &group_id, &text, &contexts)
    }

    /// Open a cluster's dashboard; read it with [`ClusterView::read`] while
    /// it is on screen, and `stop()` it when it leaves.
    pub fn cluster_open(
        &self,
        id: String,
        listener: Arc<dyn ClusterViewListener>,
    ) -> Result<Arc<ClusterView>> {
        Ok(ClusterView::launch(
            RUNTIME.handle().clone(),
            ClusterLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                cluster_id: parse_id(&id)?,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    // ── Claude Code projects ──

    /// Claude Code projects of one vault (all when `None`).
    pub fn projects(&self, vault_id: Option<String>) -> Result<Vec<ProjectItem>> {
        crate::projects::list(&self.store, &vault_id)
    }

    /// Create (`draft.id == None`, in the host's vault) or update a project.
    pub fn project_save(&self, draft: ProjectDraft) -> Result<ProjectItem> {
        crate::projects::save(&self.store, draft)
    }

    pub fn project_delete(&self, id: String) -> Result<()> {
        crate::projects::delete(&self.store, &id)
    }

    /// What to type into a new terminal on the project's host to start
    /// Claude Code there, in a tmux session.
    pub fn project_start_command(&self, id: String) -> Result<String> {
        crate::projects::start_command(&self.store, &id)
    }

    /// Open the Projects screen's reader; call `sessions()` while it is on
    /// screen, and `stop()` it when it leaves.
    pub fn projects_open(
        &self,
        listener: Arc<dyn ProjectsViewListener>,
    ) -> Result<Arc<ProjectsView>> {
        Ok(ProjectsView::launch(
            RUNTIME.handle().clone(),
            ProjectsLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    // ── Labdex sources (the Lab screen) ──

    /// Labdex sources of one vault (all when `None`). Never the token.
    pub fn labdex_sources(
        &self,
        vault_id: Option<String>,
    ) -> Result<Vec<crate::labdex::LabdexItem>> {
        crate::labdex::list(&self.store, &vault_id)
    }

    /// Create (`draft.id == None`) or update a Labdex source.
    pub fn labdex_save(
        &self,
        draft: crate::labdex::LabdexDraft,
    ) -> Result<crate::labdex::LabdexItem> {
        crate::labdex::save(&self.store, draft)
    }

    pub fn labdex_delete(&self, id: String) -> Result<()> {
        crate::labdex::delete(&self.store, parse_id(&id)?)
    }

    /// Open a Labdex source's Lab screen; read it with [`crate::labdex::LabdexView::read`]
    /// while it is on screen, and `stop()` it when it leaves.
    pub fn labdex_open(
        &self,
        id: String,
        listener: Arc<dyn ClusterViewListener>,
    ) -> Result<Arc<crate::labdex::LabdexView>> {
        Ok(crate::labdex::LabdexView::launch(
            RUNTIME.handle().clone(),
            crate::labdex::LabdexLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                source_id: parse_id(&id)?,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    /// Open a host's Docker dashboard; [`crate::docker::DockerView::read`] reads it.
    pub fn docker_open(
        &self,
        host_id: String,
        listener: Arc<dyn ClusterViewListener>,
    ) -> Result<Arc<crate::docker::DockerView>> {
        Ok(crate::docker::DockerView::launch(
            RUNTIME.handle().clone(),
            crate::docker::DockerLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                settings: MobileSettings::load(&self.store)?,
                host_id: parse_id(&host_id)?,
                listener,
                account: Some(self.account.clone()),
            },
        ))
    }

    // ── secrets (docs/KEYD.md: values labterm keyd hands to automation) ──

    /// Secrets of a vault, by name. Never the values.
    pub fn secrets(&self, vault_id: String) -> Result<Vec<SecretItem>> {
        secrets::list(&self.store, &vault_id)
    }

    /// Create (`draft.id == None`) or edit a secret.
    pub fn save_secret(&self, draft: SecretDraft) -> Result<SecretItem> {
        secrets::save(&self.store, draft)
    }

    pub fn delete_secret(&self, id: String) -> Result<()> {
        secrets::delete(&self.store, &id)
    }

    /// The value, only for copying to the clipboard.
    pub fn reveal_secret(&self, id: String) -> Result<String> {
        secrets::reveal(&self.store, &id)
    }

    // ── snippets ──

    /// Snippets of one vault (all when `None`), in display order.
    pub fn snippets(&self, vault_id: Option<String>) -> Result<Vec<SnippetItem>> {
        snippets::list(&self.store, &vault_id)
    }

    pub fn snippet(&self, id: String) -> Result<SnippetItem> {
        snippets::get(&self.store, parse_id(&id)?)
    }

    /// Create (`draft.id == None`) or update a snippet and its target hosts.
    pub fn save_snippet(&self, draft: SnippetDraft) -> Result<SnippetItem> {
        snippets::save(&self.store, &draft)
    }

    pub fn duplicate_snippet(&self, id: String) -> Result<SnippetItem> {
        snippets::duplicate(&self.store, parse_id(&id)?)
    }

    /// Remove a snippet, its host targets and startup references.
    pub fn delete_snippet(&self, id: String) -> Result<()> {
        snippets::delete(&self.store, parse_id(&id)?)
    }

    /// Copy (or move) a snippet to another vault, at the top level.
    pub fn copy_snippet_to_vault(
        &self,
        id: String,
        vault_id: String,
        move_snippet: bool,
    ) -> Result<SnippetItem> {
        snippets::copy_to_vault(
            &self.store,
            parse_id(&id)?,
            parse_id(&vault_id)?,
            move_snippet,
        )
    }

    /// Packages of one vault (all when `None`), sorted by label.
    /// Built-in colour schemes followed by the user's own (`color_scheme`
    /// entities of `vault_id`, or of every unlocked vault when `None`).
    pub fn terminal_themes_all(&self, vault_id: Option<String>) -> Result<Vec<TerminalTheme>> {
        let mut all = crate::themes::terminal_themes();
        all.extend(crate::themes::custom_themes(
            &self.store,
            parse_opt_id(&vault_id)?,
        ));
        Ok(all)
    }

    /// Scheme by built-in id/name or by user-scheme entity id.
    pub fn terminal_theme_resolve(&self, key: String) -> Option<TerminalTheme> {
        crate::themes::resolve(&self.store, &key)
    }

    pub fn snippet_packages(&self, vault_id: Option<String>) -> Result<Vec<SnippetPackageItem>> {
        snippets::packages(&self.store, &vault_id)
    }

    pub fn save_snippet_package(
        &self,
        vault_id: String,
        id: Option<String>,
        label: String,
        parent_id: Option<String>,
    ) -> Result<SnippetPackageItem> {
        snippets::save_package(&self.store, &vault_id, &id, &label, &parent_id)
    }

    /// Remove a package; its snippets and sub-packages move to the parent.
    pub fn delete_snippet_package(&self, id: String) -> Result<()> {
        snippets::delete_package(&self.store, parse_id(&id)?)
    }

    /// Copy (or move) a package with its subtree to another vault.
    pub fn copy_snippet_package_to_vault(
        &self,
        id: String,
        vault_id: String,
        move_package: bool,
    ) -> Result<SnippetPackageItem> {
        snippets::copy_package_to_vault(
            &self.store,
            parse_id(&id)?,
            parse_id(&vault_id)?,
            move_package,
        )
    }

    /// `{{name}}` placeholders of a script being edited, in order.
    pub fn snippet_variables(&self, script: String) -> Vec<String> {
        labterm_client::snippets::variables(&script)
    }

    /// The text a run would type: variables expanded, line endings
    /// normalised, trailing newline present unless `paste`.
    pub fn preview_snippet(
        &self,
        id: String,
        vars: HashMap<String, String>,
        paste: bool,
    ) -> Result<String> {
        snippets::prepare(&self.store, parse_id(&id)?, &vars, paste).map(|(text, _)| text)
    }

    /// Run a snippet on hosts without opening terminals: one `exec` channel
    /// per host, stdout / stderr / exit code per host through `listener`.
    pub fn start_quiet_run(
        &self,
        id: String,
        host_ids: Vec<String>,
        vars: HashMap<String, String>,
        listener: Arc<dyn QuietRunListener>,
    ) -> Result<Arc<QuietRun>> {
        QuietRun::launch(
            RUNTIME.handle().clone(),
            QuietLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                job: crate::quiet::QuietJob::Snippet {
                    id: parse_id(&id)?,
                    vars,
                },
                host_ids: crate::quiet::parse_ids(&host_ids)?,
                settings: MobileSettings::load(&self.store)?,
                listener,
            },
        )
    }

    /// Wake a saved host whose Wake-on-LAN settings name a host to send the
    /// packet from: runs the send command there like a quiet run (prompts
    /// and the result come through `listener`). Hosts that wake from this
    /// phone use [`Self::wake_saved_host`].
    pub fn start_host_wake(
        &self,
        host_id: String,
        listener: Arc<dyn QuietRunListener>,
    ) -> Result<Arc<QuietRun>> {
        let id = parse_id(&host_id)?;
        let plan = labterm_client::wol::plan(&self.store, id)?
            .ok_or_else(|| MobileError::invalid("this host has no MAC address for Wake-on-LAN"))?;
        let via = plan
            .via_host_id
            .ok_or_else(|| MobileError::invalid("this host wakes from this device"))?;
        let vault_id = self
            .store
            .require::<labterm_core::model::Host>(via)?
            .vault_id;
        QuietRun::launch(
            RUNTIME.handle().clone(),
            QuietLaunch {
                store: self.store.clone(),
                secrets: self.secrets.clone(),
                job: crate::quiet::QuietJob::Command {
                    command: plan.remote_command()?,
                    vault_id,
                },
                host_ids: vec![via],
                settings: MobileSettings::load(&self.store)?,
                listener,
            },
        )
    }

    /// Wake a saved host from this phone with its stored broadcast address
    /// and port. Returns how many packets went out.
    pub fn wake_saved_host(&self, host_id: String) -> Result<u32> {
        let plan = labterm_client::wol::plan(&self.store, parse_id(&host_id)?)?
            .ok_or_else(|| MobileError::invalid("this host has no MAC address for Wake-on-LAN"))?;
        Ok(RUNTIME.block_on(plan.send_local())? as u32)
    }

    /// Type a snippet into the given live sessions.
    pub fn run_snippet(
        &self,
        id: String,
        sessions: Vec<Arc<SshSession>>,
        vars: HashMap<String, String>,
        paste: bool,
    ) -> Result<SnippetRun> {
        snippets::run(&self.store, parse_id(&id)?, &sessions, &vars, paste)
    }

    // Compliance on the go: access reviews, break-glass, automations.

    pub fn team_access_reviews(&self, team_id: String) -> Result<Vec<AccessReviewCard>> {
        RUNTIME.block_on(self.account.team_access_reviews(team_id))
    }

    pub fn team_access_review(
        &self,
        team_id: String,
        review_id: String,
    ) -> Result<AccessReviewDetailCard> {
        RUNTIME.block_on(self.account.team_access_review(team_id, review_id))
    }

    pub fn team_decide_access_review_item(
        &self,
        team_id: String,
        review_id: String,
        item_id: String,
        decision: String,
        note: Option<String>,
    ) -> Result<AccessReviewItemCard> {
        RUNTIME.block_on(
            self.account
                .team_decide_access_review_item(team_id, review_id, item_id, decision, note),
        )
    }

    pub fn team_complete_access_review(
        &self,
        team_id: String,
        review_id: String,
    ) -> Result<AccessReviewDetailCard> {
        RUNTIME.block_on(self.account.team_complete_access_review(team_id, review_id))
    }

    pub fn team_break_glass(&self, team_id: String) -> Result<Option<BreakGlassCard>> {
        RUNTIME.block_on(self.account.team_break_glass(team_id))
    }

    pub fn team_use_break_glass(
        &self,
        team_id: String,
        secret: String,
        reason: String,
    ) -> Result<BreakGlassCard> {
        RUNTIME.block_on(self.account.team_use_break_glass(team_id, secret, reason))
    }

    pub fn team_end_break_glass(&self, team_id: String) -> Result<BreakGlassCard> {
        RUNTIME.block_on(self.account.team_end_break_glass(team_id))
    }

    pub fn team_automations(&self, team_id: String) -> Result<Vec<AutomationCard>> {
        RUNTIME.block_on(self.account.team_automations(team_id))
    }

    pub fn team_automation_runs(
        &self,
        team_id: String,
        automation_id: String,
    ) -> Result<Vec<AutomationRunCard>> {
        RUNTIME.block_on(self.account.team_automation_runs(team_id, automation_id))
    }

    pub fn team_run_automation_now(
        &self,
        team_id: String,
        automation_id: String,
    ) -> Result<AutomationRunCard> {
        RUNTIME.block_on(self.account.team_run_automation_now(team_id, automation_id))
    }

    pub fn gateways(&self) -> Result<Vec<GatewayCard>> {
        RUNTIME.block_on(self.account.gateways())
    }

    /// Wake-on-LAN: broadcast a magic packet for `mac` (`aa:bb:cc:dd:ee:ff`)
    /// on the local network; `broadcast` overrides 255.255.255.255.
    pub fn wake_host(&self, mac: String, broadcast: Option<String>) -> Result<u32> {
        let target = match broadcast {
            Some(b) => Some(
                b.trim()
                    .parse()
                    .map_err(|_| MobileError::invalid("broadcast must be an IP address"))?,
            ),
            None => None,
        };
        let n = RUNTIME.block_on(labterm_core::wol::wake(&mac, target))?;
        Ok(n as u32)
    }
}

impl LabtermApp {
    /// Decrypted recording body, fetched from the server first when it is
    /// not on this device yet (a teammate's recording).
    fn session_log_body(&self, id: uuid::Uuid) -> Result<Vec<u8>> {
        match self.store.read_log(id) {
            Ok(b) => Ok(b),
            Err(e) => {
                RUNTIME
                    .block_on(self.account.fetch_log(id))
                    .map_err(|_| e)?;
                Ok(self.store.read_log(id)?)
            }
        }
    }

    /// [`Store::resolve_host_in`] for ids that came over the FFI.
    fn resolve_host_in(&self, host_id: &str, vault_id: &str) -> Result<ResolvedHost> {
        Ok(self
            .store
            .resolve_host_to_connect(parse_id(host_id)?, Some(parse_id(vault_id)?))?)
    }

    fn ssh_host(&self, host_id: &str, vault_id: &str) -> Result<(ResolvedHost, SshTarget)> {
        let resolved = self.resolve_host_in(host_id, vault_id)?;
        if resolved.protocol() != "ssh" {
            return Err(MobileError::invalid(format!(
                "{} hosts are not supported here",
                resolved.protocol()
            )));
        }
        let target = ssh_target(&resolved);
        Ok((resolved, target))
    }
}

pub(crate) fn ssh_target(resolved: &ResolvedHost) -> SshTarget {
    SshTarget {
        host: resolved.host.data.address.clone(),
        port: resolved.port(),
        username: resolved.username().unwrap_or_default(),
    }
}

/// The shell [`App::connect_local`] starts when none is given.
fn default_local_shell() -> String {
    if cfg!(target_os = "android") {
        return "/system/bin/sh".into();
    }
    if cfg!(target_os = "ios") {
        return "/bin/sh".into();
    }
    std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/bin/sh".into())
}

fn quick_target(target: &QuickTarget) -> Result<SshTarget> {
    if target.host.trim().is_empty() {
        return Err(MobileError::invalid("host is empty"));
    }
    if target.protocol != "ssh" {
        return Err(MobileError::invalid(format!(
            "{} targets need a saved host",
            target.protocol
        )));
    }
    Ok(SshTarget {
        host: target.host.trim().to_string(),
        port: target.port,
        username: target.username.trim().to_string(),
    })
}

/// Milliseconds before automatic reconnect attempt `attempt` (1-based) of a
/// dropped session: 2, 5, 15, 30 s, then every 60 s until the host is back.
/// The same schedule as the desktop app and Labterm Web.
#[uniffi::export]
pub fn reconnect_delay_ms(attempt: u32) -> u64 {
    labterm_client::reconnect::delay_ms(attempt)
}
