//! Typed view over the opaque sync entities.
//!
//! The wire format (`labterm_proto::entities`) is an encrypted blob per
//! entity. Locally we work with the decrypted payload plus the routing fields
//! that both sides agree on. `Payload` ties each plaintext struct to its kind
//! string so the store can encrypt with the right AAD.

use serde::Serialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use uuid::Uuid;

pub use labterm_proto::entities::payload::*;

/// A plaintext entity payload with a fixed kind.
pub trait Payload: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Kind string (see `labterm_proto::entities::KINDS`).
    const KIND: &'static str;
}

macro_rules! payloads {
    ($($ty:ident => $kind:literal),* $(,)?) => {
        $(impl Payload for $ty { const KIND: &'static str = $kind; })*
    };
}

payloads! {
    Group => "group",
    Host => "host",
    SshConfig => "ssh_config",
    TelnetConfig => "telnet_config",
    WebDavConfig => "webdav_config",
    S3Config => "s3_config",
    SerialConfig => "serial_config",
    Identity => "identity",
    SshKey => "ssh_key",
    SshCertificate => "ssh_certificate",
    KnownHost => "known_host",
    Snippet => "snippet",
    SnippetPackage => "snippet_package",
    HostSnippet => "host_snippet",
    PfRule => "pf_rule",
    Proxy => "proxy",
    HostChain => "host_chain",
    Tag => "tag",
    TagHost => "tag_host",
    PortKnocking => "port_knocking",
    CloudImport => "cloud_import",
    Workspace => "workspace",
    LogBookmark => "log_bookmark",
    ColorScheme => "color_scheme",
    OidcProvider => "oidc_provider",
    Transport => "transport",
    HostOverlay => "host_overlay",
    VaultPin => "vault_pin",
    AiKey => "ai_key",
    Cluster => "cluster",
    Project => "project",
    WebLinkItem => "web_link",
    Secret => "secret",
    LabdexSource => "labdex",
}

/// Decrypted entity as handed to the UI.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Entity<T> {
    /// Id.
    pub id: Uuid,
    /// Vault.
    pub vault_id: Uuid,
    /// Server version (0 while never pushed).
    pub version: i64,
    /// Last modification.
    #[serde(with = "labterm_proto::timestamp::serde")]
    pub updated_at: OffsetDateTime,
    /// Has local changes not yet pushed.
    pub dirty: bool,
    /// Payload.
    pub data: T,
}

/// Kind-agnostic entity for generic listing (payload as JSON).
pub type AnyEntity = Entity<serde_json::Value>;

/// Sync state of a local record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// In sync with the server (or local-only vault).
    Synced,
    /// Modified locally.
    Dirty,
    /// Deleted locally, tombstone not yet pushed.
    PendingDelete,
}

/// Everything needed to open a connection to a host, with group inheritance
/// and identity resolved. Built by [`crate::store::Store::resolve_host`].
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ResolvedHost {
    /// Host entity.
    pub host: Entity<Host>,
    /// Effective SSH config (host → group chain → default).
    pub ssh: SshConfig,
    /// Identity referenced by the SSH config, if any.
    pub identity: Option<Entity<Identity>>,
    /// Key referenced by the identity.
    pub key: Option<Entity<SshKey>>,
    /// Certificate referenced by the identity.
    pub certificate: Option<Entity<SshCertificate>>,
    /// Handle of the account's SSH ID when the identity logs in with it
    /// (used as the username when the identity has none).
    #[serde(default)]
    pub ssh_id_handle: Option<String>,
    /// Proxy, if any.
    pub proxy: Option<Entity<Proxy>>,
    /// Gateway (API bridge) to tunnel through, if any.
    #[serde(default)]
    pub gateway_id: Option<Uuid>,
    /// Overlay network (NetBird, ...) to dial through, if any; only from
    /// the host's own vault.
    #[serde(default)]
    pub transport: Option<Entity<Transport>>,
    /// Jump hosts in order (each already resolved one level).
    pub chain: Vec<Entity<Host>>,
    /// Web UIs with those of the host's tags and groups merged in (see
    /// `Host::web_links`); hidden ones are already dropped.
    #[serde(default)]
    pub web_links: Vec<WebLink>,
    /// Telnet config when the host is a telnet target.
    pub telnet: Option<TelnetConfig>,
    /// The host's serial console, when it has one.
    #[serde(default)]
    pub serial: Option<SerialConfig>,
    /// WebDAV share on this host, with its own identity (never inherited).
    #[serde(default)]
    pub webdav: Option<WebDavConfig>,
    /// Identity referenced by the WebDAV config.
    #[serde(default)]
    pub webdav_identity: Option<Entity<Identity>>,
    /// S3 bucket on this endpoint, with its own identity (never inherited).
    #[serde(default)]
    pub s3: Option<S3Config>,
    /// Identity referenced by the S3 config (access key + secret).
    #[serde(default)]
    pub s3_identity: Option<Entity<Identity>>,
    /// Group labels from root to the host's group.
    pub group_path: Vec<String>,
    /// Tag labels.
    pub tags: Vec<String>,
    /// Vault the credentials (identity, key, certificate, OpenID key) come
    /// from when it is not the host's: the member's personal or local vault
    /// through a [`HostOverlay`]. `None` = the host's vault.
    #[serde(default)]
    pub credential_vault_id: Option<Uuid>,
    /// The [`HostOverlay`] whose credentials are used.
    #[serde(default)]
    pub overlay_id: Option<Uuid>,
    /// A host overlay that would apply but is paused because the team changed
    /// the host's address or port since it was made. The UI asks before
    /// using it again.
    #[serde(default)]
    pub paused_overlay_id: Option<Uuid>,
    /// Connected with the admin credential ("Connect as admin").
    #[serde(default)]
    pub admin: bool,
}

impl ResolvedHost {
    /// Whether a credential the user types while connecting may be saved on
    /// [`Self::identity`] or a new identity in the host's vault. Not when a
    /// personal overlay is in use: that would copy a personal secret into
    /// the team vault (or into the team identity).
    pub fn may_remember_in_host_vault(&self) -> bool {
        self.overlay_id.is_none()
    }

    /// The identity a typed credential may be remembered on: the overlay's
    /// own identity when an overlay is in use, else the host's identity.
    pub fn rememberable_identity(&self) -> Option<Uuid> {
        self.identity
            .as_ref()
            .map(|i| i.id)
            .filter(|id| !id.is_nil())
    }

    /// Vault the credentials come from (see [`Self::credential_vault_id`]).
    pub fn credential_vault(&self) -> Uuid {
        self.credential_vault_id.unwrap_or(self.host.vault_id)
    }

    /// `ssh` | `telnet` | `rdp` | `serial` | `webdav` | `s3`, from which
    /// config the host carries.
    pub fn protocol(&self) -> &'static str {
        if self.host.data.ssh_config_id.is_some() {
            "ssh"
        } else if self.host.data.is_bare() {
            "none"
        } else if self.telnet.is_some() {
            "telnet"
        } else if self.host.data.rdp.is_some() {
            "rdp"
        } else if self.webdav.is_some() {
            "webdav"
        } else if self.s3.is_some() {
            "s3"
        } else if self.serial.is_some() && self.host.data.web.is_none() {
            "serial"
        } else {
            "ssh"
        }
    }

    /// Effective SSH port.
    pub fn port(&self) -> u16 {
        self.ssh.port.unwrap_or(22)
    }

    /// Configured username: `identity.username`, else the SSH ID handle.
    /// `None` when neither is set — the caller asks the user instead of
    /// guessing a login.
    pub fn username(&self) -> Option<String> {
        self.identity
            .as_ref()
            .map(|i| i.data.username.clone())
            .filter(|u| !u.is_empty())
            .or_else(|| self.ssh_id_handle.clone())
    }
}
