//! Records crossing the FFI. Ids are UUID strings, timestamps are Unix
//! milliseconds. No DTO here carries a password, passphrase or private key:
//! those stay in the encrypted store and only travel in the explicit drafts
//! the UI submits.

use labterm_client::{hosts, keychain};
use labterm_core::store::{LocalVault, LocalVaultKind};
use labterm_proto::vault::VaultRole;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{MobileError, Result};
use crate::sshid::SshIdKeyKind;

pub(crate) fn parse_id(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s.trim()).map_err(MobileError::from)
}

pub(crate) fn parse_opt_id(s: &Option<String>) -> Result<Option<Uuid>> {
    match s.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => Ok(Some(parse_id(v)?)),
    }
}

pub(crate) fn parse_ids(ids: &[String]) -> Result<Vec<Uuid>> {
    ids.iter().map(|s| parse_id(s)).collect()
}

pub(crate) fn millis(t: OffsetDateTime) -> i64 {
    labterm_proto::timestamp::unix_millis(t)
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum VaultKind {
    Local,
    Personal,
    Team,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum VaultAccess {
    View,
    Edit,
    Manage,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultInfo {
    pub id: String,
    pub kind: VaultKind,
    pub name: String,
    pub team_id: Option<String>,
    pub access: VaultAccess,
    pub locked: bool,
    /// The team's first vault: can be renamed but not deleted.
    #[uniffi(default = false)]
    pub is_default: bool,
    /// Tile colour (`#rrggbb`) set by a manager (or on this device for the local vault).
    #[uniffi(default = None)]
    pub color: Option<String>,
    /// Built-in icon id or `custom:data:` image.
    #[uniffi(default = None)]
    pub icon: Option<String>,
}

impl From<LocalVault> for VaultInfo {
    fn from(v: LocalVault) -> Self {
        Self {
            id: v.id.to_string(),
            kind: match v.kind {
                LocalVaultKind::Local => VaultKind::Local,
                LocalVaultKind::Personal => VaultKind::Personal,
                LocalVaultKind::Team => VaultKind::Team,
            },
            name: v.name,
            team_id: v.team_id.map(|t| t.to_string()),
            access: match v.role {
                VaultRole::Viewer => VaultAccess::View,
                VaultRole::Editor => VaultAccess::Edit,
                VaultRole::Manager => VaultAccess::Manage,
            },
            locked: !v.unlocked,
            is_default: v.is_default,
            color: v.color,
            icon: v.icon,
        }
    }
}

/// One row of the hosts list. Effective values already include group
/// inheritance.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub address: String,
    /// How many other addresses the host has (shown as "+N").
    #[uniffi(default = 0)]
    pub extra_address_count: u32,
    pub group_id: Option<String>,
    pub group_path: Vec<String>,
    /// `ssh` | `telnet` | `webdav` | `s3` | `serial` (the primary protocol; `webdav` /
    /// `s3` only when the host has no SSH or Telnet section).
    pub protocol: String,
    /// The SSH section opens over Mosh by default.
    pub use_mosh: bool,
    pub username: String,
    /// Port of the primary protocol.
    pub port: u16,
    /// Set when the host also has a Telnet section.
    pub telnet_port: Option<u16>,
    /// Set when the host has a WebDAV section.
    pub webdav_url: Option<String>,
    /// `host[:port]/bucket/prefix/`, set when the host has an S3 section.
    pub s3_url: Option<String>,
    pub tags: Vec<String>,
    pub os_name: Option<String>,
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`) for the icon tile.
    #[uniffi(default = None)]
    pub color: Option<String>,
    pub notes: String,
    /// Exposed to the system file picker (SAF) when the Files integration
    /// is on.
    pub files_provider: bool,
    pub updated_at: i64,
    pub last_connected: Option<i64>,
    /// VPN network the host is reached through (own or inherited), for the
    /// badge on host rows.
    pub vpn: Option<HostVpnItem>,
    /// How the host connects (auth, overlay, route, host key), for badges.
    pub badges: HostBadgesItem,
    /// Web UIs the host's menus offer, own and inherited.
    pub web_links: Vec<crate::web::WebLinkItem>,
    /// The SSH host the web links go through (the Web section's), by label.
    pub web_via: Option<String>,
    /// The host has a Docker section: offer its Docker dashboard.
    #[uniffi(default = false)]
    pub docker: bool,
    /// The host's serial console, when it has one.
    #[uniffi(default = None)]
    pub console: Option<SerialDraft>,
    /// `9600 8N1`, when the host has a console.
    #[uniffi(default = None)]
    pub console_summary: Option<String>,
    pub dirty: bool,
}

/// A host's serial console: line settings plus the cable by USB ids. The
/// device path never syncs; each device finds the cable from these ids.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct SerialDraft {
    pub line: crate::serial::SerialLine,
    /// USB vendor id of the cable; `None` = ask for the adapter on open.
    pub usb_vendor_id: Option<u16>,
    pub usb_product_id: Option<u16>,
    /// Tells two cables of the same model apart, when the cable has one.
    pub usb_serial_number: Option<String>,
    /// Cable name for display.
    pub port_label: Option<String>,
}

impl From<hosts::SerialForm> for SerialDraft {
    fn from(f: hosts::SerialForm) -> Self {
        Self {
            line: crate::serial::SerialLine {
                baud_rate: f.line.baud_rate,
                data_bits: f.line.data_bits,
                stop_bits: f.line.stop_bits,
                parity: f.line.parity,
                flow_control: f.line.flow_control,
                charset: f.line.charset,
            },
            usb_vendor_id: f.usb_vendor_id,
            usb_product_id: f.usb_product_id,
            usb_serial_number: f.usb_serial_number,
            port_label: f.port_label,
        }
    }
}

impl From<SerialDraft> for hosts::SerialForm {
    fn from(d: SerialDraft) -> Self {
        Self {
            line: hosts::SerialLine {
                baud_rate: d.line.baud_rate,
                data_bits: d.line.data_bits,
                stop_bits: d.line.stop_bits,
                parity: d.line.parity,
                flow_control: d.line.flow_control,
                charset: d.line.charset,
            },
            usb_vendor_id: d.usb_vendor_id,
            usb_product_id: d.usb_product_id,
            usb_serial_number: d.usb_serial_number,
            port_label: d.port_label,
        }
    }
}

/// See `labterm_client::hosts::HostBadges`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostBadgesItem {
    /// `opkssh` | `ssh_id` | `certificate` | `key` | `password`; `None` =
    /// nothing stored.
    pub auth: Option<String>,
    pub overlay: bool,
    pub overlay_paused: bool,
    pub jump: bool,
    pub gateway: bool,
    pub proxy: bool,
    /// SSH hosts only; `Some(false)` = the first connect confirms the key.
    pub host_key_trusted: Option<bool>,
    /// An admin credential is set: offer "Connect as admin".
    pub admin_login: bool,
    /// Where the login comes from (SSH hosts).
    pub credential: Option<HostCredentialItem>,
    /// A team member credential you have not linked yet.
    pub credential_unlinked: bool,
}

/// See `labterm_client::hosts::HostCredential`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostCredentialItem {
    /// `None` for a login typed on the host itself.
    pub label: Option<String>,
    pub vault_id: String,
    pub vault_name: String,
    /// `personal` | `local` | `team`
    pub vault_kind: String,
    /// The team's member credential this fills in (or waits for).
    pub member_label: Option<String>,
}

impl From<hosts::HostCredential> for HostCredentialItem {
    fn from(c: hosts::HostCredential) -> Self {
        Self {
            label: c.label,
            vault_id: c.vault_id.to_string(),
            vault_name: c.vault_name,
            vault_kind: c.vault_kind,
            member_label: c.member_label,
        }
    }
}

impl From<hosts::HostBadges> for HostBadgesItem {
    fn from(b: hosts::HostBadges) -> Self {
        Self {
            credential: b.credential.map(Into::into),
            credential_unlinked: b.credential_unlinked,
            auth: b.auth,
            overlay: b.overlay,
            overlay_paused: b.overlay_paused,
            jump: b.jump,
            gateway: b.gateway,
            proxy: b.proxy,
            host_key_trusted: b.host_key_trusted,
            admin_login: b.admin_login,
        }
    }
}

/// VPN network on a host row. `provider` is `Transport::provider`
/// (`netbird`, later `tailscale`); the client names it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostVpnItem {
    pub id: String,
    pub label: String,
    pub provider: String,
    /// Set by a group or tag, not by the host itself.
    pub inherited: bool,
}

impl From<hosts::HostCard> for HostItem {
    fn from(c: hosts::HostCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            label: c.label,
            address: c.address,
            extra_address_count: u32::try_from(c.extra_addresses.len()).unwrap_or(u32::MAX),
            group_id: c.group_id.map(|g| g.to_string()),
            group_path: c.group_path,
            protocol: c.protocol,
            telnet_port: c.telnet_port,
            webdav_url: c.webdav_url,
            s3_url: c.s3_url,
            use_mosh: c.use_mosh,
            username: c.username,
            port: c.port,
            tags: c.tags,
            os_name: c.os_name,
            icon: c.icon,
            color: c.color,
            notes: c.notes,
            files_provider: c.files_provider,
            updated_at: millis(c.updated_at),
            last_connected: c.last_connected.map(millis),
            vpn: c.vpn.map(|v| HostVpnItem {
                id: v.id.to_string(),
                label: v.label,
                provider: v.provider,
                inherited: v.inherited,
            }),
            badges: c.badges.into(),
            web_links: c.web_links.into_iter().map(Into::into).collect(),
            web_via: c.web_via,
            docker: c.docker,
            console: c.console.map(Into::into),
            console_summary: c.console_summary,
            dirty: c.dirty,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

/// What the host editor edits. `None` for optional fields means "inherit /
/// unset". Fields the mobile editor does not expose (proxy, jump chain,
/// colour scheme…) are preserved on save.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub label: String,
    pub address: String,
    pub group_id: Option<String>,
    pub port: Option<u16>,
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    pub password: Option<String>,
    /// TOTP secret (`otpauth://` URI or base32) typed into one-time-code
    /// prompts; `None` keeps the stored one, `Some("")` clears it.
    pub totp_secret: Option<String>,
    pub ssh_key_id: Option<String>,
    /// Use an existing identity instead of the inline username/password/key.
    pub identity_id: Option<String>,
    /// Admin credential for "Connect as admin" (an identity marked admin).
    pub admin_identity_id: Option<String>,
    /// Inline credentials log in with the account's SSH ID passkeys.
    pub ssh_id: bool,
    /// Passkey type to try first when `ssh_id` is set.
    pub ssh_id_key_type: Option<SshIdKeyKind>,
    /// Open terminals over Mosh (UDP) by default; SSH bootstraps the server.
    pub use_mosh: bool,
    /// Custom `mosh-server` command line; `None` = the built-in default.
    pub mosh_server_command: Option<String>,
    pub tag_ids: Vec<String>,
    pub notes: String,
    pub os_name: Option<String>,
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`); `None` keeps the icon colour.
    #[uniffi(default = None)]
    pub color: Option<String>,
    /// `auto` | `prefer4` | `prefer6` | `4` | `6`.
    pub ip_version: String,
    /// The host's other addresses (IPv4, IPv6 or names, at most 8).
    #[uniffi(default = [])]
    pub extra_addresses: Vec<String>,
    pub agent_forwarding: bool,
    /// Trusted X11 forwarding; kept in sync for desktop, mobile has no local
    /// X server and skips the request.
    pub forward_x11: bool,
    /// Snippet typed into the shell right after connecting.
    pub startup_snippet_id: Option<String>,
    pub env_variables: Vec<EnvVar>,
    pub keep_alive_interval: Option<u32>,
    pub timeout: Option<u32>,
    /// Jump-host chain to go through; `None` connects directly.
    pub host_chain_id: Option<String>,
    /// SOCKS / HTTP proxy; `None` connects directly.
    pub proxy_id: Option<String>,
    /// Team gateway (API bridge) to reach a host behind NAT; `None` dials directly.
    pub gateway_id: Option<String>,
    /// VPN network the host is reached through (`None` = direct or as its
    /// group says).
    pub transport_id: Option<String>,
    /// MAC address for Wake-on-LAN, `aa:bb:cc:dd:ee:ff`.
    pub mac_address: Option<String>,
    /// Wake-on-LAN broadcast address; `None` = 255.255.255.255.
    pub wol_broadcast: Option<String>,
    /// Wake-on-LAN UDP port; `None` = 9 and 7.
    pub wol_port: Option<u16>,
    /// Host to send the Wake-on-LAN packet from over SSH; `None` = this phone.
    pub wol_via_host_id: Option<String>,
    /// Wake before connecting, then retry until the host answers.
    pub wake_before_connect: bool,
    /// Terminal colour scheme id; `None` follows the app setting.
    pub color_scheme: Option<String>,
    /// Terminal charset; `None` = UTF-8.
    pub charset: Option<String>,
    /// `ctrl-h` makes Backspace send ^H instead of DEL (Termius "Delete sends Ctrl-H").
    pub backspace: Option<String>,
    /// Set by the core when the stored inline identity has a password.
    pub has_password: bool,
    /// Set by the core when the stored inline identity has a TOTP secret.
    pub has_totp: bool,
    /// The host has an SSH section (the SSH fields above belong to it). A
    /// host needs this, `telnet` or `webdav`.
    pub ssh: bool,
    /// Telnet section; `None` = not reachable over Telnet.
    pub telnet: Option<TelnetDraft>,
    /// WebDAV section; `None` = no share on this host.
    pub webdav: Option<WebDavDraft>,
    /// S3 section; `None` = no bucket on this host.
    pub s3: Option<S3Draft>,
    /// Serial console; `None` = none. Clients without a console editor
    /// (iOS) pass the loaded value back unchanged.
    #[uniffi(default = None)]
    pub serial: Option<SerialDraft>,
    /// Web section; `None` = the web links (if any) go the SSH way. Alone it
    /// makes a web-only host.
    pub web: Option<WebDraft>,
    /// Docker section (read-only dashboard over SSH); `None` = none.
    #[uniffi(default = None)]
    pub docker: Option<DockerDraft>,
    /// RDP section (remote desktop); `None` = none. The viewer is desktop
    /// only for now; phones edit the section.
    #[uniffi(default = None)]
    pub rdp: Option<RdpDraft>,
    /// Expose the SFTP / WebDAV / S3 share to the system file picker (SAF).
    pub files_provider: bool,
    /// Shell integration override: `None` follows the app setting,
    /// `Some(false)` never types the hooks into this host.
    pub shell_integration: Option<bool>,
}

/// WebDAV section of the host editor. Credentials are the share's own,
/// never inherited from the SSH identity.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct WebDavDraft {
    /// TCP port; `None` = 443 (80 with `http`).
    pub port: Option<u16>,
    /// Collection path below the host's address (`/remote.php/dav/files/alice/`); empty = `/`.
    pub path: String,
    /// Plain HTTP instead of HTTPS.
    pub http: bool,
    /// TLS: name sent as SNI and checked against the certificate when it
    /// differs from the address (reverse proxy reached by IP, name not in DNS).
    pub tls_server_name: Option<String>,
    /// TLS: PEM bundle of a private CA to trust instead of the system roots.
    pub ca_certificate: Option<String>,
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    pub password: Option<String>,
    pub identity_id: Option<String>,
    /// SHA-256 of the server certificate to trust instead of the system
    /// roots (`AA:BB:…` or bare hex); `None` = system roots.
    pub certificate_fingerprint: Option<String>,
    /// Set by the core when the stored inline identity has a password.
    pub has_password: bool,
    /// `password` (Basic / Digest, negotiated) or `token` (Bearer).
    pub auth: String,
    /// `None` keeps the stored token when editing; `Some("")` clears it.
    pub bearer_token: Option<String>,
    /// Set by the core when the stored inline identity has a token.
    pub has_bearer_token: bool,
    /// PEM client certificate chain for servers requiring mTLS; `None`
    /// keeps the stored pair, `Some("")` clears it.
    pub client_certificate: Option<String>,
    /// PEM private key for `client_certificate`; `None` keeps the stored one.
    pub client_key: Option<String>,
    /// Set by the core: SHA-256 of the stored client certificate.
    pub client_certificate_fingerprint: Option<String>,
}

impl From<hosts::WebDavForm> for WebDavDraft {
    fn from(w: hosts::WebDavForm) -> Self {
        Self {
            port: w.port,
            path: w.path,
            http: w.http,
            tls_server_name: w.tls_server_name,
            ca_certificate: w.ca_certificate,
            username: w.username,
            password: None,
            identity_id: w.identity_id.map(|i| i.to_string()),
            certificate_fingerprint: w.certificate_fingerprint,
            has_password: w.has_password,
            auth: w.auth,
            bearer_token: None,
            has_bearer_token: w.has_bearer_token,
            client_certificate: None,
            client_key: None,
            client_certificate_fingerprint: w.client_certificate_fingerprint,
        }
    }
}

/// Web section of the host editor: how the host's web links are reached.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct WebDraft {
    /// VPN network id, for a host without an SSH section to name one.
    pub transport_id: Option<String>,
    /// SSH host that connects on to this host's address.
    pub via_host_id: Option<String>,
}

/// RDP section of the host editor. The login is the section's own; the
/// Windows domain is stored on that login.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct RdpDraft {
    /// `None` = 3389.
    pub port: Option<u16>,
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    pub password: Option<String>,
    pub domain: Option<String>,
    /// Use an existing login instead of the inline one.
    pub identity_id: Option<String>,
    /// Set by the core when the stored inline login has a password.
    pub has_password: bool,
    /// VPN network id, for a host without an SSH section to name one.
    pub transport_id: Option<String>,
    /// SSH host that connects on to this host's address.
    pub via_host_id: Option<String>,
    /// Through this host's own SSH section, to `localhost`.
    pub via_ssh: bool,
    /// `""` (server picks), `nla` or `tls`.
    pub security: String,
    /// Fixed desktop size; both `None` = follow the window.
    pub width: Option<u16>,
    pub height: Option<u16>,
    /// Trusted server keys (`sha256/<base64>`).
    pub cert_pins: Vec<String>,
}

impl From<hosts::RdpForm> for RdpDraft {
    fn from(r: hosts::RdpForm) -> Self {
        RdpDraft {
            port: r.port,
            username: r.username,
            password: None,
            domain: r.domain,
            identity_id: r.identity_id.map(|u| u.to_string()),
            has_password: r.has_password,
            transport_id: r.transport_id.map(|u| u.to_string()),
            via_host_id: r.via_host_id.map(|u| u.to_string()),
            via_ssh: r.via_ssh,
            security: r.security,
            width: r.width,
            height: r.height,
            cert_pins: r.cert_pins,
        }
    }
}

/// Docker section of the host editor.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct DockerDraft {
    /// `api` (Engine API over the SSH connection to the socket) or `cli`.
    pub source: String,
    /// Socket path; `None` = `/var/run/docker.sock`.
    pub socket: Option<String>,
    /// Run the CLI with `sudo -n`.
    pub sudo: bool,
    /// Only this Compose project.
    pub project: Option<String>,
}

impl From<labterm_core::model::HostDocker> for DockerDraft {
    fn from(d: labterm_core::model::HostDocker) -> Self {
        DockerDraft {
            source: if d.source.is_empty() {
                labterm_core::model::DOCKER_SOURCE_API.into()
            } else {
                d.source
            },
            socket: d.socket,
            sudo: d.sudo,
            project: d.project,
        }
    }
}

impl From<DockerDraft> for labterm_core::model::HostDocker {
    fn from(d: DockerDraft) -> Self {
        labterm_core::model::HostDocker {
            source: d.source,
            socket: d.socket,
            sudo: d.sudo,
            project: d.project,
        }
    }
}

/// S3 section of the host editor. The host's address is the endpoint host;
/// credentials are the bucket's own access key and secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct S3Draft {
    /// Bucket name.
    pub bucket: String,
    /// Signing region; empty = `us-east-1` (`auto` for Cloudflare R2).
    pub region: String,
    /// TCP port; `None` = 443 (80 with `http`).
    pub port: Option<u16>,
    /// Path below the host where the S3 API is mounted; empty = `/`.
    pub path: String,
    /// Key prefix the share's root maps to; empty = the bucket root.
    pub prefix: String,
    /// Plain HTTP instead of HTTPS.
    pub http: bool,
    /// `bucket.host` addressing (AWS default) instead of `host/bucket`
    /// (MinIO, RustFS, most self-hosted servers).
    pub virtual_host: bool,
    /// TLS: name sent as SNI and checked against the certificate when it
    /// differs from the address.
    pub tls_server_name: Option<String>,
    /// TLS: PEM bundle of a private CA to trust instead of the system roots.
    pub ca_certificate: Option<String>,
    /// Access key ID.
    pub access_key: String,
    /// Secret access key; `None` keeps the stored one when editing,
    /// `Some("")` clears it.
    pub secret_key: Option<String>,
    pub identity_id: Option<String>,
    /// SHA-256 of the server certificate to trust instead of the system
    /// roots; `None` = system roots.
    pub certificate_fingerprint: Option<String>,
    /// Set by the core when the stored identity has a secret key.
    pub has_secret_key: bool,
}

impl From<hosts::S3Form> for S3Draft {
    fn from(s: hosts::S3Form) -> Self {
        Self {
            bucket: s.bucket,
            region: s.region,
            port: s.port,
            path: s.path,
            prefix: s.prefix,
            http: s.http,
            virtual_host: s.virtual_host,
            tls_server_name: s.tls_server_name,
            ca_certificate: s.ca_certificate,
            access_key: s.access_key,
            secret_key: None,
            identity_id: s.identity_id.map(|i| i.to_string()),
            certificate_fingerprint: s.certificate_fingerprint,
            has_secret_key: s.has_secret_key,
        }
    }
}

/// Telnet section of the host editor.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct TelnetDraft {
    /// `None` = 23.
    pub port: Option<u16>,
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    pub password: Option<String>,
    pub identity_id: Option<String>,
    /// Set by the core when the stored inline identity has a password.
    pub has_password: bool,
}

impl From<hosts::TelnetForm> for TelnetDraft {
    fn from(t: hosts::TelnetForm) -> Self {
        Self {
            port: t.port,
            username: t.username,
            password: None,
            identity_id: t.identity_id.map(|i| i.to_string()),
            has_password: t.has_password,
        }
    }
}

impl HostDraft {
    /// Empty draft for a new host in `vault_id`.
    pub fn blank(vault_id: Uuid, group_id: Option<Uuid>) -> Self {
        Self {
            id: None,
            vault_id: vault_id.to_string(),
            label: String::new(),
            address: String::new(),
            group_id: group_id.map(|g| g.to_string()),
            port: None,
            username: String::new(),
            password: None,
            ssh_key_id: None,
            identity_id: None,
            admin_identity_id: None,
            ssh_id: false,
            ssh_id_key_type: None,
            use_mosh: false,
            mosh_server_command: None,
            tag_ids: Vec::new(),
            notes: String::new(),
            os_name: None,
            icon: None,
            color: None,
            ip_version: "auto".into(),
            extra_addresses: Vec::new(),
            agent_forwarding: false,
            forward_x11: false,
            startup_snippet_id: None,
            env_variables: Vec::new(),
            keep_alive_interval: None,
            host_chain_id: None,
            proxy_id: None,
            gateway_id: None,
            transport_id: None,
            mac_address: None,
            wol_broadcast: None,
            wol_port: None,
            wol_via_host_id: None,
            wake_before_connect: false,
            color_scheme: None,
            charset: None,
            backspace: None,
            timeout: None,
            has_password: false,
            has_totp: false,
            ssh: true,
            telnet: None,
            webdav: None,
            s3: None,
            serial: None,
            web: None,
            docker: None,
            rdp: None,
            files_provider: false,
            shell_integration: None,
            totp_secret: None,
        }
    }
}

impl From<hosts::HostForm> for HostDraft {
    fn from(f: hosts::HostForm) -> Self {
        Self {
            id: f.id.map(|i| i.to_string()),
            vault_id: f.vault_id.to_string(),
            label: f.label,
            address: f.address,
            group_id: f.group_id.map(|g| g.to_string()),
            port: f.port,
            username: f.username,
            password: None,
            totp_secret: None,
            ssh_key_id: f.ssh_key_id.map(|k| k.to_string()),
            identity_id: f.identity_id.map(|i| i.to_string()),
            admin_identity_id: f.admin_identity_id.map(|i| i.to_string()),
            ssh_id: f.ssh_id,
            ssh_id_key_type: f.ssh_id_key_type.map(Into::into),
            use_mosh: f.use_mosh,
            mosh_server_command: f.mosh_server_command,
            tag_ids: f.tag_ids.iter().map(ToString::to_string).collect(),
            notes: f.notes,
            os_name: f.os_name,
            icon: f.icon,
            color: f.color,
            ip_version: f.ip_version,
            extra_addresses: f.extra_addresses,
            agent_forwarding: f.agent_forwarding,
            forward_x11: f.forward_x11,
            startup_snippet_id: f.startup_snippet_id.map(|s| s.to_string()),
            env_variables: f
                .env_variables
                .into_iter()
                .map(|(name, value)| EnvVar { name, value })
                .collect(),
            keep_alive_interval: f.keep_alive_interval,
            timeout: f.timeout,
            host_chain_id: f.host_chain_id.map(|i| i.to_string()),
            proxy_id: f.proxy_id.map(|i| i.to_string()),
            gateway_id: f.gateway_id.map(|i| i.to_string()),
            transport_id: f.transport_id.map(|i| i.to_string()),
            mac_address: f.mac_address,
            wol_broadcast: f.wol.as_ref().and_then(|w| w.broadcast.clone()),
            wol_port: f.wol.as_ref().and_then(|w| w.port),
            wol_via_host_id: f
                .wol
                .as_ref()
                .and_then(|w| w.via_host_id)
                .map(|i| i.to_string()),
            wake_before_connect: f.wol.as_ref().is_some_and(|w| w.before_connect),
            color_scheme: f.color_scheme,
            charset: f.charset,
            backspace: f.backspace,
            has_password: f.has_password,
            has_totp: f.has_totp,
            ssh: f.ssh,
            telnet: f.telnet.map(Into::into),
            webdav: f.webdav.map(Into::into),
            s3: f.s3.map(Into::into),
            serial: f.serial.map(Into::into),
            web: f.web.map(|w| WebDraft {
                transport_id: w.transport_id.map(|u| u.to_string()),
                via_host_id: w.via_host_id.map(|u| u.to_string()),
            }),
            docker: f.docker.map(Into::into),
            rdp: f.rdp.map(Into::into),
            files_provider: f.files_provider,
            shell_integration: f.shell_integration,
        }
    }
}

impl HostDraft {
    /// Overlay this draft on `base` (the stored form for edits, a fresh SSH
    /// form for new hosts) so untouched sections survive the round trip.
    pub(crate) fn apply(self, mut base: hosts::HostForm) -> Result<hosts::HostForm> {
        base.id = parse_opt_id(&self.id)?;
        base.vault_id = parse_id(&self.vault_id)?;
        base.label = self.label;
        base.address = self.address;
        base.group_id = parse_opt_id(&self.group_id)?;
        // No section at all is allowed: the host gets SSH or another one later.
        base.ssh = self.ssh;
        base.port = self.port;
        base.username = self.username;
        base.password = self.password;
        base.totp_secret = self.totp_secret;
        base.ssh_key_id = parse_opt_id(&self.ssh_key_id)?;
        base.identity_id = parse_opt_id(&self.identity_id)?;
        base.admin_identity_id = parse_opt_id(&self.admin_identity_id)?;
        base.ssh_id = self.ssh_id;
        base.ssh_id_key_type = self.ssh_id_key_type.map(Into::into);
        base.use_mosh = self.use_mosh;
        base.mosh_server_command = self
            .mosh_server_command
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        base.tag_ids = parse_ids(&self.tag_ids)?;
        base.notes = self.notes;
        base.os_name = self.os_name;
        base.icon = self.icon;
        base.color = self.color;
        base.ip_version = self.ip_version;
        base.extra_addresses = self.extra_addresses;
        base.agent_forwarding = self.agent_forwarding;
        base.forward_x11 = self.forward_x11;
        base.startup_snippet_id = parse_opt_id(&self.startup_snippet_id)?;
        base.env_variables = self
            .env_variables
            .into_iter()
            .map(|e| (e.name, e.value))
            .collect();
        base.keep_alive_interval = self.keep_alive_interval;
        base.timeout = self.timeout;
        base.host_chain_id = parse_opt_id(&self.host_chain_id)?;
        base.proxy_id = parse_opt_id(&self.proxy_id)?;
        base.gateway_id = parse_opt_id(&self.gateway_id)?;
        base.transport_id = parse_opt_id(&self.transport_id.filter(|t| !t.is_empty()))?;
        base.mac_address = self
            .mac_address
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());
        base.wol = Some(hosts::WolForm {
            broadcast: self.wol_broadcast.filter(|b| !b.trim().is_empty()),
            port: self.wol_port,
            via_host_id: parse_opt_id(&self.wol_via_host_id.filter(|v| !v.is_empty()))?,
            before_connect: self.wake_before_connect,
        });
        base.color_scheme = self.color_scheme;
        base.charset = self.charset;
        base.backspace = self.backspace;
        base.files_provider = self.files_provider;
        base.shell_integration = self.shell_integration;
        base.telnet = match self.telnet {
            None => None,
            Some(t) => {
                let stored = base.telnet.take().unwrap_or_default();
                Some(hosts::TelnetForm {
                    port: t.port,
                    username: t.username,
                    password: t.password,
                    identity_id: parse_opt_id(&t.identity_id)?,
                    color_scheme: stored.color_scheme,
                    has_password: stored.has_password,
                })
            }
        };
        base.webdav = match self.webdav {
            None => None,
            Some(w) => {
                let stored = base.webdav.take().unwrap_or_default();
                Some(hosts::WebDavForm {
                    port: w.port,
                    path: w.path.trim().to_string(),
                    http: w.http,
                    tls_server_name: w
                        .tls_server_name
                        .map(|n| n.trim().to_string())
                        .filter(|n| !n.is_empty()),
                    ca_certificate: w
                        .ca_certificate
                        .map(|c| c.trim().to_string())
                        .filter(|c| !c.is_empty()),
                    username: w.username.trim().to_string(),
                    password: w.password,
                    identity_id: parse_opt_id(&w.identity_id)?,
                    certificate_fingerprint: w
                        .certificate_fingerprint
                        .map(|f| f.trim().to_string())
                        .filter(|f| !f.is_empty()),
                    has_password: stored.has_password,
                    auth: w.auth,
                    bearer_token: w.bearer_token,
                    has_bearer_token: stored.has_bearer_token,
                    client_certificate: w.client_certificate,
                    client_key: w.client_key,
                    client_certificate_fingerprint: stored.client_certificate_fingerprint,
                })
            }
        };
        base.serial = self.serial.map(Into::into);
        base.web = match self.web {
            None => None,
            Some(w) => Some(hosts::WebForm {
                transport_id: parse_opt_id(&w.transport_id.filter(|t| !t.is_empty()))?,
                via_host_id: parse_opt_id(&w.via_host_id.filter(|t| !t.is_empty()))?,
            }),
        };
        base.docker = self.docker.map(Into::into);
        base.rdp = match self.rdp {
            None => None,
            Some(r) => {
                let stored = base.rdp.take().unwrap_or_default();
                Some(hosts::RdpForm {
                    port: r.port,
                    username: r.username.trim().to_string(),
                    password: r.password,
                    domain: r.domain.map(|d| d.trim().to_string()),
                    identity_id: parse_opt_id(&r.identity_id.filter(|t| !t.is_empty()))?,
                    has_password: stored.has_password,
                    transport_id: parse_opt_id(&r.transport_id.filter(|t| !t.is_empty()))?,
                    via_host_id: parse_opt_id(&r.via_host_id.filter(|t| !t.is_empty()))?,
                    via_ssh: r.via_ssh,
                    security: r.security,
                    width: r.width,
                    height: r.height,
                    cert_pins: r.cert_pins,
                })
            }
        };
        base.s3 = match self.s3 {
            None => None,
            Some(s) => {
                let stored = base.s3.take().unwrap_or_default();
                Some(hosts::S3Form {
                    bucket: s.bucket.trim().to_string(),
                    region: s.region.trim().to_string(),
                    port: s.port,
                    path: s.path.trim().to_string(),
                    prefix: s.prefix.trim().to_string(),
                    http: s.http,
                    virtual_host: s.virtual_host,
                    tls_server_name: s
                        .tls_server_name
                        .map(|n| n.trim().to_string())
                        .filter(|n| !n.is_empty()),
                    ca_certificate: s
                        .ca_certificate
                        .map(|c| c.trim().to_string())
                        .filter(|c| !c.is_empty()),
                    access_key: s.access_key.trim().to_string(),
                    secret_key: s.secret_key,
                    identity_id: parse_opt_id(&s.identity_id)?,
                    certificate_fingerprint: s
                        .certificate_fingerprint
                        .map(|f| f.trim().to_string())
                        .filter(|f| !f.is_empty()),
                    has_secret_key: stored.has_secret_key,
                })
            }
        };
        Ok(base)
    }
}

pub(crate) fn blank_form(vault_id: Uuid) -> hosts::HostForm {
    hosts::HostForm {
        rdp: None,
        id: None,
        vault_id,
        label: String::new(),
        address: String::new(),
        group_id: None,
        ssh: true,
        port: None,
        username: String::new(),
        password: None,
        ssh_key_id: None,
        ssh_certificate_id: None,
        identity_id: None,
        admin_identity_id: None,
        ssh_id: false,
        ssh_id_key_type: None,
        use_mosh: false,
        mosh_server_command: None,
        tag_ids: Vec::new(),
        notes: String::new(),
        os_name: None,
        icon: None,
        color: None,
        ip_version: "auto".into(),
        extra_addresses: Vec::new(),
        agent_forwarding: false,
        forward_x11: false,
        startup_snippet_id: None,
        host_chain_id: None,
        proxy_id: None,
        gateway_id: None,
        mac_address: None,
        wol: None,
        telnet: None,
        webdav: None,
        s3: None,
        serial: None,
        web: None,
        docker: None,
        env_variables: Vec::new(),
        keep_alive_interval: None,
        timeout: None,
        oidc_key_id: None,
        transport_id: None,
        color_scheme: None,
        charset: None,
        backspace: None,
        has_password: false,
        files_provider: false,
        shell_integration: None,
        totp_secret: None,
        has_totp: false,
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub parent_id: Option<String>,
    pub host_count: u32,
    pub group_count: u32,
    pub has_config: bool,
    /// User-chosen icon id (`None` = default folder).
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`; `None` = theme colour).
    #[uniffi(default = None)]
    pub color: Option<String>,
}

impl From<hosts::GroupNode> for GroupItem {
    fn from(g: hosts::GroupNode) -> Self {
        Self {
            id: g.id.to_string(),
            vault_id: g.vault_id.to_string(),
            label: g.label,
            parent_id: g.parent_id.map(|p| p.to_string()),
            host_count: g.host_count as u32,
            group_count: g.group_count as u32,
            has_config: g.has_config,
            icon: g.icon,
            color: g.color,
        }
    }
}

/// SSH defaults a group or tag hands down to its hosts (shared by the group
/// and tag editors). `None` = not set here.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SshDefaultsDraft {
    pub port: Option<u16>,
    pub username: String,
    /// `None` keeps the stored password; `Some("")` clears it.
    pub password: Option<String>,
    /// `None` keeps the stored TOTP secret; `Some("")` clears it.
    pub totp_secret: Option<String>,
    pub ssh_key_id: Option<String>,
    /// Use an existing identity instead of the inline username/password/key.
    pub identity_id: Option<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub ssh_id: bool,
    pub ssh_id_key_type: Option<SshIdKeyKind>,
    pub agent_forwarding: bool,
    pub forward_x11: bool,
    pub host_chain_id: Option<String>,
    pub proxy_id: Option<String>,
    pub env_variables: Vec<EnvVar>,
    pub keep_alive_interval: Option<u32>,
    pub timeout: Option<u32>,
    /// VPN network the hosts are reached through (`None` = not set here).
    pub transport_id: Option<String>,
}

impl From<hosts::SshDefaultsForm> for SshDefaultsDraft {
    fn from(f: hosts::SshDefaultsForm) -> Self {
        Self {
            port: f.port,
            username: f.username,
            password: None,
            totp_secret: None,
            ssh_key_id: f.ssh_key_id.map(|k| k.to_string()),
            identity_id: f.identity_id.map(|i| i.to_string()),
            has_password: f.has_password,
            has_totp: f.has_totp,
            ssh_id: f.ssh_id,
            ssh_id_key_type: f.ssh_id_key_type.map(Into::into),
            agent_forwarding: f.agent_forwarding,
            forward_x11: f.forward_x11,
            host_chain_id: f.host_chain_id.map(|i| i.to_string()),
            proxy_id: f.proxy_id.map(|i| i.to_string()),
            env_variables: f
                .env_variables
                .into_iter()
                .map(|(name, value)| EnvVar { name, value })
                .collect(),
            keep_alive_interval: f.keep_alive_interval,
            timeout: f.timeout,
            transport_id: f.transport_id.map(|i| i.to_string()),
        }
    }
}

impl SshDefaultsDraft {
    /// Apply onto the stored form, so fields the mobile editor does not show
    /// (the pinned certificate) are kept.
    pub(crate) fn apply(self, base: &mut hosts::SshDefaultsForm) -> Result<()> {
        let key = parse_opt_id(&self.ssh_key_id)?;
        if key != base.ssh_key_id {
            base.ssh_certificate_id = None;
        }
        base.port = self.port;
        base.username = self.username.trim().to_string();
        base.password = self.password;
        base.totp_secret = self.totp_secret;
        base.ssh_key_id = key;
        base.identity_id = parse_opt_id(&self.identity_id)?;
        base.ssh_id = self.ssh_id;
        base.ssh_id_key_type = self.ssh_id_key_type.map(Into::into);
        base.agent_forwarding = self.agent_forwarding;
        base.forward_x11 = self.forward_x11;
        base.host_chain_id = parse_opt_id(&self.host_chain_id)?;
        base.proxy_id = parse_opt_id(&self.proxy_id)?;
        base.env_variables = self
            .env_variables
            .into_iter()
            .map(|e| (e.name, e.value))
            .collect();
        base.keep_alive_interval = self.keep_alive_interval;
        base.timeout = self.timeout;
        base.transport_id = parse_opt_id(&self.transport_id.filter(|t| !t.is_empty()))?;
        Ok(())
    }
}

/// Group editor: name, parent and the SSH defaults its hosts inherit.
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub label: String,
    pub parent_id: Option<String>,
    /// Picked icon id (catalog or OS logo); `None` is the folder.
    pub icon: Option<String>,
    /// Picked colour (`#rrggbb`); `None` is the theme colour.
    #[uniffi(default = None)]
    pub color: Option<String>,
    pub defaults: SshDefaultsDraft,
}

impl From<hosts::GroupForm> for GroupDraft {
    fn from(g: hosts::GroupForm) -> Self {
        Self {
            id: g.id.map(|i| i.to_string()),
            vault_id: g.vault_id.to_string(),
            label: g.label,
            parent_id: g.parent_id.map(|p| p.to_string()),
            icon: g.icon,
            color: g.color,
            defaults: g.defaults.into(),
        }
    }
}

/// Tag editor: name, priority and the SSH defaults hosts carrying the tag
/// inherit. Tags rank below groups (host > groups > tags).
#[derive(Debug, Clone, uniffi::Record)]
pub struct TagDraft {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub color: Option<String>,
    /// Higher wins when a host's tags set the same field.
    pub priority: i32,
    pub defaults: SshDefaultsDraft,
}

impl From<hosts::TagForm> for TagDraft {
    fn from(t: hosts::TagForm) -> Self {
        Self {
            id: t.id.to_string(),
            vault_id: t.vault_id.to_string(),
            label: t.label,
            color: t.color,
            priority: t.priority,
            defaults: t.defaults.into(),
        }
    }
}

/// What a host in `group_id` inherits from the group chain (placeholders in
/// the editor).
#[derive(Debug, Clone, uniffi::Record)]
pub struct InheritedInfo {
    pub group_path: Vec<String>,
    /// The host's tags that carry settings, the winner first.
    pub tags: Vec<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub has_password: bool,
    /// A TOTP secret is inherited (codes typed automatically).
    pub has_totp: bool,
    pub ssh_key_id: Option<String>,
    pub ssh_key_label: Option<String>,
    pub identity_id: Option<String>,
    pub identity_label: Option<String>,
    /// The inherited credentials log in with SSH ID.
    pub ssh_id: bool,
    /// VPN network inherited from the group chain or tags.
    pub transport_id: Option<String>,
    /// Jump host chain inherited from the group chain or tags.
    pub host_chain_id: Option<String>,
    /// Proxy inherited from the group chain or tags.
    pub proxy_id: Option<String>,
    /// OpenID (opkssh) key inherited from the group chain or tags.
    pub oidc_key_id: Option<String>,
}

impl From<hosts::Inherited> for InheritedInfo {
    fn from(i: hosts::Inherited) -> Self {
        Self {
            group_path: i.group_path,
            tags: i.tags,
            port: i.port,
            username: i.username,
            has_password: i.has_password,
            has_totp: i.has_totp,
            ssh_key_id: i.ssh_key_id.map(|k| k.to_string()),
            ssh_key_label: i.ssh_key_label,
            identity_id: i.identity_id.map(|k| k.to_string()),
            identity_label: i.identity_label,
            ssh_id: i.ssh_id,
            transport_id: i.transport_id.map(|t| t.to_string()),
            host_chain_id: i.host_chain_id.map(|t| t.to_string()),
            proxy_id: i.proxy_id.map(|t| t.to_string()),
            oidc_key_id: i.oidc_key_id.map(|t| t.to_string()),
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TagItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub hosts: u32,
    /// The tag carries SSH defaults its hosts inherit.
    pub has_config: bool,
    pub priority: i32,
}

impl From<hosts::TagInfo> for TagItem {
    fn from(t: hosts::TagInfo) -> Self {
        Self {
            id: t.id.to_string(),
            vault_id: t.vault_id.to_string(),
            label: t.label,
            hosts: t.hosts as u32,
            has_config: t.has_config,
            priority: t.priority,
        }
    }
}

/// A key as listed in the Keychain: public half and metadata only.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub key_type: String,
    pub bits: u32,
    pub fingerprint: String,
    pub public_key: String,
    pub comment: String,
    /// The private key is passphrase-protected.
    pub encrypted: bool,
    /// The passphrase is remembered in the vault.
    pub has_passphrase: bool,
    pub unreadable: bool,
    /// Identities using this key.
    pub used_by: u32,
    pub has_certificate: bool,
    /// FIDO2 security key: the stored handle needs the token to sign.
    pub security_key: bool,
    /// Limit from the team's access rules: `connect` (use only, no export,
    /// copy or changes) or `read` (no changes); `None` = vault access.
    pub access: Option<String>,
    pub updated_at: i64,
    /// What the key is for: `ssh`, `git`, `sign`, `auto` or a custom label; never empty.
    pub uses: Vec<String>,
    /// Offered for SSH sign-in (has the `ssh` use).
    pub for_login: bool,
    pub tag_ids: Vec<String>,
    pub color: Option<String>,
    pub icon: Option<String>,
    pub notes: String,
}

impl From<keychain::KeyCard> for KeyItem {
    fn from(k: keychain::KeyCard) -> Self {
        Self {
            id: k.id.to_string(),
            vault_id: k.vault_id.to_string(),
            label: k.label,
            security_key: labterm_core::fido2::is_sk_type(&k.key_type),
            key_type: k.key_type,
            bits: k.bits as u32,
            fingerprint: k.fingerprint,
            public_key: k.public_key,
            comment: k.comment,
            encrypted: k.encrypted,
            has_passphrase: k.has_passphrase,
            unreadable: k.unreadable,
            used_by: k.used_by as u32,
            has_certificate: k.certificate.is_some(),
            access: k.access,
            updated_at: millis(k.updated_at),
            uses: k.uses,
            for_login: k.for_login,
            tag_ids: k.tag_ids.iter().map(|t| t.to_string()).collect(),
            color: k.color,
            icon: k.icon,
            notes: k.notes,
        }
    }
}

/// Uses, tags, colour, icon and notes of a key, as the organise sheet edits them.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyOrganizeDraft {
    pub uses: Vec<String>,
    pub tag_ids: Vec<String>,
    pub color: Option<String>,
    pub icon: Option<String>,
    pub notes: String,
}

/// How the Keychain list is grouped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum KeyGroupBy {
    Use,
    Tag,
    Type,
    None,
}

impl From<KeyGroupBy> for labterm_client::keyorg::GroupBy {
    fn from(g: KeyGroupBy) -> Self {
        use labterm_client::keyorg::GroupBy as G;
        match g {
            KeyGroupBy::Use => G::Use,
            KeyGroupBy::Tag => G::Tag,
            KeyGroupBy::Type => G::Type,
            KeyGroupBy::None => G::None,
        }
    }
}

/// One section of the Keychain list: a use, a tag, a type, or all keys.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyGroupItem {
    pub key: String,
    pub title: String,
    pub color: Option<String>,
    pub ids: Vec<String>,
}

/// A use chip: how many keys (of all, not only the matching ones) have it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyUseCountItem {
    pub value: String,
    pub label: String,
    pub count: u32,
    pub builtin: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KeychainViewItem {
    pub groups: Vec<KeyGroupItem>,
    pub uses: Vec<KeyUseCountItem>,
    pub matched: u32,
}

impl From<labterm_client::keyorg::KeychainView> for KeychainViewItem {
    fn from(v: labterm_client::keyorg::KeychainView) -> Self {
        Self {
            groups: v
                .groups
                .into_iter()
                .map(|g| KeyGroupItem {
                    key: g.key,
                    title: g.title,
                    color: g.color,
                    ids: g.ids.iter().map(|i| i.to_string()).collect(),
                })
                .collect(),
            uses: v
                .uses
                .into_iter()
                .map(|u| KeyUseCountItem {
                    value: u.value,
                    label: u.label,
                    count: u.count as u32,
                    builtin: u.builtin,
                })
                .collect(),
            matched: v.matched as u32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa { bits: u32 },
    EcdsaP256,
    EcdsaP384,
}

impl From<KeyAlgorithm> for labterm_core::keys::KeyAlgorithm {
    fn from(a: KeyAlgorithm) -> Self {
        match a {
            KeyAlgorithm::Ed25519 => Self::Ed25519,
            KeyAlgorithm::Rsa { bits } => Self::Rsa {
                bits: bits as usize,
            },
            KeyAlgorithm::EcdsaP256 => Self::EcdsaP256,
            KeyAlgorithm::EcdsaP384 => Self::EcdsaP384,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyGenerateDraft {
    pub vault_id: String,
    pub label: String,
    pub algorithm: KeyAlgorithm,
    pub comment: String,
    pub passphrase: Option<String>,
    pub remember_passphrase: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyImportDraft {
    pub vault_id: String,
    pub label: String,
    /// OpenSSH / PKCS#8 / PEM / PuTTY `.ppk` text.
    pub private_key: String,
    pub passphrase: Option<String>,
    pub remember_passphrase: bool,
    pub certificate: Option<String>,
}

/// Certificate chain and private key found in one PEM text; either may be
/// empty.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PemParts {
    pub certificate: String,
    pub private_key: String,
}

/// What a pasted private key looks like before importing it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyPreview {
    pub key_type: String,
    pub bits: u32,
    pub fingerprint: String,
    pub public_key: String,
    pub comment: String,
    pub encrypted: bool,
    pub putty: bool,
}

impl From<keychain::KeyPreview> for KeyPreview {
    fn from(p: keychain::KeyPreview) -> Self {
        Self {
            key_type: p.key_type,
            bits: p.bits as u32,
            fingerprint: p.fingerprint,
            public_key: p.public_key,
            comment: p.comment,
            encrypted: p.encrypted,
            putty: p.putty,
        }
    }
}

/// The team's member credential a connect waits for a link for.
#[derive(Debug, Clone, uniffi::Record)]
pub struct UnlinkedCredentialItem {
    /// The member credential (team vault).
    pub id: String,
    pub vault_id: String,
    pub label: String,
    /// An admin login: only admin credentials can be linked to it.
    pub is_admin: bool,
}

impl From<labterm_client::overlays::UnlinkedCredential> for UnlinkedCredentialItem {
    fn from(u: labterm_client::overlays::UnlinkedCredential) -> Self {
        Self {
            id: u.id.to_string(),
            vault_id: u.vault_id.to_string(),
            label: u.label,
            is_admin: u.is_admin,
        }
    }
}

/// The member's own credentials for a team host, group, tag or whole team
/// vault (a personal overlay), kept in their personal or local vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OverlayItem {
    pub id: String,
    pub vault_id: String,
    pub target_vault_id: String,
    pub target_vault_name: Option<String>,
    /// `host`, `group`, `tag` or `vault`.
    pub scope: String,
    pub target_id: Option<String>,
    pub target_label: Option<String>,
    pub identity_id: Option<String>,
    pub identity_label: Option<String>,
    pub admin_identity_id: Option<String>,
    pub admin_identity_label: Option<String>,
    pub oidc_key_id: Option<String>,
    pub oidc_key_label: Option<String>,
    pub agent_forwarding: bool,
    pub forward_x11: bool,
    /// The team target exists and its vault is unlocked.
    pub linked: bool,
    /// Host link whose address the team changed: unused until confirmed.
    pub paused: bool,
    pub pinned_address: Option<String>,
}

impl From<labterm_client::overlays::OverlayCard> for OverlayItem {
    fn from(o: labterm_client::overlays::OverlayCard) -> Self {
        let s = |u: Option<uuid::Uuid>| u.map(|u| u.to_string());
        Self {
            id: o.id.to_string(),
            vault_id: o.vault_id.to_string(),
            target_vault_id: o.target_vault_id.to_string(),
            target_vault_name: o.target_vault_name,
            scope: o.scope,
            target_id: s(o.target_id),
            target_label: o.target_label,
            identity_id: s(o.identity_id),
            identity_label: o.identity_label,
            admin_identity_id: s(o.admin_identity_id),
            admin_identity_label: o.admin_identity_label,
            oidc_key_id: s(o.oidc_key_id),
            oidc_key_label: o.oidc_key_label,
            agent_forwarding: o.agent_forwarding,
            forward_x11: o.forward_x11,
            linked: o.linked,
            paused: o.paused,
            pinned_address: o.pinned_address,
        }
    }
}

/// What the overlay editor saves; ids as strings.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OverlayDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub target_vault_id: String,
    pub scope: String,
    pub target_id: Option<String>,
    pub identity_id: Option<String>,
    pub admin_identity_id: Option<String>,
    pub oidc_key_id: Option<String>,
    pub agent_forwarding: bool,
    pub forward_x11: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub username: String,
    pub has_password: bool,
    /// A TOTP secret is stored: one-time codes are typed automatically.
    pub has_totp: bool,
    pub ssh_key_id: Option<String>,
    pub ssh_key_label: Option<String>,
    pub has_certificate: bool,
    /// Logs in with the account's SSH ID passkeys.
    pub ssh_id: bool,
    pub ssh_id_key_type: Option<SshIdKeyKind>,
    /// Admin credential: used only by "Connect as admin".
    pub is_admin: bool,
    /// Member credential (team vault): a login without a secret that each
    /// member links one of their own credentials to.
    pub per_member: bool,
    /// Member credential: your linked credential's label, if any.
    pub linked_label: Option<String>,
    /// Your credential: the team logins it is linked to ("Vault · Login").
    pub linked_to: Vec<String>,
    /// Account that changed it last (server-reported), for "Last changed by".
    pub updated_by: Option<String>,
    /// Like [`KeyItem::access`].
    pub access: Option<String>,
    pub updated_at: i64,
}

impl From<keychain::IdentityCard> for IdentityItem {
    fn from(i: keychain::IdentityCard) -> Self {
        Self {
            id: i.id.to_string(),
            vault_id: i.vault_id.to_string(),
            label: i.label,
            username: i.username,
            has_password: i.has_password,
            ssh_key_id: i.ssh_key_id.map(|k| k.to_string()),
            ssh_key_label: i.ssh_key_label,
            has_certificate: i.has_certificate,
            ssh_id: i.ssh_id,
            ssh_id_key_type: i.ssh_id_key_type.map(Into::into),
            is_admin: i.is_admin,
            per_member: i.per_member,
            linked_label: i.linked_label,
            linked_to: i.linked_to,
            updated_by: i.updated_by.map(|u| u.to_string()),
            access: i.access,
            updated_at: millis(i.updated_at),
            has_totp: i.has_totp,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub label: String,
    pub username: String,
    /// `None` keeps the stored password, `Some("")` clears it.
    pub password: Option<String>,
    /// `None` keeps the stored TOTP secret, `Some("")` clears it.
    pub totp_secret: Option<String>,
    pub ssh_key_id: Option<String>,
    pub ssh_id: bool,
    pub ssh_id_key_type: Option<SshIdKeyKind>,
    /// `None` keeps the stored flag; changing it in a team vault needs the
    /// manager role.
    pub is_admin: Option<bool>,
    /// Member credential (team vaults only, no secrets); `None` keeps the
    /// stored flag.
    #[uniffi(default = None)]
    pub per_member: Option<bool>,
}

impl IdentityDraft {
    pub(crate) fn into_form(self) -> Result<keychain::IdentityForm> {
        Ok(keychain::IdentityForm {
            domain: None,
            id: parse_opt_id(&self.id)?,
            vault_id: parse_id(&self.vault_id)?,
            label: self.label,
            username: self.username,
            password: self.password,
            totp_secret: self.totp_secret,
            ssh_key_id: parse_opt_id(&self.ssh_key_id)?,
            ssh_certificate_id: None,
            ssh_id: self.ssh_id,
            ssh_id_key_type: self.ssh_id_key_type.map(Into::into),
            is_admin: self.is_admin,
            per_member: self.per_member,
        })
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KnownHostItem {
    pub id: String,
    /// `host[:port]`.
    pub hostname: String,
    pub key_type: String,
    pub fingerprint: String,
    pub updated_at: i64,
}

/// A server key pinned for one `host:port`; team-vault pins sync to members.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostKeyPinItem {
    pub id: String,
    pub vault_id: String,
    pub key_type: String,
    pub fingerprint: String,
    /// `<type> <base64>`
    pub public_key: String,
}

impl From<labterm_client::trust::HostKeyPin> for HostKeyPinItem {
    fn from(p: labterm_client::trust::HostKeyPin) -> Self {
        Self {
            id: p.id.to_string(),
            vault_id: p.vault_id.to_string(),
            key_type: p.key_type,
            fingerprint: p.fingerprint,
            public_key: p.public_key,
        }
    }
}

/// A command typed at a shell prompt, newest first.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CommandHistoryItem {
    pub id: String,
    pub host_id: Option<String>,
    pub command: String,
    pub at: i64,
}

/// A terminal recording known to this device.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionLogCard {
    pub id: String,
    pub vault_id: String,
    pub host_id: Option<String>,
    pub label: String,
    pub target: String,
    pub protocol: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub bytes: u64,
    pub mine: bool,
    pub author: Option<String>,
    pub completed: bool,
    /// Body is on this device (a teammate's is fetched on first open).
    pub downloaded: bool,
    pub pinned: bool,
    pub note: String,
}

/// A past connection, newest first.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HistoryItem {
    pub id: String,
    /// Vault of the saved host; `None` for quick connects, local shells
    /// and hosts that no longer exist.
    pub vault_id: Option<String>,
    pub host_id: Option<String>,
    pub label: String,
    /// `user@address:port`.
    pub target: String,
    pub protocol: String,
    pub started_at: i64,
    pub duration_secs: Option<u64>,
    pub error: Option<String>,
    /// Milliseconds until the session opened or the attempt failed.
    pub connect_ms: Option<u64>,
    /// `direct`, `lan`, `vpn`, `jump`, `gateway` or `proxy`.
    pub path: Option<String>,
    /// VPN network name or jump hosts, for `path`.
    pub via: Vec<String>,
    /// Why the attempt failed (`dns`, `timeout`, `auth`, ...); `None` when it opened.
    pub failure: Option<String>,
    /// Name of the key or identity used.
    pub identity: Option<String>,
}

// ───────────────────────────── proxies & jump chains ─────────────────────────────

/// SOCKS / HTTP proxy a host can connect through.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyItem {
    pub id: String,
    pub vault_id: String,
    /// `socks4`, `socks5` or `http`.
    pub kind: String,
    pub host: String,
    pub port: u16,
    /// Identity used for proxy authentication.
    pub identity_id: Option<String>,
    pub identity_label: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Editor model of a proxy; `id` is `None` for a new one.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProxyDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub identity_id: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Ordered jump hosts a connection goes through before the target.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostChainItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub host_ids: Vec<String>,
    /// Labels of [`Self::host_ids`] in order (unknown hosts are skipped).
    pub host_labels: Vec<String>,
}

/// Editor model of a jump chain; `id` is `None` for a new one.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostChainDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub label: String,
    pub host_ids: Vec<String>,
}
