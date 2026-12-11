//! Host list / editor façade. The UI edits a flat `HostForm`; Rust maps it to
//! the `host` + inline `ssh_config` + inline `identity` entities (Termius
//! layout) and resolves group inheritance for display.

use std::collections::{HashMap, HashSet};

use labterm_core::model::{
    ClientCertificate, Cluster, Entity, Group, Host, HostChain, HostSnippet, Identity, Proxy,
    S3Config, SerialConfig, Snippet, SshCertificate, SshConfig, SshKey, Tag, TelnetConfig,
    WebDavConfig, WebLinkItem,
};
use labterm_core::store::Store;
use labterm_core::webdav::client_certificate_fingerprint;
use labterm_proto::sshid::SshIdKeyType;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::keychain;

/// What a host card / list row shows. Effective values already account for
/// group inheritance.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub address: String,
    pub group_id: Option<Uuid>,
    pub group_path: Vec<String>,
    /// Primary protocol: `ssh`, or `telnet` / `webdav` / `s3` / `web` when
    /// the host has no SSH section, `none` when it has no section at all yet.
    pub protocol: String,
    /// Effective username of the primary protocol.
    pub username: String,
    /// Effective port of the primary protocol.
    pub port: u16,
    /// Effective Telnet port when the host also has a Telnet configuration.
    pub telnet_port: Option<u16>,
    /// Base URL of the host's WebDAV share, when it has one.
    pub webdav_url: Option<String>,
    /// `host[:port]/bucket/prefix/` of the host's S3 section, when it has one.
    #[serde(default)]
    pub s3_url: Option<String>,
    /// The SSH section connects over Mosh by default.
    pub use_mosh: bool,
    /// The host's serial console, when it has one.
    #[serde(default)]
    pub console: Option<SerialForm>,
    /// `9600 8N1` for the console, when the host has one.
    #[serde(default)]
    pub console_summary: Option<String>,
    pub tags: Vec<String>,
    pub os_name: Option<String>,
    /// User-chosen icon id; takes precedence over `os_name`.
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`) for the icon tile.
    #[serde(default)]
    pub color: Option<String>,
    /// `auto` | `prefer4` | `prefer6` | `4` | `6`.
    pub ip_version: String,
    /// The host's other addresses (the card shows "+N" next to `address`).
    pub extra_addresses: Vec<String>,
    pub notes: String,
    pub sort_order: i32,
    /// Shown to the system file picker (Android SAF).
    pub files_provider: bool,
    #[serde(with = "labterm_proto::timestamp::serde")]
    pub updated_at: OffsetDateTime,
    /// Most recent connection to this host, if any.
    #[serde(default, with = "labterm_proto::timestamp::serde::option")]
    pub last_connected: Option<OffsetDateTime>,
    /// Provider the host was imported from (`Host::cloud_instance_type`).
    pub cloud_provider: Option<String>,
    /// VPN network the host is reached through, own or inherited.
    #[serde(default)]
    pub vpn: Option<HostVpn>,
    /// How the host connects, for the small badges on host rows.
    #[serde(default)]
    pub badges: HostBadges,
    /// Web UIs the host's menus offer, own and inherited.
    #[serde(default)]
    pub web_links: Vec<crate::weblinks::WebLinkView>,
    /// The SSH host the web links go through (the Web section's), by label.
    #[serde(default)]
    pub web_via: Option<String>,
    /// The host has a Docker section (its menus offer the Docker dashboard).
    #[serde(default)]
    pub docker: bool,
    /// Port of the host's RDP section, when it has one (its menus offer
    /// "Open RDP").
    #[serde(default)]
    pub rdp_port: Option<u16>,
    /// The host has a MAC address: its menus offer "Wake".
    #[serde(default)]
    pub wake: bool,
    pub dirty: bool,
}

/// Connection facts shown as badges on host rows. Computed with the
/// member's personal overlay applied, so they describe what a connect from
/// this device would actually use.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostBadges {
    /// `opkssh` | `ssh_id` | `certificate` | `key` | `password`, or `None`
    /// when nothing is stored (asked on connect).
    pub auth: Option<String>,
    /// A personal overlay supplies this member's own credentials.
    pub overlay: bool,
    /// A personal overlay exists but is paused (address or route changed).
    pub overlay_paused: bool,
    /// Reached through jump hosts.
    pub jump: bool,
    /// Reached through a gateway (API bridge).
    pub gateway: bool,
    /// Reached through a SOCKS/HTTP proxy.
    pub proxy: bool,
    /// SSH hosts only: "Connect as admin" has an admin credential to use
    /// (yours or the team's).
    #[serde(default)]
    pub admin_login: bool,
    /// SSH hosts only: whether a server key is pinned for `address:port` in
    /// any unlocked vault. `Some(false)` means the first connect has to
    /// confirm the key. A changed key only shows up when connecting.
    pub host_key_trusted: Option<bool>,
    /// Where the login a connect would use comes from (SSH hosts).
    #[serde(default)]
    pub credential: Option<HostCredential>,
    /// The host logs in with a team member credential you have not linked
    /// one of your own credentials to yet: connecting asks you to.
    #[serde(default)]
    pub credential_unlinked: bool,
}

/// The source of a host's login, for the line "YubiKey (Personal) via Ops
/// login": which credential, in which vault, filling in which team login.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostCredential {
    /// The credential's label; `None` for a login typed on the host itself.
    pub label: Option<String>,
    pub vault_id: Uuid,
    pub vault_name: String,
    /// `personal` | `local` | `team`
    pub vault_kind: String,
    /// The team's member credential this credential fills in, or waits for
    /// when [`HostBadges::credential_unlinked`].
    pub member_label: Option<String>,
}

/// Where `connect` (after overlays) gets its login from; `team` is the
/// same host before overlays.
fn credential_source(
    store: &Store,
    team: &labterm_core::model::ResolvedHost,
    connect: &labterm_core::model::ResolvedHost,
) -> Result<(Option<HostCredential>, bool)> {
    let member =
        store.member_credential(team.identity.as_ref().map(|i| i.id), team.host.vault_id)?;
    let unlinked = member.is_some() && connect.overlay_id.is_none();
    let Some(ident) = connect.identity.as_ref() else {
        return Ok((None, unlinked));
    };
    let vault_id = connect.credential_vault();
    let Ok(vault) = store.vault(vault_id) else {
        return Ok((None, unlinked));
    };
    // An OpenID-only link keeps the team's login under the nil id.
    let label = (ident.data.is_visible && !ident.id.is_nil()).then(|| ident.data.label.clone());
    Ok((
        Some(HostCredential {
            label,
            vault_id,
            vault_name: vault.name,
            vault_kind: vault.kind.as_str().to_owned(),
            member_label: member.map(|m| m.data.label),
        }),
        unlinked,
    ))
}

fn auth_kind(r: &labterm_core::model::ResolvedHost) -> Option<String> {
    let kind = if r.ssh.oidc_key_id.is_some() {
        "opkssh"
    } else if r.identity.as_ref().is_some_and(|i| i.data.ssh_id) {
        "ssh_id"
    } else if r.certificate.is_some() {
        "certificate"
    } else if r.key.is_some() {
        "key"
    } else if r
        .identity
        .as_ref()
        .is_some_and(|i| i.data.password.as_deref().is_some_and(|p| !p.is_empty()))
    {
        "password"
    } else {
        return None;
    };
    Some(kind.to_owned())
}

/// The VPN network on a host card, for the badge on host rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HostVpn {
    pub id: Uuid,
    pub label: String,
    /// `Transport::provider` (`netbird`, later `tailscale`); clients name it.
    pub provider: String,
    /// Comes from a group or tag, not from the host's own settings.
    pub inherited: bool,
}

/// A host's Web section in the editor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebForm {
    /// VPN network to reach the address through (when there is no SSH
    /// section to name one).
    #[serde(default)]
    pub transport_id: Option<Uuid>,
    /// SSH host that connects on to this host's address.
    #[serde(default)]
    pub via_host_id: Option<Uuid>,
}

/// A host's Wake-on-LAN settings in the editor (with `mac_address`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WolForm {
    /// Broadcast address (`192.0.2.255`); empty = 255.255.255.255.
    #[serde(default)]
    pub broadcast: Option<String>,
    /// UDP port; empty = 9 and 7.
    #[serde(default)]
    pub port: Option<u16>,
    /// SSH host to send the packet from.
    #[serde(default)]
    pub via_host_id: Option<Uuid>,
    /// Wake the host before connecting, then retry until it answers.
    #[serde(default)]
    pub before_connect: bool,
}

/// A host's RDP section in the editor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RdpForm {
    /// `None` = 3389.
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<String>,
    /// Windows domain of the inline login (a picked login has its own).
    #[serde(default)]
    pub domain: Option<String>,
    /// Reference an existing (visible) identity instead of the inline one.
    #[serde(default)]
    pub identity_id: Option<Uuid>,
    #[serde(default)]
    pub has_password: bool,
    /// VPN network to reach the address through (when there is no SSH
    /// section to name one).
    #[serde(default)]
    pub transport_id: Option<Uuid>,
    /// SSH host that connects on to this host's address.
    #[serde(default)]
    pub via_host_id: Option<Uuid>,
    /// Through this host's own SSH section, to `localhost`.
    #[serde(default)]
    pub via_ssh: bool,
    /// `""` (server picks), `nla` or `tls`.
    #[serde(default)]
    pub security: String,
    /// Fixed desktop size; both `None` = follow the tab.
    #[serde(default)]
    pub width: Option<u16>,
    #[serde(default)]
    pub height: Option<u16>,
    /// Trusted server keys (`sha256/<base64>`).
    #[serde(default)]
    pub cert_pins: Vec<String>,
}

/// Smallest and largest desktop sizes an RDP server takes.
pub const RDP_MIN_SIZE: u16 = 200;
pub const RDP_MAX_SIZE: u16 = 8192;

/// Check an RDP section before it is stored; the login is stored by the
/// caller.
fn clean_rdp_section(
    store: &Store,
    vault_id: Uuid,
    host_id: Option<Uuid>,
    has_ssh: bool,
    r: &RdpForm,
) -> Result<labterm_core::model::HostRdp> {
    use labterm_core::model::{RDP_SECURITY_NLA, RDP_SECURITY_TLS};
    let security = r.security.trim();
    if !matches!(security, "" | RDP_SECURITY_NLA | RDP_SECURITY_TLS) {
        return Err(ClientError::invalid(format!(
            "RDP: unknown security `{security}`"
        )));
    }
    let (width, height) = match (r.width.filter(|w| *w != 0), r.height.filter(|h| *h != 0)) {
        (None, None) => (None, None),
        (Some(w), Some(h)) => {
            let ok = |v: u16| (RDP_MIN_SIZE..=RDP_MAX_SIZE).contains(&v);
            if !ok(w) || !ok(h) {
                return Err(ClientError::invalid(format!(
                    "RDP: desktop size must be between {RDP_MIN_SIZE} and {RDP_MAX_SIZE} pixels"
                )));
            }
            (Some(w), Some(h))
        }
        _ => {
            return Err(ClientError::invalid(
                "RDP: give both width and height, or neither to follow the tab",
            ));
        }
    };
    if r.via_ssh && r.via_host_id.is_some() {
        return Err(ClientError::invalid(
            "RDP: go through this host's SSH or another SSH host, not both",
        ));
    }
    if r.via_ssh && !has_ssh {
        return Err(ClientError::invalid(
            "RDP goes through this host's SSH: add an SSH section first",
        ));
    }
    crate::transports::check(store, vault_id, r.transport_id)?;
    check_web_via(store, vault_id, host_id, r.via_host_id)?;
    let cert_pins = crate::webcert::normalize(r.cert_pins.clone())
        .map_err(|_| ClientError::invalid("RDP: a certificate pin is not valid"))?;
    Ok(labterm_core::model::HostRdp {
        port: r.port.filter(|p| *p != 0),
        identity_id: None,
        transport_id: r.transport_id,
        via_host_id: r.via_host_id,
        via_ssh: r.via_ssh,
        security: security.to_owned(),
        width,
        height,
        cert_pins,
    })
}

/// An RDP host opens its remote desktop when clicked: it has an RDP section
/// and no SSH or Telnet one (those keep their terminal).
fn is_rdp_primary(h: &Host) -> bool {
    h.rdp.is_some() && h.ssh_config_id.is_none() && h.telnet_config_id.is_none()
}

/// A web-only host has a Web section and no other: it opens in a browser
/// tab and has no terminal.
pub(crate) fn is_web_only(h: &Host) -> bool {
    h.web.is_some()
        && h.rdp.is_none()
        && h.ssh_config_id.is_none()
        && h.telnet_config_id.is_none()
        && h.webdav_config_id.is_none()
        && h.s3_config_id.is_none()
        && h.serial_config_id.is_none()
}

/// Flat editor model. `None` for optional fields means "inherit / unset".
/// A host carries an SSH configuration (`ssh`), a Telnet one (`telnet`) or
/// both, like Termius' protocol sections.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostForm {
    pub id: Option<Uuid>,
    pub vault_id: Uuid,
    pub label: String,
    pub address: String,
    pub group_id: Option<Uuid>,
    /// The host has an SSH section; the SSH fields below belong to it.
    #[serde(default = "default_true")]
    pub ssh: bool,
    pub port: Option<u16>,
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    pub password: Option<String>,
    /// TOTP secret for keyboard-interactive logins; `None` keeps the stored
    /// one, `Some("")` clears it.
    #[serde(default)]
    pub totp_secret: Option<String>,
    pub ssh_key_id: Option<Uuid>,
    /// Certificate pinned on the host (`None` = the key's own, if any).
    #[serde(default)]
    pub ssh_certificate_id: Option<Uuid>,
    /// Reference an existing (visible) identity instead of the inline one.
    pub identity_id: Option<Uuid>,
    /// Admin credential (a visible identity flagged admin) for "Connect as
    /// admin"; `None` = none on the host itself (a group may set one).
    #[serde(default)]
    pub admin_identity_id: Option<Uuid>,
    /// Log in with the account's SSH ID passkeys.
    #[serde(default)]
    pub ssh_id: bool,
    /// Passkey type to try first when `ssh_id` is set.
    #[serde(default)]
    pub ssh_id_key_type: Option<SshIdKeyType>,
    /// Connect with Mosh (bootstrapped over this SSH section).
    #[serde(default)]
    pub use_mosh: bool,
    /// Custom `mosh-server` command line; `None` = default.
    #[serde(default)]
    pub mosh_server_command: Option<String>,
    pub tag_ids: Vec<Uuid>,
    pub notes: String,
    pub os_name: Option<String>,
    /// User-chosen icon id (`None` = follow detection).
    #[serde(default)]
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`); `None` keeps the icon's own colour.
    #[serde(default)]
    pub color: Option<String>,
    /// `auto` (default) | `prefer4` | `prefer6` | `4` | `6`.
    #[serde(default = "default_ip_version")]
    pub ip_version: String,
    /// Other addresses of the host (IPv4, IPv6 or names, at most 8), raced
    /// with `address` on connect. Empty entries are dropped on save.
    #[serde(default)]
    pub extra_addresses: Vec<String>,
    pub agent_forwarding: bool,
    /// Trusted X11 forwarding to the local display (desktop only).
    #[serde(default)]
    pub forward_x11: bool,
    pub startup_snippet_id: Option<Uuid>,
    pub host_chain_id: Option<Uuid>,
    pub proxy_id: Option<Uuid>,
    /// Gateway (an API bridge in `gateway` mode) to tunnel through; `None` = direct.
    #[serde(default)]
    pub gateway_id: Option<Uuid>,
    /// MAC address for Wake-on-LAN.
    #[serde(default)]
    pub mac_address: Option<String>,
    /// Wake-on-LAN settings besides the MAC.
    #[serde(default)]
    pub wol: Option<WolForm>,
    /// Telnet section, when the host is also (or only) reachable over Telnet.
    #[serde(default)]
    pub telnet: Option<TelnetForm>,
    /// WebDAV section, when the host exposes a file share over HTTP(S).
    #[serde(default)]
    pub webdav: Option<WebDavForm>,
    /// S3 section, when the host is an S3-compatible endpoint with a bucket.
    #[serde(default)]
    pub s3: Option<S3Form>,
    /// Serial console: line settings and the cable, when the host's console
    /// is reached over a USB-serial cable.
    #[serde(default)]
    pub serial: Option<SerialForm>,
    /// Web section: how the host's web links are reached when that is not
    /// the SSH section's way. Alone it makes a web-only host.
    #[serde(default)]
    pub web: Option<WebForm>,
    /// Docker section: a read-only dashboard of the host's containers,
    /// read over the SSH section's connection.
    #[serde(default)]
    pub docker: Option<labterm_core::model::HostDocker>,
    /// RDP section: the host's remote desktop. Alone it makes an RDP-only
    /// host.
    #[serde(default)]
    pub rdp: Option<RdpForm>,
    #[serde(default)]
    pub env_variables: Vec<(String, String)>,
    #[serde(default)]
    pub keep_alive_interval: Option<u32>,
    #[serde(default)]
    pub timeout: Option<u32>,
    /// OpenID (opkssh) key tried before the credentials above.
    #[serde(default)]
    pub oidc_key_id: Option<Uuid>,
    /// Overlay network (NetBird) to reach the host through; `None` = direct.
    #[serde(default)]
    pub transport_id: Option<Uuid>,
    /// Terminal colour scheme id; `None` follows the app setting.
    #[serde(default)]
    pub color_scheme: Option<String>,
    /// Terminal charset (`UTF-8` when `None`).
    #[serde(default)]
    pub charset: Option<String>,
    /// Backspace mode: `None` (DEL) or `ctrl-h`.
    #[serde(default)]
    pub backspace: Option<String>,
    /// Set when the stored inline identity has a password (UI shows a mask).
    #[serde(default)]
    pub has_password: bool,
    /// Set when the stored inline identity has a TOTP secret.
    #[serde(default)]
    pub has_totp: bool,
    /// Expose the SFTP / WebDAV share to the system file picker (Android SAF).
    #[serde(default)]
    pub files_provider: bool,
    /// Shell integration override: `None` follows the app setting.
    #[serde(default)]
    pub shell_integration: Option<bool>,
}

fn default_true() -> bool {
    true
}

fn default_ip_version() -> String {
    "auto".to_string()
}

/// Telnet section of the host editor: port and login.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelnetForm {
    pub port: Option<u16>,
    #[serde(default)]
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<String>,
    /// Reference an existing (visible) identity instead of the inline one.
    #[serde(default)]
    pub identity_id: Option<Uuid>,
    #[serde(default)]
    pub color_scheme: Option<String>,
    #[serde(default)]
    pub has_password: bool,
}

/// WebDAV section of the host editor: share URL, login and the certificate
/// the user chose to trust.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebDavForm {
    /// Base URL of the share (`https://…/remote.php/dav/files/alice/`).
    /// TCP port; `None` = 443 (80 with `http`).
    #[serde(default)]
    pub port: Option<u16>,
    /// Collection path below the host (`/remote.php/dav/files/alice/`); empty = `/`.
    #[serde(default)]
    pub path: String,
    /// Plain HTTP instead of HTTPS.
    #[serde(default)]
    pub http: bool,
    /// TLS name (SNI + certificate check) when it differs from the address.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// PEM bundle of a private CA to trust instead of the system roots.
    #[serde(default)]
    pub ca_certificate: Option<String>,
    #[serde(default)]
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<String>,
    /// Reference an existing (visible) identity instead of the inline one.
    #[serde(default)]
    pub identity_id: Option<Uuid>,
    /// Pinned SHA-256 fingerprint of a self-signed server certificate.
    #[serde(default)]
    pub certificate_fingerprint: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    /// `password` (Basic / Digest, negotiated) or `token` (Bearer).
    #[serde(default = "default_webdav_auth")]
    pub auth: String,
    /// `None` keeps the stored token when editing; `Some("")` clears it.
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub has_bearer_token: bool,
    /// PEM client certificate chain + key for servers requiring mTLS.
    /// `None` keeps the stored pair; an empty certificate clears it.
    #[serde(default)]
    pub client_certificate: Option<String>,
    #[serde(default)]
    pub client_key: Option<String>,
    /// SHA-256 fingerprint of the stored client certificate's leaf.
    #[serde(default)]
    pub client_certificate_fingerprint: Option<String>,
}

fn default_webdav_auth() -> String {
    WEBDAV_AUTH_PASSWORD.into()
}

pub const WEBDAV_AUTH_PASSWORD: &str = "password";
pub const WEBDAV_AUTH_TOKEN: &str = "token";

/// S3 section of the host editor: bucket, endpoint details, access key and
/// the certificate the user chose to trust. The host's address is the
/// endpoint host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S3Form {
    /// Bucket name.
    #[serde(default)]
    pub bucket: String,
    /// Signing region; empty = `us-east-1` (`auto` for R2).
    #[serde(default)]
    pub region: String,
    /// TCP port; `None` = 443 (80 with `http`).
    #[serde(default)]
    pub port: Option<u16>,
    /// Path below the host where the S3 API is mounted; empty = `/`.
    #[serde(default)]
    pub path: String,
    /// Key prefix the share's root maps to; empty = the bucket root.
    #[serde(default)]
    pub prefix: String,
    /// Plain HTTP instead of HTTPS.
    #[serde(default)]
    pub http: bool,
    /// `bucket.host` addressing instead of `host/bucket`.
    #[serde(default)]
    pub virtual_host: bool,
    /// TLS name (SNI + certificate check) when it differs from the address.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// PEM bundle of a private CA to trust instead of the system roots.
    #[serde(default)]
    pub ca_certificate: Option<String>,
    /// Access key ID.
    #[serde(default)]
    pub access_key: String,
    /// Secret access key; `None` keeps the stored one when editing,
    /// `Some("")` clears it.
    #[serde(default)]
    pub secret_key: Option<String>,
    /// Reference an existing (visible) identity instead of the inline one.
    #[serde(default)]
    pub identity_id: Option<Uuid>,
    /// Pinned SHA-256 fingerprint of a self-signed server certificate.
    #[serde(default)]
    pub certificate_fingerprint: Option<String>,
    /// Set when the stored identity has a secret key.
    #[serde(default)]
    pub has_secret_key: bool,
}

/// Serial line settings as edited in the Serial tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialLine {
    pub baud_rate: u32,
    pub data_bits: u8,
    pub stop_bits: u8,
    /// `none` | `odd` | `even`.
    pub parity: String,
    /// `none` | `software` | `hardware`.
    pub flow_control: String,
    /// WHATWG encoding label; empty = UTF-8.
    #[serde(default)]
    pub charset: String,
}

impl Default for SerialLine {
    fn default() -> Self {
        Self {
            baud_rate: 115_200,
            data_bits: 8,
            stop_bits: 1,
            parity: "none".into(),
            flow_control: "none".into(),
            charset: String::new(),
        }
    }
}

impl SerialLine {
    pub fn into_config(self, path: &str) -> SerialConfig {
        SerialConfig {
            path: path.to_string(),
            baud_rate: self.baud_rate,
            data_bits: self.data_bits,
            stop_bits: self.stop_bits,
            parity: self.parity,
            flow_control: self.flow_control,
            charset: self.charset,
            ..SerialConfig::default()
        }
    }

    fn of(c: &SerialConfig) -> Self {
        let d = Self::default();
        Self {
            baud_rate: if c.baud_rate == 0 {
                d.baud_rate
            } else {
                c.baud_rate
            },
            data_bits: if c.data_bits == 0 {
                d.data_bits
            } else {
                c.data_bits
            },
            stop_bits: if c.stop_bits == 0 {
                d.stop_bits
            } else {
                c.stop_bits
            },
            parity: if c.parity.is_empty() {
                d.parity
            } else {
                c.parity.clone()
            },
            flow_control: if c.flow_control.is_empty() {
                d.flow_control
            } else {
                c.flow_control.clone()
            },
            charset: c.charset.clone(),
        }
    }
}

/// A host's serial console in the editor: line settings, and which cable
/// it sits on by USB ids. The device path is never part of it: it differs
/// per machine, so each device finds the cable again from these ids.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialForm {
    #[serde(default)]
    pub line: SerialLine,
    /// USB vendor id of the cable; `None` = any port, asked on open.
    #[serde(default)]
    pub usb_vendor_id: Option<u16>,
    #[serde(default)]
    pub usb_product_id: Option<u16>,
    /// Tells two cables of the same model apart, when the cable has one.
    #[serde(default)]
    pub usb_serial_number: Option<String>,
    /// Cable name for display (`FTDI FT232R`).
    #[serde(default)]
    pub port_label: Option<String>,
}

impl SerialForm {
    fn of(c: &SerialConfig) -> Self {
        Self {
            line: SerialLine::of(c),
            usb_vendor_id: c.usb_vendor_id,
            usb_product_id: c.usb_product_id,
            usb_serial_number: c.usb_serial_number.clone(),
            port_label: c.port_label.clone(),
        }
    }

    /// The synced config; `path` stays empty on purpose.
    fn to_config(&self) -> Result<SerialConfig> {
        let trim = |v: &Option<String>| {
            v.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        // A product id without its vendor (or the other way) matches nothing.
        let (vid, pid) = match (self.usb_vendor_id, self.usb_product_id) {
            (Some(v), Some(p)) => (Some(v), Some(p)),
            (None, None) => (None, None),
            _ => {
                return Err(ClientError::invalid(
                    "Serial: USB vendor and product id go together",
                ));
            }
        };
        let mut cfg = self.line.clone().into_config("");
        cfg.usb_vendor_id = vid;
        cfg.usb_product_id = pid;
        cfg.usb_serial_number = vid.and(trim(&self.usb_serial_number));
        cfg.port_label = trim(&self.port_label);
        check_serial_line(&cfg)?;
        Ok(cfg)
    }
}

/// The same line checks the desktop and Android consoles apply on open.
fn check_serial_line(c: &SerialConfig) -> Result<()> {
    let bad = |m: &str| Err(ClientError::invalid(format!("Serial: {m}")));
    if c.baud_rate == 0 || c.baud_rate > 12_000_000 {
        return bad("pick a baud rate");
    }
    if !(5..=8).contains(&c.data_bits) {
        return bad("data bits must be 5 to 8");
    }
    if !(1..=2).contains(&c.stop_bits) {
        return bad("stop bits must be 1 or 2");
    }
    if !matches!(c.parity.as_str(), "none" | "odd" | "even") {
        return bad("parity must be none, odd or even");
    }
    if !matches!(c.flow_control.as_str(), "none" | "software" | "hardware") {
        return bad("flow control must be none, software or hardware");
    }
    if labterm_core::charset::charset(&c.charset).is_err() {
        return bad("unknown charset");
    }
    Ok(())
}

/// `9600 8N1`, as console rows and tabs show it.
pub fn serial_summary(c: &SerialConfig) -> String {
    let l = SerialLine::of(c);
    let parity = match l.parity.as_str() {
        "odd" => 'O',
        "even" => 'E',
        _ => 'N',
    };
    format!("{} {}{parity}{}", l.baud_rate, l.data_bits, l.stop_bits)
}

/// Stored `ip_version` (`""`, `4`, `6`, `prefer4`, `prefer6`) → form value. Older Android and
/// Labterm Web builds wrote `ipv4`/`ipv6` and `v4`/`v6`; those read as the
/// same choice, so the next save stores them the canonical way.
fn ip_version_of(stored: &str) -> String {
    match stored_ip_version(stored) {
        "" => default_ip_version(),
        v => v.to_string(),
    }
}

/// Canonical stored `ip_version` for any spelling a client ever wrote:
/// `4`, `6` (only that family), `prefer4`, `prefer6`, or `""` for Auto.
fn stored_ip_version(v: &str) -> &'static str {
    match v.trim().to_ascii_lowercase().as_str() {
        "4" | "v4" | "ipv4" => "4",
        "6" | "v6" | "ipv6" => "6",
        "prefer4" => "prefer4",
        "prefer6" => "prefer6",
        _ => "",
    }
}

fn valid_custom_icon(value: &str) -> bool {
    labterm_proto::style::valid_custom_icon(value)
}

pub(crate) fn clean_icon(icon: &Option<String>) -> Result<Option<String>> {
    let value = icon
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "auto");
    let Some(value) = value else {
        return Ok(None);
    };
    if value.starts_with("custom:") && !valid_custom_icon(value) {
        return Err(ClientError::invalid("invalid custom icon"));
    }
    Ok(Some(value.to_string()))
}

/// The extra addresses as saved: trimmed, IPv6 brackets removed, empty
/// entries, duplicates and the main address dropped. Each must be an IP
/// address (an IPv6 zone such as `%eth0` allowed) or a host name; at most
/// [`labterm_core::net::MAX_EXTRA_ADDRESSES`].
fn clean_extra_addresses(main: &str, list: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let Some(a) = labterm_core::net::clean_address(raw) else {
            continue;
        };
        if a.eq_ignore_ascii_case(main.trim()) || out.iter().any(|o| o.eq_ignore_ascii_case(a)) {
            continue;
        }
        if !valid_address(a) {
            return Err(ClientError::invalid(format!(
                "\"{a}\" is not an IP address or host name"
            )));
        }
        out.push(a.to_string());
    }
    if out.len() > labterm_core::net::MAX_EXTRA_ADDRESSES {
        return Err(ClientError::invalid(format!(
            "a host can have at most {} other addresses",
            labterm_core::net::MAX_EXTRA_ADDRESSES
        )));
    }
    Ok(out)
}

/// An IP literal (IPv6 with an optional `%zone`) or a DNS name.
fn valid_address(a: &str) -> bool {
    let (ip, zone) = a.split_once('%').unwrap_or((a, ""));
    if ip.parse::<std::net::IpAddr>().is_ok() {
        return zone.is_empty()
            || (ip.contains(':')
                && zone.len() <= 64
                && zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')));
    }
    !a.contains('%')
        && a.len() <= 253
        && a.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Host and group colours are stored as `#rrggbb` so every client can parse
/// them (Android's `Color.parseColor` has no `#rgb`).
pub(crate) fn clean_color(color: Option<String>) -> Result<Option<String>> {
    labterm_proto::style::normalize_color(color.as_deref()).map_err(ClientError::invalid)
}

/// Empty / whitespace scheme ids mean "follow the app setting".
fn clean_scheme(scheme: &Option<String>) -> Option<String> {
    scheme
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The SSH host a Web section goes through: another host of the same vault
/// with an SSH section.
fn check_web_via(store: &Store, vault_id: Uuid, id: Option<Uuid>, via: Option<Uuid>) -> Result<()> {
    let Some(via) = via else {
        return Ok(());
    };
    if Some(via) == id {
        return Err(ClientError::invalid("a host can't go through itself"));
    }
    let h = store
        .get::<Host>(via)?
        .ok_or_else(|| ClientError::invalid("the host to go through no longer exists"))?;
    if h.vault_id != vault_id {
        return Err(ClientError::invalid(
            "the host to go through is in another vault",
        ));
    }
    if h.data.ssh_config_id.is_none() {
        return Err(ClientError::invalid("the host to go through has no SSH"));
    }
    Ok(())
}

/// Telnet is the primary protocol only when the host has no SSH section.
fn is_telnet_only(h: &Host) -> bool {
    h.telnet_config_id.is_some() && h.ssh_config_id.is_none()
}

/// WebDAV is the primary protocol only when the host has neither SSH nor
/// Telnet.
fn is_webdav_only(h: &Host) -> bool {
    h.webdav_config_id.is_some() && h.ssh_config_id.is_none() && h.telnet_config_id.is_none()
}

/// S3 is the primary protocol only when the host has no other section.
fn is_s3_only(h: &Host) -> bool {
    h.s3_config_id.is_some()
        && h.ssh_config_id.is_none()
        && h.telnet_config_id.is_none()
        && h.webdav_config_id.is_none()
}

/// A console-only host (a switch without management address, a board on
/// the bench): its only section is the serial console.
fn is_serial_only(h: &Host) -> bool {
    h.serial_config_id.is_some()
        && h.ssh_config_id.is_none()
        && h.telnet_config_id.is_none()
        && h.webdav_config_id.is_none()
        && h.s3_config_id.is_none()
        && h.web.is_none()
        && h.rdp.is_none()
}

/// Validate the S3 section's connection fields; identity and pin are
/// filled in by the caller.
fn clean_s3_section(s: &S3Form) -> Result<S3Config> {
    if s.port == Some(0) {
        return Err(ClientError::invalid("S3 port must be 1–65535"));
    }
    let bucket = labterm_core::s3::validate_bucket(&s.bucket)
        .map_err(|e| ClientError::invalid(format!("S3: {e}")))?;
    let name = s
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty() && !s.http);
    let tls_server_name = match name {
        Some(n) => Some(
            labterm_core::webdav::validate_server_name(n)
                .map_err(|e| ClientError::invalid(format!("S3 TLS: {e}")))?,
        ),
        None => None,
    };
    let ca = s
        .ca_certificate
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty() && !s.http);
    let ca_certificate = match ca {
        Some(pem) => {
            labterm_core::webdav::validate_ca_bundle(pem)
                .map_err(|e| ClientError::invalid(format!("S3 TLS: {e}")))?;
            Some(pem.to_string())
        }
        None => None,
    };
    Ok(S3Config {
        bucket,
        region: s.region.trim().to_string(),
        port: s.port,
        path: labterm_core::webdav::normalize_share_path(&s.path),
        prefix: labterm_core::s3::normalize_prefix(&s.prefix)
            .trim_end_matches('/')
            .to_string(),
        http: s.http,
        virtual_host: s.virtual_host,
        tls_server_name,
        ca_certificate,
        identity_id: None,
        certificate_fingerprint: None,
    })
}

/// Validate the WebDAV section's connection fields; identity and pin are
/// filled in by the caller.
fn clean_webdav_section(w: &WebDavForm) -> Result<WebDavConfig> {
    if w.port == Some(0) {
        return Err(ClientError::invalid("WebDAV port must be 1–65535"));
    }
    let name = w
        .tls_server_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty() && !w.http);
    let tls_server_name = match name {
        Some(n) => Some(
            labterm_core::webdav::validate_server_name(n)
                .map_err(|e| ClientError::invalid(format!("WebDAV TLS: {e}")))?,
        ),
        None => None,
    };
    let ca = w
        .ca_certificate
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty() && !w.http);
    let ca_certificate = match ca {
        Some(pem) => {
            labterm_core::webdav::validate_ca_bundle(pem)
                .map_err(|e| ClientError::invalid(format!("WebDAV TLS: {e}")))?;
            Some(pem.to_string())
        }
        None => None,
    };
    Ok(WebDavConfig {
        url: String::new(),
        port: w.port,
        path: labterm_core::webdav::normalize_share_path(&w.path),
        http: w.http,
        tls_server_name,
        ca_certificate,
        identity_id: None,
        certificate_fingerprint: None,
    })
}

/// Per-field view of a stored section; older entries that still carry a
/// full URL are split so the form (and the next save) use the fields.
fn webdav_fields(w: &WebDavConfig) -> (Option<u16>, String, bool) {
    if w.url.trim().is_empty() {
        return (w.port, w.path.clone(), w.http);
    }
    match labterm_core::webdav::split_share_url(&w.url) {
        Ok(p) => (p.port, p.path, p.http),
        Err(_) => (w.port, w.path.clone(), w.http),
    }
}

/// `aa:bb:…` fingerprint the form may enter with or without separators.
fn clean_fingerprint(fp: &Option<String>) -> Result<Option<String>> {
    let Some(raw) = fp.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    labterm_core::webdav::normalize_fingerprint(raw)
        .map(Some)
        .map_err(|e| ClientError::invalid(format!("certificate fingerprint: {e}")))
}

/// Hidden inline identity flattened into a form section.
#[derive(Default)]
struct FlatIdentity {
    identity_id: Option<Uuid>,
    username: String,
    ssh_key_id: Option<Uuid>,
    ssh_certificate_id: Option<Uuid>,
    has_password: bool,
    has_totp: bool,
    ssh_id: bool,
    ssh_id_key_type: Option<SshIdKeyType>,
    has_bearer_token: bool,
    client_certificate_fingerprint: Option<String>,
}

fn flatten_identity(store: &Store, id: Option<Uuid>) -> Result<FlatIdentity> {
    let identity = match id {
        Some(i) => store.get::<Identity>(i)?,
        None => None,
    };
    Ok(match &identity {
        Some(i) if i.data.is_visible => FlatIdentity {
            identity_id: Some(i.id),
            ..FlatIdentity::default()
        },
        Some(i) => FlatIdentity {
            identity_id: None,
            username: i.data.username.clone(),
            ssh_key_id: i.data.ssh_key_id,
            ssh_certificate_id: i.data.ssh_certificate_id,
            has_password: i.data.password.as_deref().is_some_and(|p| !p.is_empty()),
            has_totp: i.data.totp_secret.as_deref().is_some_and(|t| !t.is_empty()),
            ssh_id: i.data.ssh_id,
            ssh_id_key_type: i.data.ssh_id_key_type,
            has_bearer_token: i
                .data
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.is_empty()),
            client_certificate_fingerprint: i
                .data
                .client_certificate
                .as_ref()
                .and_then(|c| client_certificate_fingerprint(&c.certificate).ok()),
        },
        None => FlatIdentity::default(),
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupNode {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub parent_id: Option<Uuid>,
    pub sort_order: i32,
    /// Hosts directly inside this group.
    pub host_count: usize,
    /// Sub-groups directly inside this group.
    pub group_count: usize,
    /// The group carries SSH defaults its hosts inherit.
    pub has_config: bool,
    /// User-chosen icon id (`None` = default folder).
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`; `None` = theme colour).
    #[serde(default)]
    pub color: Option<String>,
}

/// Editor model for a group: name, parent and the SSH defaults hosts inherit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupForm {
    pub id: Option<Uuid>,
    pub vault_id: Uuid,
    pub label: String,
    pub parent_id: Option<Uuid>,
    /// User-chosen icon id (`None` = default folder).
    #[serde(default)]
    pub icon: Option<String>,
    /// User-chosen colour (`#rrggbb`; `None` = theme colour).
    #[serde(default)]
    pub color: Option<String>,
    #[serde(flatten)]
    pub defaults: SshDefaultsForm,
}

/// Editor model for a tag: name, colour, priority and the SSH defaults hosts
/// carrying it inherit. Tags rank below groups; see
/// [`labterm_core::store::Store::defaults_layers`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagForm {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    #[serde(default)]
    pub color: Option<String>,
    /// Higher wins when a host's tags set the same field.
    #[serde(default)]
    pub priority: i32,
    #[serde(flatten)]
    pub defaults: SshDefaultsForm,
}

/// SSH defaults a group or tag hands down to its hosts: the part of the
/// group and tag editors they share. Flattened into both forms.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshDefaultsForm {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: String,
    /// `None` keeps the stored password when editing; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<String>,
    /// TOTP secret; `None` keeps the stored one, `Some("")` clears it.
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub ssh_key_id: Option<Uuid>,
    #[serde(default)]
    pub ssh_certificate_id: Option<Uuid>,
    #[serde(default)]
    pub identity_id: Option<Uuid>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub ssh_id: bool,
    #[serde(default)]
    pub ssh_id_key_type: Option<SshIdKeyType>,
    #[serde(default)]
    pub agent_forwarding: bool,
    #[serde(default)]
    pub forward_x11: bool,
    #[serde(default)]
    pub host_chain_id: Option<Uuid>,
    #[serde(default)]
    pub proxy_id: Option<Uuid>,
    #[serde(default)]
    pub env_variables: Vec<(String, String)>,
    #[serde(default)]
    pub keep_alive_interval: Option<u32>,
    #[serde(default)]
    pub timeout: Option<u32>,
    /// OpenID (opkssh) key hosts of the group try first.
    #[serde(default)]
    pub oidc_key_id: Option<Uuid>,
    /// Overlay network (NetBird) hosts of the group are reached through.
    #[serde(default)]
    pub transport_id: Option<Uuid>,
}

/// What a host placed in a group inherits from the group chain. Shown as
/// placeholders / "Inherited" hints in the host editor.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inherited {
    /// Group path root → leaf.
    pub group_path: Vec<String>,
    /// Labels of the host's tags that carry settings, the winner first.
    #[serde(default)]
    pub tags: Vec<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub has_password: bool,
    /// A TOTP secret is inherited (codes typed automatically).
    pub has_totp: bool,
    pub ssh_key_id: Option<Uuid>,
    pub ssh_key_label: Option<String>,
    /// A visible (shared) identity is inherited.
    pub identity_id: Option<Uuid>,
    pub identity_label: Option<String>,
    /// The inherited credentials log in with SSH ID.
    pub ssh_id: bool,
    pub agent_forwarding: bool,
    pub forward_x11: bool,
    pub host_chain_id: Option<Uuid>,
    pub proxy_id: Option<Uuid>,
    pub keep_alive_interval: Option<u32>,
    pub timeout: Option<u32>,
    pub env_variables: Vec<(String, String)>,
    pub oidc_key_id: Option<Uuid>,
    pub transport_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagInfo {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub color: Option<String>,
    /// Hosts carrying the tag.
    pub hosts: usize,
    /// The tag carries SSH defaults its hosts inherit.
    pub has_config: bool,
    /// Order among a host's tags; higher wins.
    pub priority: i32,
}

/// The stored Wake-on-LAN settings for the form's, or none when they say
/// nothing beyond the defaults.
fn clean_wol(
    w: Option<&WolForm>,
    host_id: Option<Uuid>,
) -> Result<Option<labterm_core::model::HostWol>> {
    let Some(w) = w else {
        return Ok(None);
    };
    let broadcast =
        labterm_core::wol::parse_broadcast(w.broadcast.as_deref())?.map(|ip| ip.to_string());
    if w.port == Some(0) {
        return Err(labterm_core::error::CoreError::Invalid("Wake-on-LAN port 0".into()).into());
    }
    if w.via_host_id.is_some() && w.via_host_id == host_id {
        return Err(labterm_core::error::CoreError::Invalid(
            "a host can't wake itself: pick another host to send the packet from".into(),
        )
        .into());
    }
    let out = labterm_core::model::HostWol {
        broadcast,
        port: w.port,
        via_host_id: w.via_host_id,
        before_connect: w.before_connect,
    };
    Ok((out != labterm_core::model::HostWol::default()).then_some(out))
}

/// Newest connection per saved host. Attempts that failed before the
/// session opened don't count as connected.
fn last_connections(store: &Store) -> Result<HashMap<Uuid, OffsetDateTime>> {
    let mut out = HashMap::new();
    for item in store.connections(2000)? {
        if item.data.failure.is_some() {
            continue;
        }
        if let Some(hid) = item.data.host_id {
            let e = out.entry(hid).or_insert(item.created_at);
            if item.created_at > *e {
                *e = item.created_at;
            }
        }
    }
    Ok(out)
}

pub fn cards(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<HostCard>> {
    let hosts: Vec<Entity<Host>> = store.list(vault_id)?;
    let recent = last_connections(store)?;
    // One read of the pins for all rows; `host_id` gives their key.
    let pinned: HashSet<String> = store
        .list::<labterm_core::model::KnownHost>(None)?
        .into_iter()
        .map(|k| k.data.hostname.to_ascii_lowercase())
        .collect();
    let mut visibility = crate::access::Visibility::default();
    let mut out = Vec::with_capacity(hosts.len());
    for h in hosts {
        if !visibility.host(store, &h)? {
            continue;
        }
        let r = store.resolve_host(h.id)?;
        let telnet_only = is_telnet_only(&h.data);
        let webdav_only = is_webdav_only(&h.data);
        let s3_only = is_s3_only(&h.data);
        let serial_only = is_serial_only(&h.data);
        let rdp_primary = is_rdp_primary(&h.data);
        let rdp_port = h.data.rdp.as_ref().map(|d| d.port.unwrap_or(3389));
        let telnet_port = r.telnet.as_ref().map(|t| t.port.unwrap_or(23));
        let s3_url =
            r.s3.as_ref()
                .and_then(|s| labterm_core::s3::display_url(&h.data.address, s).ok());
        let webdav_url = r
            .webdav
            .as_ref()
            .and_then(|w| labterm_core::webdav::share_url(&h.data.address, w).ok())
            .map(|u| u.to_string());
        let port = if telnet_only {
            telnet_port.unwrap_or(23)
        } else if rdp_primary {
            rdp_port.unwrap_or(3389)
        } else if webdav_only {
            webdav_url
                .as_deref()
                .and_then(|u| url::Url::parse(u).ok())
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443)
        } else if s3_only {
            r.s3.as_ref()
                .and_then(|s| s.port.or(if s.http { Some(80) } else { Some(443) }))
                .unwrap_or(443)
        } else {
            r.port()
        };
        let username = if h.data.is_bare() || serial_only {
            String::new()
        } else if rdp_primary {
            match h.data.rdp.as_ref().and_then(|d| d.identity_id) {
                Some(i) => store
                    .get::<Identity>(i)?
                    .map(|i| i.data.username)
                    .unwrap_or_default(),
                None => String::new(),
            }
        } else if webdav_only {
            r.webdav_identity
                .as_ref()
                .map(|i| i.data.username.clone())
                .unwrap_or_default()
        } else if s3_only {
            r.s3_identity
                .as_ref()
                .map(|i| i.data.username.clone())
                .unwrap_or_default()
        } else {
            r.username().unwrap_or_default()
        };
        let protocol = if h.data.is_bare() {
            "none"
        } else if serial_only {
            "serial"
        } else if is_web_only(&h.data) {
            "web"
        } else if telnet_only {
            "telnet"
        } else if rdp_primary {
            "rdp"
        } else if webdav_only {
            "webdav"
        } else if s3_only {
            "s3"
        } else {
            "ssh"
        };
        let own_transport = match h.data.ssh_config_id {
            Some(c) => store.get::<SshConfig>(c)?.and_then(|e| e.data.transport_id),
            None => None,
        };
        // A web-only host's own VPN network is in its Web section, an RDP
        // host's in its RDP section.
        let section_transport = match protocol {
            "web" => h.data.web.as_ref().and_then(|w| w.transport_id),
            "rdp" => h.data.rdp.as_ref().and_then(|d| d.transport_id),
            _ => None,
        };
        let web_transport = match section_transport {
            Some(id) => store.get::<labterm_core::model::Transport>(id)?,
            None => None,
        };
        let vpn = web_transport
            .as_ref()
            .or(r.transport.as_ref())
            .map(|t| HostVpn {
                id: t.id,
                label: t.data.label.clone(),
                provider: t.data.provider.clone(),
                inherited: web_transport.is_none() && own_transport != Some(t.id),
            });
        let web_via = match h.data.web.as_ref().and_then(|w| w.via_host_id) {
            Some(id) => store.get::<Host>(id)?.map(|v| {
                if v.data.label.is_empty() {
                    v.data.address
                } else {
                    v.data.label
                }
            }),
            None => None,
        };
        let mut connect = r.clone();
        store.apply_overlays(&mut connect)?;
        let (credential, credential_unlinked) = if protocol == "ssh" {
            credential_source(store, &r, &connect)?
        } else {
            (None, false)
        };
        let badges = HostBadges {
            credential,
            credential_unlinked,
            auth: if protocol == "ssh" {
                auth_kind(&connect)
            } else {
                None
            },
            overlay: connect.overlay_id.is_some(),
            overlay_paused: connect.overlay_id.is_none() && connect.paused_overlay_id.is_some(),
            jump: protocol == "ssh" && !connect.chain.is_empty(),
            gateway: protocol == "ssh" && connect.gateway_id.is_some(),
            proxy: connect.proxy.is_some(),
            admin_login: protocol == "ssh" && store.admin_identity_for(&connect)?.is_some(),
            host_key_trusted: (protocol == "ssh")
                .then(|| pinned.contains(&labterm_core::hostkey::host_id(&h.data.address, port))),
        };
        out.push(HostCard {
            id: h.id,
            vault_id: h.vault_id,
            label: h.data.label.clone(),
            address: h.data.address.clone(),
            group_id: h.data.group_id,
            group_path: r.group_path,
            protocol: protocol.to_string(),
            username,
            port,
            telnet_port,
            webdav_url,
            s3_url,
            use_mosh: protocol == "ssh" && r.ssh.use_mosh,
            console: r.serial.as_ref().map(SerialForm::of),
            console_summary: r.serial.as_ref().map(serial_summary),
            tags: r.tags,
            os_name: h.data.os_name.clone(),
            icon: h.data.icon.clone(),
            color: h.data.color.clone(),
            ip_version: ip_version_of(&h.data.ip_version),
            extra_addresses: h.data.extra_addresses.clone(),
            notes: h.data.notes.clone(),
            sort_order: h.data.sort_order,
            files_provider: h.data.files_provider,
            updated_at: h.updated_at,
            last_connected: recent.get(&h.id).copied(),
            cloud_provider: h.data.cloud_instance_type.clone(),
            vpn,
            badges,
            web_links: crate::weblinks::views(&h.data.address, &r.web_links),
            web_via,
            docker: h.data.docker.is_some(),
            rdp_port,
            wake: h
                .data
                .mac_address
                .as_deref()
                .is_some_and(|m| !m.trim().is_empty()),
            dirty: h.dirty,
        });
    }
    out.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });
    Ok(out)
}

pub fn groups(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<GroupNode>> {
    let groups: Vec<Entity<Group>> = store.list(vault_id)?;
    let all_hosts: Vec<Entity<Host>> = store.list(vault_id)?;
    let mut visibility = crate::access::Visibility::default();
    let mut hosts = Vec::with_capacity(all_hosts.len());
    for h in &all_hosts {
        if visibility.host(store, h)? {
            hosts.push(h);
        }
    }
    let shown = visibility.groups(store, &groups, &hosts)?;
    let groups: Vec<&Entity<Group>> = groups.iter().filter(|g| shown.contains(&g.id)).collect();
    let mut out: Vec<GroupNode> = groups
        .iter()
        .map(|g| GroupNode {
            host_count: hosts
                .iter()
                .filter(|h| h.data.group_id == Some(g.id))
                .count(),
            group_count: groups
                .iter()
                .filter(|c| c.data.parent_id == Some(g.id))
                .count(),
            has_config: g.data.ssh_config_id.is_some(),
            icon: g.data.icon.clone(),
            color: g.data.color.clone(),
            id: g.id,
            vault_id: g.vault_id,
            label: g.data.label.clone(),
            parent_id: g.data.parent_id,
            sort_order: g.data.sort_order,
        })
        .collect();
    out.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });
    Ok(out)
}

/// The hosts "Connect all" opens for a group: its own hosts, then each
/// sub-group's in tree order, at any depth. Only hosts that open a terminal
/// (SSH or Telnet); file-only hosts are left out.
pub fn connect_all(store: &Store, group_id: Uuid) -> Result<Vec<HostCard>> {
    let group: Entity<Group> = store.require(group_id)?;
    let groups = groups(store, Some(group.vault_id))?;
    let cards = cards(store, Some(group.vault_id))?;
    Ok(connect_all_order(&groups, cards, group_id))
}

fn connect_all_order(groups: &[GroupNode], cards: Vec<HostCard>, root: Uuid) -> Vec<HostCard> {
    let mut by_group: HashMap<Uuid, Vec<HostCard>> = HashMap::new();
    for c in cards {
        if matches!(c.protocol.as_str(), "ssh" | "telnet")
            && let Some(g) = c.group_id
        {
            by_group.entry(g).or_default().push(c);
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut todo = vec![root];
    // Depth first, children in list order (groups() is already sorted);
    // `seen` stops a parent cycle from a sync conflict.
    while let Some(id) = todo.pop() {
        if !seen.insert(id) {
            continue;
        }
        out.extend(by_group.remove(&id).unwrap_or_default());
        let kids: Vec<Uuid> = groups
            .iter()
            .filter(|g| g.parent_id == Some(id))
            .map(|g| g.id)
            .collect();
        todo.extend(kids.into_iter().rev());
    }
    out
}

pub fn tags(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<TagInfo>> {
    let tags: Vec<Entity<Tag>> = store.list(vault_id)?;
    let hosts: Vec<Entity<Host>> = store.list(vault_id)?;
    let mut counts: HashMap<Uuid, usize> = HashMap::new();
    for h in &hosts {
        let mut seen = h.data.tag_ids.clone();
        seen.sort();
        seen.dedup();
        for t in seen {
            *counts.entry(t).or_default() += 1;
        }
    }
    let mut out: Vec<TagInfo> = tags
        .into_iter()
        .map(|t| TagInfo {
            id: t.id,
            vault_id: t.vault_id,
            hosts: counts.get(&t.id).copied().unwrap_or(0),
            label: t.data.label,
            color: t.data.color,
            has_config: t.data.ssh_config_id.is_some(),
            priority: t.data.priority,
        })
        .collect();
    out.sort_by_key(|t| t.label.to_lowercase());
    Ok(out)
}

fn normalize_tag_color(color: Option<String>) -> Result<Option<String>> {
    let Some(c) = color.map(|c| c.trim().to_ascii_lowercase()) else {
        return Ok(None);
    };
    if c.is_empty() {
        return Ok(None);
    }
    let hex = c.strip_prefix('#').unwrap_or(&c);
    if !matches!(hex.len(), 3 | 6) || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(ClientError::invalid("colour must be a hex value"));
    }
    Ok(Some(format!("#{hex}")))
}

/// Rename and/or recolour a tag. Renaming onto an existing label in the same
/// vault merges into that tag instead (Termius does the same).
pub fn tag_update(
    store: &Store,
    id: Uuid,
    label: String,
    color: Option<String>,
) -> Result<TagInfo> {
    let mut tag = store.require::<Tag>(id)?;
    let label = label.trim().to_string();
    if label.is_empty() {
        return Err(ClientError::invalid("tag label is empty"));
    }
    let color = normalize_tag_color(color)?;
    let siblings: Vec<Entity<Tag>> = store.list(Some(tag.vault_id))?;
    if let Some(other) = siblings
        .iter()
        .find(|t| t.id != id && t.data.label.eq_ignore_ascii_case(&label))
    {
        let target = other.id;
        tags_merge(store, &[id], target)?;
        let mut merged = store.require::<Tag>(target)?;
        if color.is_some() && merged.data.color != color {
            merged.data.color = color;
            store.update(target, &merged.data)?;
        }
        return tag_info(store, target);
    }
    if tag.data.label != label || tag.data.color != color {
        tag.data.label = label;
        tag.data.color = color;
        store.update(id, &tag.data)?;
    }
    tag_info(store, id)
}

fn tag_info(store: &Store, id: Uuid) -> Result<TagInfo> {
    let tag = store.require::<Tag>(id)?;
    tags(store, Some(tag.vault_id))?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| ClientError::not_found("tag"))
}

/// Remove a tag and unlink it from every host and key.
pub fn tag_delete(store: &Store, id: Uuid) -> Result<()> {
    let tag = store.require::<Tag>(id)?;
    let hosts: Vec<Entity<Host>> = store.list(Some(tag.vault_id))?;
    for mut h in hosts {
        if h.data.tag_ids.contains(&id) {
            h.data.tag_ids.retain(|t| *t != id);
            store.update(h.id, &h.data)?;
        }
    }
    crate::keyorg::retag(store, tag.vault_id, &[id], None)?;
    delete_defaults(store, tag.data.ssh_config_id)?;
    Ok(store.delete(id)?)
}

/// Fold `sources` into `target`: hosts carrying any source tag get the target
/// tag instead, then the source tags are deleted.
pub fn tags_merge(store: &Store, sources: &[Uuid], target: Uuid) -> Result<TagInfo> {
    let target_tag = store.require::<Tag>(target)?;
    let sources: Vec<Uuid> = sources.iter().copied().filter(|s| *s != target).collect();
    for s in &sources {
        let src = store.require::<Tag>(*s)?;
        if src.vault_id != target_tag.vault_id {
            return Err(ClientError::invalid("tags belong to different vaults"));
        }
    }
    let hosts: Vec<Entity<Host>> = store.list(Some(target_tag.vault_id))?;
    for mut h in hosts {
        if !h.data.tag_ids.iter().any(|t| sources.contains(t)) {
            continue;
        }
        let mut ids: Vec<Uuid> = h
            .data
            .tag_ids
            .iter()
            .copied()
            .map(|t| if sources.contains(&t) { target } else { t })
            .collect();
        let mut seen = HashSet::new();
        ids.retain(|t| seen.insert(*t));
        h.data.tag_ids = ids;
        store.update(h.id, &h.data)?;
    }
    crate::keyorg::retag(store, target_tag.vault_id, &sources, Some(target))?;
    // The target keeps its own settings; the sources' go with them.
    for s in sources {
        delete_defaults(store, store.require::<Tag>(s)?.data.ssh_config_id)?;
        store.delete(s)?;
    }
    tag_info(store, target)
}

/// Load the editor model for an existing host. Inline (hidden) identities are
/// flattened into the form; visible ones are referenced by id.
pub fn form(store: &Store, id: Uuid) -> Result<HostForm> {
    let host = store.require::<Host>(id)?;
    let ssh = match host.data.ssh_config_id {
        Some(c) => store.get::<SshConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let telnet_cfg = match host.data.telnet_config_id {
        Some(c) => store.get::<TelnetConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let webdav_cfg = match host.data.webdav_config_id {
        Some(c) => store.get::<WebDavConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let s3_cfg = match host.data.s3_config_id {
        Some(c) => store.get::<S3Config>(c)?.map(|e| e.data),
        None => None,
    };
    let serial = match host.data.serial_config_id {
        Some(c) => store
            .get::<SerialConfig>(c)?
            .map(|e| SerialForm::of(&e.data)),
        None => None,
    };
    let s3 = match &s3_cfg {
        Some(s) => {
            let login = flatten_identity(store, s.identity_id)?;
            Some(S3Form {
                bucket: s.bucket.clone(),
                region: s.region.clone(),
                port: s.port,
                path: s.path.clone(),
                prefix: s.prefix.clone(),
                http: s.http,
                virtual_host: s.virtual_host,
                tls_server_name: s.tls_server_name.clone(),
                ca_certificate: s.ca_certificate.clone(),
                access_key: login.username,
                secret_key: None,
                identity_id: login.identity_id,
                certificate_fingerprint: s.certificate_fingerprint.clone(),
                has_secret_key: login.has_password,
            })
        }
        None => None,
    };
    let ssh_login = flatten_identity(store, ssh.as_ref().and_then(|s| s.identity_id))?;
    let webdav = match &webdav_cfg {
        Some(w) => {
            let login = flatten_identity(store, w.identity_id)?;
            let (port, path, http) = webdav_fields(w);
            Some(WebDavForm {
                port,
                path,
                http,
                tls_server_name: w.tls_server_name.clone(),
                ca_certificate: w.ca_certificate.clone(),
                username: login.username,
                password: None,
                identity_id: login.identity_id,
                certificate_fingerprint: w.certificate_fingerprint.clone(),
                has_password: login.has_password,
                auth: if login.has_bearer_token {
                    WEBDAV_AUTH_TOKEN.into()
                } else {
                    WEBDAV_AUTH_PASSWORD.into()
                },
                bearer_token: None,
                has_bearer_token: login.has_bearer_token,
                client_certificate: None,
                client_key: None,
                client_certificate_fingerprint: login.client_certificate_fingerprint,
            })
        }
        None => None,
    };
    let telnet = match &telnet_cfg {
        Some(t) => {
            let login = flatten_identity(store, t.identity_id)?;
            Some(TelnetForm {
                port: t.port,
                username: login.username,
                password: None,
                identity_id: login.identity_id,
                color_scheme: t.color_scheme.clone(),
                has_password: login.has_password,
            })
        }
        None => None,
    };
    Ok(HostForm {
        id: Some(host.id),
        vault_id: host.vault_id,
        label: host.data.label,
        address: host.data.address,
        group_id: host.data.group_id,
        // Hosts without any section edit as SSH (older rows living on group
        // or tag defaults), unless they were saved without one on purpose.
        ssh: ssh.is_some()
            || (telnet_cfg.is_none()
                && webdav_cfg.is_none()
                && s3_cfg.is_none()
                && serial.is_none()
                && host.data.web.is_none()
                && host.data.rdp.is_none()
                && !host.data.no_sections),
        port: ssh.as_ref().and_then(|s| s.port),
        username: ssh_login.username,
        password: None,
        totp_secret: None,
        ssh_key_id: ssh_login.ssh_key_id,
        ssh_certificate_id: ssh_login.ssh_certificate_id,
        identity_id: ssh_login.identity_id,
        admin_identity_id: ssh.as_ref().and_then(|s| s.admin_identity_id),
        ssh_id: ssh_login.ssh_id,
        ssh_id_key_type: ssh_login.ssh_id_key_type,
        use_mosh: ssh.as_ref().is_some_and(|s| s.use_mosh),
        mosh_server_command: ssh.as_ref().and_then(|s| s.mosh_server_command.clone()),
        tag_ids: host.data.tag_ids,
        notes: host.data.notes,
        os_name: host.data.os_name,
        mac_address: host.data.mac_address,
        wol: host.data.wol.as_ref().map(|w| WolForm {
            broadcast: w.broadcast.clone(),
            port: w.port,
            via_host_id: w.via_host_id,
            before_connect: w.before_connect,
        }),
        icon: host.data.icon,
        color: host.data.color,
        ip_version: ip_version_of(&host.data.ip_version),
        extra_addresses: host.data.extra_addresses,
        agent_forwarding: ssh.as_ref().is_some_and(|s| s.agent_forwarding),
        forward_x11: ssh.as_ref().is_some_and(|s| s.forward_x11),
        startup_snippet_id: host.data.startup_snippet_id,
        host_chain_id: ssh.as_ref().and_then(|s| s.host_chain_id),
        proxy_id: ssh.as_ref().and_then(|s| s.proxy_id),
        gateway_id: ssh.as_ref().and_then(|s| s.gateway_id),
        telnet,
        webdav,
        s3,
        serial,
        web: host.data.web.as_ref().map(|w| WebForm {
            transport_id: w.transport_id,
            via_host_id: w.via_host_id,
        }),
        docker: host.data.docker.clone(),
        rdp: match &host.data.rdp {
            Some(d) => Some(rdp_form(store, d)?),
            None => None,
        },
        env_variables: ssh
            .as_ref()
            .map(|s| s.env_variables.clone())
            .unwrap_or_default(),
        keep_alive_interval: ssh.as_ref().and_then(|s| s.keep_alive_interval),
        timeout: ssh.as_ref().and_then(|s| s.timeout),
        oidc_key_id: ssh.as_ref().and_then(|s| s.oidc_key_id),
        transport_id: ssh.as_ref().and_then(|s| s.transport_id),
        color_scheme: ssh.as_ref().and_then(|s| s.color_scheme.clone()),
        charset: ssh.as_ref().and_then(|s| s.charset.clone()),
        backspace: host.data.backspace.clone(),
        has_password: ssh_login.has_password,
        has_totp: ssh_login.has_totp,
        files_provider: host.data.files_provider,
        shell_integration: host.data.shell_integration,
    })
}

/// The editor model of a stored RDP section.
fn rdp_form(store: &Store, d: &labterm_core::model::HostRdp) -> Result<RdpForm> {
    let login = flatten_identity(store, d.identity_id)?;
    let domain = match (login.identity_id, d.identity_id) {
        (None, Some(i)) => store.get::<Identity>(i)?.and_then(|i| i.data.domain),
        _ => None,
    };
    Ok(RdpForm {
        port: d.port,
        username: login.username,
        password: None,
        domain,
        identity_id: login.identity_id,
        has_password: login.has_password,
        transport_id: d.transport_id,
        via_host_id: d.via_host_id,
        via_ssh: d.via_ssh,
        security: d.security.clone(),
        width: d.width,
        height: d.height,
        cert_pins: d.cert_pins.clone(),
    })
}

/// The hidden identity an inline config points at, if any.
fn inline_identity_of(
    store: &Store,
    identity_id: Option<Uuid>,
) -> Result<Option<Entity<Identity>>> {
    Ok(match identity_id {
        Some(i) => store.get::<Identity>(i)?.filter(|e| !e.data.is_visible),
        None => None,
    })
}

/// Create or update a host with its inline ssh_config / telnet_config /
/// webdav_config and their hidden identities.
/// The OpenID key of host or group settings: an opkssh key of that vault.
fn check_oidc_key(store: &Store, vault_id: Uuid, id: Option<Uuid>) -> Result<()> {
    let Some(id) = id.filter(|i| !i.is_nil()) else {
        return Ok(());
    };
    match store.get_in::<SshKey>(id, vault_id)? {
        Some(k) if k.data.is_opkssh() => Ok(()),
        _ => Err(ClientError::invalid(
            "the OpenID key must be an opkssh key of the same vault",
        )),
    }
}

/// Set (or clear) the OpenID key a host tries first, keeping the rest of its settings.
pub fn set_oidc_key(store: &Store, host_id: Uuid, key_id: Option<Uuid>) -> Result<HostCard> {
    let mut f = form(store, host_id)?;
    if !f.ssh {
        return Err(ClientError::invalid("only SSH hosts use an OpenID key"));
    }
    f.oidc_key_id = key_id;
    save(store, &f)
}

/// Set (or clear) the network a host is reached through, keeping the rest of its settings.
pub fn set_transport(store: &Store, host_id: Uuid, transport_id: Option<Uuid>) -> Result<HostCard> {
    let mut f = form(store, host_id)?;
    if !f.ssh {
        return Err(ClientError::invalid("only SSH hosts can use a network"));
    }
    f.transport_id = transport_id;
    save(store, &f)
}

/// Set (or clear) the network hosts of a group are reached through.
pub fn set_group_transport(
    store: &Store,
    group_id: Uuid,
    transport_id: Option<Uuid>,
) -> Result<GroupNode> {
    let mut f = group_form(store, group_id)?;
    f.defaults.transport_id = transport_id;
    save_group_form(store, &f)
}

pub fn save(store: &Store, f: &HostForm) -> Result<HostCard> {
    let label = f.label.trim();
    check_oidc_key(store, f.vault_id, f.oidc_key_id)?;
    crate::transports::check(store, f.vault_id, f.transport_id)?;
    // A host may have no section yet: SSH, Telnet and the rest are added
    // later, like any other section.
    let no_sections = !f.ssh
        && f.telnet.is_none()
        && f.webdav.is_none()
        && f.s3.is_none()
        && f.serial.is_none()
        && f.web.is_none()
        && f.rdp.is_none();
    let serial_section = f.serial.as_ref().map(SerialForm::to_config).transpose()?;
    // A console-only device may have no network address at all.
    let console_only = serial_section.is_some()
        && !f.ssh
        && f.telnet.is_none()
        && f.webdav.is_none()
        && f.s3.is_none()
        && f.web.is_none()
        && f.rdp.is_none();
    let docker = f.docker.as_ref().map(crate::docker::clean).transpose()?;
    if docker.is_some() && !f.ssh {
        return Err(ClientError::invalid(
            "the Docker section reads through SSH; add an SSH section first",
        ));
    }
    if let Some(w) = &f.web {
        crate::transports::check(store, f.vault_id, w.transport_id)?;
        check_web_via(store, f.vault_id, f.id, w.via_host_id)?;
    }
    let rdp_section = match &f.rdp {
        Some(r) => Some(clean_rdp_section(store, f.vault_id, f.id, f.ssh, r)?),
        None => None,
    };
    let webdav_section = match &f.webdav {
        Some(w) => Some(clean_webdav_section(w)?),
        None => None,
    };
    let s3_section = match &f.s3 {
        Some(s) => {
            if s.identity_id.is_none() && s.access_key.trim().is_empty() {
                return Err(ClientError::invalid("S3: access key is required"));
            }
            Some(clean_s3_section(s)?)
        }
        None => None,
    };
    let address = f.address.trim();
    if address.is_empty() && !console_only {
        return Err(ClientError::invalid("address is required"));
    }
    if address.is_empty() && label.is_empty() {
        return Err(ClientError::invalid("a console-only host needs a label"));
    }
    if let Some(w) = &webdav_section {
        labterm_core::webdav::share_url(address, w)
            .map_err(|e| ClientError::invalid(format!("WebDAV: {e}")))?;
    }
    if let Some(s) = &s3_section {
        labterm_core::s3::config_for(address, s)
            .map_err(|e| ClientError::invalid(format!("S3: {e}")))?;
    }
    if let Some(gid) = f.group_id {
        let g = store.require::<Group>(gid)?;
        if g.vault_id != f.vault_id {
            return Err(ClientError::invalid("group belongs to another vault"));
        }
    }
    let identity_label = if label.is_empty() { address } else { label };

    let existing = match f.id {
        Some(id) => store.get::<Host>(id)?,
        None => None,
    };
    let existing_ssh = match existing.as_ref().and_then(|h| h.data.ssh_config_id) {
        Some(c) => store.get::<SshConfig>(c)?,
        None => None,
    };
    let existing_telnet = match existing.as_ref().and_then(|h| h.data.telnet_config_id) {
        Some(c) => store.get::<TelnetConfig>(c)?,
        None => None,
    };
    let ssh_inline_identity = inline_identity_of(
        store,
        existing_ssh.as_ref().and_then(|s| s.data.identity_id),
    )?;
    let telnet_inline_identity = inline_identity_of(
        store,
        existing_telnet.as_ref().and_then(|t| t.data.identity_id),
    )?;
    let existing_webdav = match existing.as_ref().and_then(|h| h.data.webdav_config_id) {
        Some(c) => store.get::<WebDavConfig>(c)?,
        None => None,
    };
    let webdav_inline_identity = inline_identity_of(
        store,
        existing_webdav.as_ref().and_then(|w| w.data.identity_id),
    )?;
    let existing_s3 = match existing.as_ref().and_then(|h| h.data.s3_config_id) {
        Some(c) => store.get::<S3Config>(c)?,
        None => None,
    };
    let s3_inline_identity =
        inline_identity_of(store, existing_s3.as_ref().and_then(|s| s.data.identity_id))?;
    let existing_serial = match existing.as_ref().and_then(|h| h.data.serial_config_id) {
        Some(c) => store.get::<SerialConfig>(c)?,
        None => None,
    };
    let serial_config_id = match (serial_section, &existing_serial) {
        (Some(c), Some(e)) => {
            if e.data != c {
                store.update(e.id, &c)?;
            }
            Some(e.id)
        }
        (Some(c), None) => Some(store.insert(f.vault_id, &c)?),
        (None, Some(e)) => {
            store.delete(e.id)?;
            None
        }
        (None, None) => None,
    };

    let ssh_config_id = if f.ssh {
        let identity_id = upsert_identity(
            store,
            f.vault_id,
            ssh_inline_identity.as_ref(),
            &Credentials {
                identity_id: f.identity_id,
                username: &f.username,
                password: f.password.as_deref(),
                totp_secret: f.totp_secret.as_deref(),
                ssh_key_id: f.ssh_key_id,
                ssh_certificate_id: f.ssh_certificate_id,
                ssh_id: f.ssh_id,
                ssh_id_key_type: f.ssh_id_key_type,
                label: identity_label,
                webdav: None,
            },
        )?;
        // Inline ssh_config, keeping fields the form does not edit.
        let mut ssh = existing_ssh
            .as_ref()
            .map(|e| e.data.clone())
            .unwrap_or_default();
        ssh.port = f.port.filter(|p| *p != 0);
        ssh.identity_id = identity_id;
        if let Some(id) = f.admin_identity_id {
            match store.get_in::<Identity>(id, f.vault_id)? {
                Some(i) if i.data.is_admin && i.data.is_visible => {}
                _ => {
                    return Err(ClientError::invalid(
                        "the admin credential must be a credential marked admin in this vault",
                    ));
                }
            }
        }
        ssh.admin_identity_id = f.admin_identity_id;
        ssh.use_mosh = f.use_mosh;
        ssh.mosh_server_command = f
            .mosh_server_command
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_string);
        ssh.agent_forwarding = f.agent_forwarding;
        ssh.forward_x11 = f.forward_x11;
        ssh.host_chain_id = f.host_chain_id;
        ssh.proxy_id = f.proxy_id;
        ssh.gateway_id = f.gateway_id;
        ssh.env_variables = clean_env(&f.env_variables);
        ssh.keep_alive_interval = f.keep_alive_interval.filter(|s| *s > 0);
        ssh.timeout = f.timeout.filter(|s| *s > 0);
        ssh.oidc_key_id = f.oidc_key_id;
        ssh.transport_id = f.transport_id;
        ssh.color_scheme = clean_scheme(&f.color_scheme);
        ssh.charset = clean_scheme(&f.charset).filter(|c| !c.eq_ignore_ascii_case("utf-8"));
        Some(match &existing_ssh {
            Some(e) => {
                store.update(e.id, &ssh)?;
                e.id
            }
            None => store.insert(f.vault_id, &ssh)?,
        })
    } else {
        if let Some(i) = &ssh_inline_identity {
            store.delete(i.id)?;
        }
        if let Some(e) = &existing_ssh {
            store.delete(e.id)?;
        }
        None
    };

    let telnet_config_id = if let Some(tf) = &f.telnet {
        let identity_id = upsert_identity(
            store,
            f.vault_id,
            telnet_inline_identity.as_ref(),
            &Credentials {
                identity_id: tf.identity_id,
                username: &tf.username,
                password: tf.password.as_deref(),
                totp_secret: None,
                ssh_key_id: None,
                ssh_certificate_id: None,
                ssh_id: false,
                ssh_id_key_type: None,
                label: identity_label,
                webdav: None,
            },
        )?;
        let mut t = existing_telnet
            .as_ref()
            .map(|e| e.data.clone())
            .unwrap_or_default();
        t.port = tf.port.filter(|p| *p != 0);
        t.identity_id = identity_id;
        t.color_scheme = clean_scheme(&tf.color_scheme);
        Some(match &existing_telnet {
            Some(e) => {
                store.update(e.id, &t)?;
                e.id
            }
            None => store.insert(f.vault_id, &t)?,
        })
    } else {
        if let Some(i) = &telnet_inline_identity {
            store.delete(i.id)?;
        }
        if let Some(e) = &existing_telnet {
            store.delete(e.id)?;
        }
        None
    };

    // The RDP login: a picked identity, or an inline one with its domain.
    let existing_rdp_inline = inline_identity_of(
        store,
        existing
            .as_ref()
            .and_then(|h| h.data.rdp.as_ref())
            .and_then(|d| d.identity_id),
    )?;
    let rdp_section = match (rdp_section, &f.rdp) {
        (Some(mut section), Some(rf)) => {
            let identity_id = upsert_identity(
                store,
                f.vault_id,
                existing_rdp_inline.as_ref(),
                &Credentials {
                    identity_id: rf.identity_id,
                    username: &rf.username,
                    password: rf.password.as_deref(),
                    totp_secret: None,
                    ssh_key_id: None,
                    ssh_certificate_id: None,
                    ssh_id: false,
                    ssh_id_key_type: None,
                    label: identity_label,
                    webdav: None,
                },
            )?;
            if rf.identity_id.is_none()
                && let Some(id) = identity_id
            {
                let mut i = store.require::<Identity>(id)?;
                let domain = rf
                    .domain
                    .as_deref()
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned);
                if i.data.domain != domain {
                    i.data.domain = domain;
                    store.update(id, &i.data)?;
                }
            }
            section.identity_id = identity_id;
            Some(section)
        }
        _ => {
            if let Some(i) = &existing_rdp_inline {
                store.delete(i.id)?;
            }
            None
        }
    };

    let webdav_config_id = if let (Some(wf), Some(section)) = (&f.webdav, webdav_section) {
        let token_mode = match wf.auth.as_str() {
            WEBDAV_AUTH_TOKEN => true,
            WEBDAV_AUTH_PASSWORD | "" => false,
            other => {
                return Err(ClientError::invalid(format!(
                    "unknown WebDAV auth mode `{other}`"
                )));
            }
        };
        let identity_id = upsert_identity(
            store,
            f.vault_id,
            webdav_inline_identity.as_ref(),
            &Credentials {
                identity_id: wf.identity_id,
                totp_secret: None,
                // Switching modes drops the other mode's secret.
                username: if token_mode { "" } else { &wf.username },
                password: if token_mode {
                    Some("")
                } else {
                    wf.password.as_deref()
                },
                ssh_key_id: None,
                ssh_certificate_id: None,
                ssh_id: false,
                ssh_id_key_type: None,
                label: identity_label,
                webdav: Some(WebDavCredentials {
                    bearer_token: if token_mode {
                        wf.bearer_token.as_deref()
                    } else {
                        Some("")
                    },
                    client_certificate: wf.client_certificate.as_deref(),
                    client_key: wf.client_key.as_deref(),
                }),
            },
        )?;
        let w = WebDavConfig {
            identity_id,
            certificate_fingerprint: clean_fingerprint(&wf.certificate_fingerprint)?,
            ..section
        };
        Some(match &existing_webdav {
            Some(e) => {
                if e.data != w {
                    store.update(e.id, &w)?;
                }
                e.id
            }
            None => store.insert(f.vault_id, &w)?,
        })
    } else {
        if let Some(i) = &webdav_inline_identity {
            store.delete(i.id)?;
        }
        if let Some(e) = &existing_webdav {
            store.delete(e.id)?;
        }
        None
    };

    let s3_config_id = if let (Some(sf), Some(section)) = (&f.s3, s3_section) {
        let identity_id = upsert_identity(
            store,
            f.vault_id,
            s3_inline_identity.as_ref(),
            &Credentials {
                identity_id: sf.identity_id,
                username: &sf.access_key,
                password: sf.secret_key.as_deref(),
                totp_secret: None,
                ssh_key_id: None,
                ssh_certificate_id: None,
                ssh_id: false,
                ssh_id_key_type: None,
                label: identity_label,
                webdav: None,
            },
        )?;
        let s = S3Config {
            identity_id,
            certificate_fingerprint: clean_fingerprint(&sf.certificate_fingerprint)?,
            ..section
        };
        Some(match &existing_s3 {
            Some(e) => {
                if e.data != s {
                    store.update(e.id, &s)?;
                }
                e.id
            }
            None => store.insert(f.vault_id, &s)?,
        })
    } else {
        if let Some(i) = &s3_inline_identity {
            store.delete(i.id)?;
        }
        if let Some(e) = &existing_s3 {
            store.delete(e.id)?;
        }
        None
    };

    let mut host = existing
        .as_ref()
        .map(|e| e.data.clone())
        .unwrap_or_default();
    host.label = if label.is_empty() {
        address.to_string()
    } else {
        label.to_string()
    };
    host.address = address.to_string();
    host.extra_addresses = clean_extra_addresses(address, &f.extra_addresses)?;
    host.group_id = f.group_id;
    host.ssh_config_id = ssh_config_id;
    host.telnet_config_id = telnet_config_id;
    host.webdav_config_id = webdav_config_id;
    host.s3_config_id = s3_config_id;
    host.serial_config_id = serial_config_id;
    host.web = f.web.as_ref().map(|w| labterm_core::model::HostWeb {
        transport_id: w.transport_id,
        via_host_id: w.via_host_id,
    });
    host.docker = docker;
    host.rdp = rdp_section;
    host.no_sections = no_sections;
    host.tag_ids = f.tag_ids.clone();
    host.notes = f.notes.clone();
    host.files_provider = f.files_provider;
    host.shell_integration = f.shell_integration;
    // Detection owns `os_name`; a form loaded before a connection must not
    // erase what the session learned meanwhile.
    if existing.is_none() {
        host.os_name = f.os_name.clone().filter(|s| !s.is_empty());
    }
    host.mac_address = f
        .mac_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(mac) = &host.mac_address {
        labterm_core::wol::parse_mac(mac)?;
    }
    host.wol = clean_wol(f.wol.as_ref(), f.id)?;
    host.icon = clean_icon(&f.icon)?;
    host.color = clean_color(f.color.clone())?;
    host.backspace = clean_scheme(&f.backspace);
    host.ip_version = stored_ip_version(&f.ip_version).to_string();
    host.startup_snippet_id = f.startup_snippet_id;
    let host_id = match &existing {
        Some(e) => {
            store.update(e.id, &host)?;
            e.id
        }
        None => store.insert(f.vault_id, &host)?,
    };

    cards(store, Some(f.vault_id))?
        .into_iter()
        .find(|c| c.id == host_id)
        .ok_or_else(|| ClientError::not_found(format!("host {host_id}")))
}

/// Delete a host together with its inline ssh_config and hidden identity.
pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    let Some(host) = store.get::<Host>(id)? else {
        return Ok(());
    };
    let mut identity_refs = Vec::new();
    if let Some(cid) = host.data.ssh_config_id
        && let Some(cfg) = store.get::<SshConfig>(cid)?
    {
        identity_refs.extend(cfg.data.identity_id);
        store.delete(cfg.id)?;
    }
    if let Some(cid) = host.data.telnet_config_id
        && let Some(cfg) = store.get::<TelnetConfig>(cid)?
    {
        identity_refs.extend(cfg.data.identity_id);
        store.delete(cfg.id)?;
    }
    if let Some(cid) = host.data.webdav_config_id
        && let Some(cfg) = store.get::<WebDavConfig>(cid)?
    {
        identity_refs.extend(cfg.data.identity_id);
        store.delete(cfg.id)?;
    }
    if let Some(cid) = host.data.s3_config_id
        && let Some(cfg) = store.get::<S3Config>(cid)?
    {
        identity_refs.extend(cfg.data.identity_id);
        store.delete(cfg.id)?;
    }
    if let Some(cid) = host.data.serial_config_id
        && store.get::<SerialConfig>(cid)?.is_some()
    {
        store.delete(cid)?;
    }
    identity_refs.extend(host.data.rdp.as_ref().and_then(|d| d.identity_id));
    for iid in identity_refs {
        if let Some(i) = store.get::<Identity>(iid)?
            && !i.data.is_visible
        {
            store.delete(i.id)?;
        }
    }
    for hs in store.list::<HostSnippet>(Some(host.vault_id))? {
        if hs.data.host_id == id {
            store.delete(hs.id)?;
        }
    }
    store.delete(id)?;
    Ok(())
}

/// Credentials as edited in a host / group form.
struct Credentials<'a> {
    identity_id: Option<Uuid>,
    username: &'a str,
    password: Option<&'a str>,
    /// `None` keeps the stored TOTP secret, `Some("")` clears it.
    totp_secret: Option<&'a str>,
    ssh_key_id: Option<Uuid>,
    ssh_certificate_id: Option<Uuid>,
    ssh_id: bool,
    ssh_id_key_type: Option<SshIdKeyType>,
    label: &'a str,
    /// WebDAV-only secrets; `None` for SSH / Telnet logins.
    webdav: Option<WebDavCredentials<'a>>,
}

/// Token and client certificate of a WebDAV login. Each `None` keeps the
/// stored value, `Some("")` clears it.
struct WebDavCredentials<'a> {
    bearer_token: Option<&'a str>,
    client_certificate: Option<&'a str>,
    client_key: Option<&'a str>,
}

impl WebDavCredentials<'_> {
    fn resolve(
        &self,
        existing: Option<&Identity>,
    ) -> Result<(Option<String>, Option<ClientCertificate>)> {
        let token = match self.bearer_token.map(str::trim) {
            Some("") => None,
            Some(t) => Some(t.to_string()),
            None => existing.and_then(|e| e.bearer_token.clone()),
        };
        let cert = match (self.client_certificate.map(str::trim), self.client_key) {
            (Some(""), _) => None,
            (Some(c), Some(k)) => {
                let k = k.trim();
                if k.is_empty() {
                    return Err(ClientError::invalid(
                        "client certificate: a private key is required",
                    ));
                }
                labterm_core::webdav::ClientIdentity::from_pem(c, k)
                    .map_err(|e| ClientError::invalid(e.to_string()))?;
                Some(ClientCertificate {
                    certificate: c.to_string(),
                    private_key: k.to_string(),
                })
            }
            (Some(c), None) => {
                // A new certificate for the stored key (renewal).
                let Some(k) = existing
                    .and_then(|e| e.client_certificate.as_ref())
                    .map(|c| c.private_key.clone())
                else {
                    return Err(ClientError::invalid(
                        "client certificate: a private key is required",
                    ));
                };
                labterm_core::webdav::ClientIdentity::from_pem(c, &k)
                    .map_err(|e| ClientError::invalid(e.to_string()))?;
                Some(ClientCertificate {
                    certificate: c.to_string(),
                    private_key: k,
                })
            }
            (None, _) => existing.and_then(|e| e.client_certificate.clone()),
        };
        Ok((token, cert))
    }
}

/// Check a TOTP secret (`otpauth://` URI or base32) before storing it.
pub fn normalize_totp_secret(raw: &str) -> Result<String> {
    labterm_core::ssh::totp::normalize_secret(raw).map_err(|e| ClientError::invalid(e.to_string()))
}

/// Point at a visible identity, or create / update / drop the inline hidden
/// one. Returns the identity the config should reference.
fn upsert_identity(
    store: &Store,
    vault_id: Uuid,
    existing_inline: Option<&Entity<Identity>>,
    c: &Credentials<'_>,
) -> Result<Option<Uuid>> {
    if let Some(vis) = c.identity_id {
        let i = store.require::<Identity>(vis)?;
        if !i.data.is_visible {
            return Err(ClientError::invalid("identity is not selectable"));
        }
        if i.vault_id != vault_id {
            return Err(ClientError::invalid("identity belongs to another vault"));
        }
        if let Some(old) = existing_inline {
            store.delete(old.id)?;
        }
        return Ok(Some(vis));
    }
    // A certificate implies its key; picking one without a key selects that key.
    let mut ssh_key_id = c.ssh_key_id;
    if let Some(cid) = c.ssh_certificate_id {
        let cert = store.require::<SshCertificate>(cid)?;
        if cert.vault_id != vault_id {
            return Err(ClientError::invalid("certificate belongs to another vault"));
        }
        match (cert.data.ssh_key_id, ssh_key_id) {
            (Some(ck), Some(k)) if ck != k => {
                return Err(ClientError::invalid(
                    "certificate was issued for a different key",
                ));
            }
            (Some(ck), None) => ssh_key_id = Some(ck),
            _ => {}
        }
    }
    if let Some(k) = ssh_key_id {
        let key = store.require::<SshKey>(k)?;
        if key.vault_id != vault_id {
            return Err(ClientError::invalid("SSH key belongs to another vault"));
        }
    }
    let username = c.username.trim().to_string();
    let password = match (c.password, existing_inline) {
        (Some(""), _) => None,
        (Some(p), _) => Some(p.to_string()),
        (None, Some(old)) => old.data.password.clone(),
        (None, None) => None,
    };
    let totp_secret = match (c.totp_secret, existing_inline) {
        (Some(""), _) => None,
        (Some(t), _) => Some(normalize_totp_secret(t)?),
        (None, Some(old)) => old.data.totp_secret.clone(),
        (None, None) => None,
    };
    let (bearer_token, client_certificate) = match &c.webdav {
        Some(w) => w.resolve(existing_inline.map(|e| &e.data))?,
        None => (None, None),
    };
    if username.is_empty()
        && password.is_none()
        && totp_secret.is_none()
        && ssh_key_id.is_none()
        && !c.ssh_id
        && bearer_token.is_none()
        && client_certificate.is_none()
    {
        if let Some(old) = existing_inline {
            store.delete(old.id)?;
        }
        return Ok(None);
    }
    let data = Identity {
        external_id: None,
        label: c.label.to_string(),
        username,
        password,
        ssh_key_id,
        ssh_certificate_id: c.ssh_certificate_id.filter(|_| ssh_key_id.is_some()),
        is_visible: false,
        ssh_id: c.ssh_id,
        ssh_id_key_type: c.ssh_id_key_type.filter(|_| c.ssh_id),
        bearer_token,
        client_certificate,
        totp_secret,
        is_admin: false,
        per_member: false,
        domain: existing_inline.and_then(|e| e.data.domain.clone()),
    };
    Ok(Some(match existing_inline {
        Some(old) => {
            store.update(old.id, &data)?;
            old.id
        }
        None => store.insert(vault_id, &data)?,
    }))
}

fn clean_env(env: &[(String, String)]) -> Vec<(String, String)> {
    env.iter()
        .map(|(k, v)| (k.trim().to_string(), v.clone()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

fn require_same_vault<T: labterm_core::model::Payload>(
    store: &Store,
    id: Option<Uuid>,
    vault_id: Uuid,
    what: &str,
) -> Result<()> {
    if let Some(id) = id.filter(|i| !i.is_nil()) {
        let e = store.require::<T>(id)?;
        if e.vault_id != vault_id {
            return Err(ClientError::invalid(format!(
                "{what} belongs to another vault"
            )));
        }
    }
    Ok(())
}

/// Ancestors of `group_id` (excluding itself), nearest first.
fn ancestors(groups: &[Entity<Group>], group_id: Uuid) -> Vec<Uuid> {
    let mut out = Vec::new();
    let mut cursor = groups
        .iter()
        .find(|g| g.id == group_id)
        .and_then(|g| g.data.parent_id);
    while let Some(gid) = cursor {
        if out.len() > 64 || out.contains(&gid) {
            break;
        }
        out.push(gid);
        cursor = groups
            .iter()
            .find(|g| g.id == gid)
            .and_then(|g| g.data.parent_id);
    }
    out
}

fn check_parent(
    store: &Store,
    vault_id: Uuid,
    id: Option<Uuid>,
    parent_id: Option<Uuid>,
) -> Result<()> {
    let Some(pid) = parent_id else {
        return Ok(());
    };
    if Some(pid) == id {
        return Err(ClientError::invalid("a group cannot be its own parent"));
    }
    let parent = store.require::<Group>(pid)?;
    if parent.vault_id != vault_id {
        return Err(ClientError::invalid(
            "parent group belongs to another vault",
        ));
    }
    if let Some(id) = id {
        let all: Vec<Entity<Group>> = store.list(Some(vault_id))?;
        if ancestors(&all, pid).contains(&id) {
            return Err(ClientError::invalid(
                "cannot move a group inside its own sub-group",
            ));
        }
    }
    Ok(())
}

fn group_node(store: &Store, vault_id: Uuid, gid: Uuid) -> Result<GroupNode> {
    groups(store, Some(vault_id))?
        .into_iter()
        .find(|g| g.id == gid)
        .ok_or_else(|| ClientError::not_found(format!("group {gid}")))
}

/// Rename / re-parent a group, keeping its SSH defaults.
pub fn save_group(
    store: &Store,
    vault_id: Uuid,
    id: Option<Uuid>,
    label: &str,
    parent_id: Option<Uuid>,
) -> Result<GroupNode> {
    let label = label.trim();
    if label.is_empty() {
        return Err(ClientError::invalid("group name is required"));
    }
    check_parent(store, vault_id, id, parent_id)?;
    let mut data = match id {
        Some(id) => store.require::<Group>(id)?.data,
        None => Group::default(),
    };
    data.label = label.to_string();
    data.parent_id = parent_id;
    let gid = match id {
        Some(id) => {
            store.update(id, &data)?;
            id
        }
        None => store.insert(vault_id, &data)?,
    };
    group_node(store, vault_id, gid)
}

/// Group as the editor sees it: name, parent and its own SSH defaults
/// (not what it inherits from parents — see [`inherited`]).
pub fn group_form(store: &Store, id: Uuid) -> Result<GroupForm> {
    let g = store.require::<Group>(id)?;
    Ok(GroupForm {
        id: Some(g.id),
        vault_id: g.vault_id,
        label: g.data.label,
        parent_id: g.data.parent_id,
        icon: g.data.icon,
        color: g.data.color,
        defaults: load_defaults(store, g.data.ssh_config_id)?,
    })
}

/// Tag as the editor sees it: name, colour, priority and its SSH defaults.
pub fn tag_form(store: &Store, id: Uuid) -> Result<TagForm> {
    let t = store.require::<Tag>(id)?;
    Ok(TagForm {
        id: t.id,
        vault_id: t.vault_id,
        label: t.data.label,
        color: t.data.color,
        priority: t.data.priority,
        defaults: load_defaults(store, t.data.ssh_config_id)?,
    })
}

/// The SSH defaults stored in `ssh_config_id`, as the editors show them:
/// an inline (hidden) identity is flattened, a visible one is referenced.
fn load_defaults(store: &Store, ssh_config_id: Option<Uuid>) -> Result<SshDefaultsForm> {
    let ssh = match ssh_config_id {
        Some(c) => store.get::<SshConfig>(c)?.map(|e| e.data),
        None => None,
    }
    .unwrap_or_default();
    let identity = match ssh.identity_id {
        Some(i) => store.get::<Identity>(i)?,
        None => None,
    };
    let (identity_id, inline) = match identity {
        Some(i) if i.data.is_visible => (Some(i.id), None),
        Some(i) => (None, Some(i.data)),
        None => (None, None),
    };
    Ok(SshDefaultsForm {
        port: ssh.port,
        username: inline
            .as_ref()
            .map(|i| i.username.clone())
            .unwrap_or_default(),
        password: None,
        totp_secret: None,
        has_password: inline.as_ref().is_some_and(|i| i.password.is_some()),
        has_totp: inline.as_ref().is_some_and(|i| i.totp_secret.is_some()),
        ssh_key_id: inline.as_ref().and_then(|i| i.ssh_key_id),
        ssh_certificate_id: inline.as_ref().and_then(|i| i.ssh_certificate_id),
        identity_id,
        ssh_id: inline.as_ref().is_some_and(|i| i.ssh_id),
        ssh_id_key_type: inline.as_ref().and_then(|i| i.ssh_id_key_type),
        agent_forwarding: ssh.agent_forwarding,
        forward_x11: ssh.forward_x11,
        host_chain_id: ssh.host_chain_id,
        proxy_id: ssh.proxy_id,
        env_variables: ssh.env_variables,
        keep_alive_interval: ssh.keep_alive_interval,
        timeout: ssh.timeout,
        oidc_key_id: ssh.oidc_key_id,
        transport_id: ssh.transport_id,
    })
}

/// Write the SSH defaults of a group or tag. Returns the config id to store
/// on the owner (`None` when nothing is set, and the old config is gone).
/// Fields the editors do not show (charset, mosh…) are kept.
fn save_defaults(
    store: &Store,
    vault_id: Uuid,
    existing_config_id: Option<Uuid>,
    f: &SshDefaultsForm,
    label: &str,
) -> Result<Option<Uuid>> {
    check_oidc_key(store, vault_id, f.oidc_key_id)?;
    crate::transports::check(store, vault_id, f.transport_id)?;
    require_same_vault::<HostChain>(store, f.host_chain_id, vault_id, "host chain")?;
    require_same_vault::<Proxy>(store, f.proxy_id, vault_id, "proxy")?;
    let existing_ssh = match existing_config_id {
        Some(c) => store.get::<SshConfig>(c)?,
        None => None,
    };
    let existing_inline = match existing_ssh.as_ref().and_then(|s| s.data.identity_id) {
        Some(i) => store.get::<Identity>(i)?.filter(|e| !e.data.is_visible),
        None => None,
    };
    let identity_id = upsert_identity(
        store,
        vault_id,
        existing_inline.as_ref(),
        &Credentials {
            identity_id: f.identity_id,
            username: &f.username,
            password: f.password.as_deref(),
            totp_secret: f.totp_secret.as_deref(),
            ssh_key_id: f.ssh_key_id,
            ssh_certificate_id: f.ssh_certificate_id,
            ssh_id: f.ssh_id,
            ssh_id_key_type: f.ssh_id_key_type,
            label,
            webdav: None,
        },
    )?;

    let mut ssh = existing_ssh
        .as_ref()
        .map(|e| e.data.clone())
        .unwrap_or_default();
    ssh.port = f.port.filter(|p| *p != 0);
    ssh.identity_id = identity_id;
    ssh.agent_forwarding = f.agent_forwarding;
    ssh.forward_x11 = f.forward_x11;
    ssh.host_chain_id = f.host_chain_id;
    ssh.proxy_id = f.proxy_id;
    ssh.env_variables = clean_env(&f.env_variables);
    ssh.keep_alive_interval = f.keep_alive_interval.filter(|s| *s > 0);
    ssh.timeout = f.timeout.filter(|s| *s > 0);
    ssh.oidc_key_id = f.oidc_key_id;
    ssh.transport_id = f.transport_id;
    let empty = ssh == SshConfig::default();
    Ok(match (&existing_ssh, empty) {
        (Some(e), true) => {
            store.delete(e.id)?;
            None
        }
        (Some(e), false) => {
            store.update(e.id, &ssh)?;
            Some(e.id)
        }
        (None, true) => None,
        (None, false) => Some(store.insert(vault_id, &ssh)?),
    })
}

/// Delete a group's or tag's SSH defaults with their inline identity.
fn delete_defaults(store: &Store, ssh_config_id: Option<Uuid>) -> Result<()> {
    if let Some(cid) = ssh_config_id
        && let Some(cfg) = store.get::<SshConfig>(cid)?
    {
        if let Some(iid) = cfg.data.identity_id
            && let Some(i) = store.get::<Identity>(iid)?
            && !i.data.is_visible
        {
            store.delete(i.id)?;
        }
        store.delete(cfg.id)?;
    }
    Ok(())
}

/// Create or update a group together with the SSH defaults its hosts inherit.
pub fn save_group_form(store: &Store, f: &GroupForm) -> Result<GroupNode> {
    let label = f.label.trim();
    if label.is_empty() {
        return Err(ClientError::invalid("group name is required"));
    }
    check_parent(store, f.vault_id, f.id, f.parent_id)?;

    let existing = match f.id {
        Some(id) => store.get::<Group>(id)?,
        None => None,
    };
    let ssh_config_id = save_defaults(
        store,
        f.vault_id,
        existing.as_ref().and_then(|g| g.data.ssh_config_id),
        &f.defaults,
        label,
    )?;

    let mut data = existing
        .as_ref()
        .map(|e| e.data.clone())
        .unwrap_or_default();
    data.label = label.to_string();
    data.parent_id = f.parent_id;
    data.icon = clean_icon(&f.icon)?;
    data.color = clean_color(f.color.clone())?;
    data.ssh_config_id = ssh_config_id;
    let gid = match &existing {
        Some(e) => {
            store.update(e.id, &data)?;
            e.id
        }
        None => store.insert(f.vault_id, &data)?,
    };
    group_node(store, f.vault_id, gid)
}

/// Update a tag's name, colour, priority and the SSH defaults its hosts
/// inherit. Renaming onto another tag's label merges, as [`tag_update`] does.
pub fn save_tag_form(store: &Store, f: &TagForm) -> Result<TagInfo> {
    let existing = store.require::<Tag>(f.id)?;
    if existing.vault_id != f.vault_id {
        return Err(ClientError::invalid("tag belongs to another vault"));
    }
    let label = f.label.trim().to_string();
    if label.is_empty() {
        return Err(ClientError::invalid("tag label is empty"));
    }
    let ssh_config_id = save_defaults(
        store,
        f.vault_id,
        existing.data.ssh_config_id,
        &f.defaults,
        &label,
    )?;
    let mut data = existing.data.clone();
    data.ssh_config_id = ssh_config_id;
    data.priority = f.priority.clamp(-1000, 1000);
    if data.ssh_config_id != existing.data.ssh_config_id || data.priority != existing.data.priority
    {
        store.update(f.id, &data)?;
    }
    tag_update(store, f.id, label, f.color.clone())
}

/// Delete a group; its hosts, web links, clusters and sub-groups move to the parent.
pub fn delete_group(store: &Store, id: Uuid) -> Result<()> {
    let Some(g) = store.get::<Group>(id)? else {
        return Ok(());
    };
    let hosts: Vec<Entity<Host>> = store.list(Some(g.vault_id))?;
    for mut h in hosts.into_iter().filter(|h| h.data.group_id == Some(id)) {
        h.data.group_id = g.data.parent_id;
        store.update(h.id, &h.data)?;
    }
    let clusters: Vec<Entity<Cluster>> = store.list(Some(g.vault_id))?;
    for mut c in clusters.into_iter().filter(|c| c.data.group_id == Some(id)) {
        c.data.group_id = g.data.parent_id;
        store.update(c.id, &c.data)?;
    }
    let links: Vec<Entity<WebLinkItem>> = store.list(Some(g.vault_id))?;
    for mut w in links.into_iter().filter(|w| w.data.group_id == Some(id)) {
        w.data.group_id = g.data.parent_id;
        store.update(w.id, &w.data)?;
    }
    let groups: Vec<Entity<Group>> = store.list(Some(g.vault_id))?;
    for mut c in groups.into_iter().filter(|c| c.data.parent_id == Some(id)) {
        c.data.parent_id = g.data.parent_id;
        store.update(c.id, &c.data)?;
    }
    delete_defaults(store, g.data.ssh_config_id)?;
    store.delete(id)?;
    Ok(())
}

/// Delete a group with everything inside it (hosts, web links, clusters and sub-groups).
pub fn delete_group_recursive(store: &Store, id: Uuid) -> Result<()> {
    let Some(g) = store.get::<Group>(id)? else {
        return Ok(());
    };
    let groups: Vec<Entity<Group>> = store.list(Some(g.vault_id))?;
    let hosts: Vec<Entity<Host>> = store.list(Some(g.vault_id))?;
    let clusters: Vec<Entity<Cluster>> = store.list(Some(g.vault_id))?;
    let links: Vec<Entity<WebLinkItem>> = store.list(Some(g.vault_id))?;
    // Children before parents, so a failure never leaves orphans.
    for gid in group_subtree(&groups, id).into_iter().rev() {
        for h in hosts.iter().filter(|h| h.data.group_id == Some(gid)) {
            delete(store, h.id)?;
        }
        for c in clusters.iter().filter(|c| c.data.group_id == Some(gid)) {
            store.delete(c.id)?;
        }
        for w in links.iter().filter(|w| w.data.group_id == Some(gid)) {
            store.delete(w.id)?;
        }
        delete_group(store, gid)?;
    }
    Ok(())
}

/// `root` and every group below it, parents first. Each group shows once,
/// so a parent cycle from a sync conflict ends the walk instead of looping.
fn group_subtree(groups: &[Entity<Group>], root: Uuid) -> Vec<Uuid> {
    let mut seen = HashSet::from([root]);
    let mut out = vec![root];
    let mut next = 0;
    while let Some(&id) = out.get(next) {
        next += 1;
        for c in groups.iter().filter(|c| c.data.parent_id == Some(id)) {
            if seen.insert(c.id) {
                out.push(c.id);
            }
        }
    }
    out
}

/// What hosts inside `group_id` inherit (ignoring tags).
pub fn inherited(store: &Store, group_id: Option<Uuid>) -> Result<Inherited> {
    let Some(gid) = group_id else {
        return Ok(Inherited::default());
    };
    let vault = store.require::<Group>(gid)?.vault_id;
    inherited_for(store, vault, Some(gid), &[])
}

/// What a host in `group_id` carrying `tag_ids` inherits from its group
/// chain and tags (groups win over tags). Tags from another vault are
/// ignored, as the resolver ignores them.
pub fn inherited_for(
    store: &Store,
    vault_id: Uuid,
    group_id: Option<Uuid>,
    tag_ids: &[Uuid],
) -> Result<Inherited> {
    if let Some(gid) = group_id
        && store.require::<Group>(gid)?.vault_id != vault_id
    {
        return Err(ClientError::invalid("group belongs to another vault"));
    }
    let d = store.resolve_defaults(vault_id, group_id, tag_ids)?;
    let ssh = d.ssh;
    let group_path = d.group_path;
    let identity = match ssh.identity_id {
        Some(i) => store.get::<Identity>(i)?,
        None => None,
    };
    let key_id = identity.as_ref().and_then(|i| i.data.ssh_key_id);
    let key_label = match key_id {
        Some(k) => store.get::<SshKey>(k)?.map(|k| k.data.label),
        None => None,
    };
    let (identity_id, identity_label) = match &identity {
        Some(i) if i.data.is_visible => (Some(i.id), Some(i.data.label.clone())),
        _ => (None, None),
    };
    // Same fall-through as the resolver: an identity without a username
    // logs in with the nearest one a lower layer sets.
    let username = match &identity {
        Some(i) if !i.data.username.is_empty() => Some(i.data.username.clone()),
        Some(i) if i.data.ssh_id => None,
        _ => d.username,
    };
    Ok(Inherited {
        group_path,
        tags: d.tags,
        port: ssh.port,
        username,
        has_password: identity.as_ref().is_some_and(|i| i.data.password.is_some()),
        has_totp: identity
            .as_ref()
            .is_some_and(|i| i.data.totp_secret.is_some()),
        ssh_key_id: key_id,
        ssh_key_label: key_label,
        identity_id,
        identity_label,
        ssh_id: identity.as_ref().is_some_and(|i| i.data.ssh_id),
        agent_forwarding: ssh.agent_forwarding,
        forward_x11: ssh.forward_x11,
        host_chain_id: ssh.host_chain_id,
        proxy_id: ssh.proxy_id,
        keep_alive_interval: ssh.keep_alive_interval,
        timeout: ssh.timeout,
        env_variables: ssh.env_variables,
        oidc_key_id: ssh.oidc_key_id,
        transport_id: ssh.transport_id,
    })
}

fn copy_label(label: &str) -> String {
    format!("{label} copy")
}

/// Ids of the referenced entities that exist in `vault_id`; the rest are
/// dropped so a copy never points at another vault's data.
fn keep_if_in_vault<T: labterm_core::model::Payload>(
    store: &Store,
    id: Option<Uuid>,
    vault_id: Uuid,
) -> Result<Option<Uuid>> {
    Ok(match id {
        // "None" on purpose is valid in every vault.
        Some(id) if id.is_nil() => Some(id),
        Some(id) => store
            .get::<T>(id)?
            .filter(|e| e.vault_id == vault_id)
            .map(|e| e.id),
        None => None,
    })
}

/// Tags of the source host recreated (by label) in the target vault.
pub(crate) fn tags_in_vault(store: &Store, tag_ids: &[Uuid], vault_id: Uuid) -> Result<Vec<Uuid>> {
    let mut out = Vec::new();
    let mut existing: Vec<Entity<Tag>> = store.list(Some(vault_id))?;
    for tid in tag_ids {
        let Some(src) = store.get::<Tag>(*tid)? else {
            continue;
        };
        if src.vault_id == vault_id {
            out.push(src.id);
            continue;
        }
        let id = match existing
            .iter()
            .find(|t| t.data.label.eq_ignore_ascii_case(&src.data.label))
        {
            Some(t) => t.id,
            None => {
                let id = store.insert(vault_id, &src.data)?;
                existing.push(Entity {
                    id,
                    vault_id,
                    version: 0,
                    updated_at: OffsetDateTime::now_utc(),
                    dirty: false,
                    data: src.data.clone(),
                });
                id
            }
        };
        out.push(id);
    }
    Ok(out)
}

/// Copy a host (with its inline SSH / Telnet config and hidden identity) into
/// `vault_id` / `group_id`. Shared references (visible identity, key, chain,
/// proxy, snippet) are kept only when they live in the target vault; a visible
/// identity from another vault is flattened into an inline copy.
/// What travels with a host copied into another vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyCredentials {
    /// Username, password and key go along; keys missing from the target
    /// vault are copied there too (`copied_keys` dedupes across a batch).
    Shared,
    /// Address, settings and tags only — everyone supplies their own login.
    Personal,
}

fn copy_host(
    store: &Store,
    id: Uuid,
    vault_id: Uuid,
    group_id: Option<Uuid>,
    label: Option<String>,
) -> Result<Uuid> {
    copy_host_with(
        store,
        id,
        vault_id,
        group_id,
        label,
        CopyCredentials::Shared,
        &mut HashMap::new(),
    )
}

fn copy_host_with(
    store: &Store,
    id: Uuid,
    vault_id: Uuid,
    group_id: Option<Uuid>,
    label: Option<String>,
    creds: CopyCredentials,
    copied_keys: &mut HashMap<Uuid, Uuid>,
) -> Result<Uuid> {
    let src = store.require::<Host>(id)?;
    let mut f = form(store, id)?;
    let same_vault = src.vault_id == vault_id;
    f.id = None;
    f.vault_id = vault_id;
    f.group_id = group_id;
    f.label = label.unwrap_or_else(|| src.data.label.clone());
    f.password = None;

    // Inline credentials: read the stored identities so the passwords travel.
    let ssh = match src.data.ssh_config_id {
        Some(c) => store.get::<SshConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let telnet = match src.data.telnet_config_id {
        Some(c) => store.get::<TelnetConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let webdav = match src.data.webdav_config_id {
        Some(c) => store.get::<WebDavConfig>(c)?.map(|e| e.data),
        None => None,
    };
    let s3 = match src.data.s3_config_id {
        Some(c) => store.get::<S3Config>(c)?.map(|e| e.data),
        None => None,
    };
    if let Some(i) = load_identity(store, ssh.as_ref().and_then(|s| s.identity_id))? {
        if i.data.is_visible && i.vault_id == vault_id {
            f.identity_id = Some(i.id);
        } else if i.data.is_visible && creds == CopyCredentials::Shared {
            // A shared identity travels as a shared identity (its key too).
            let copied = keychain::copy_identity_to_vault(store, i.id, vault_id, false)?;
            if let (Some(src), Some(dst)) = (i.data.ssh_key_id, copied.ssh_key_id) {
                copied_keys.insert(src, dst);
            }
            f.identity_id = Some(copied.id);
        } else {
            f.identity_id = None;
            f.username = i.data.username.clone();
            f.password = i.data.password.clone();
            f.ssh_key_id = i.data.ssh_key_id;
            f.ssh_id = i.data.ssh_id;
            f.ssh_id_key_type = i.data.ssh_id_key_type;
        }
    }
    if let Some(tf) = f.telnet.as_mut()
        && let Some(i) = load_identity(store, telnet.as_ref().and_then(|t| t.identity_id))?
    {
        if i.data.is_visible && i.vault_id == vault_id {
            tf.identity_id = Some(i.id);
        } else {
            tf.identity_id = None;
            tf.username = i.data.username.clone();
            tf.password = i.data.password.clone();
        }
    }
    if let Some(wf) = f.webdav.as_mut()
        && let Some(i) = load_identity(store, webdav.as_ref().and_then(|w| w.identity_id))?
    {
        if i.data.is_visible && i.vault_id == vault_id {
            wf.identity_id = Some(i.id);
        } else {
            wf.identity_id = None;
            wf.username = i.data.username.clone();
            wf.password = i.data.password.clone();
        }
    }
    if let Some(sf) = f.s3.as_mut()
        && let Some(i) = load_identity(store, s3.as_ref().and_then(|s| s.identity_id))?
    {
        if i.data.is_visible && i.vault_id == vault_id {
            sf.identity_id = Some(i.id);
        } else {
            sf.identity_id = None;
            sf.access_key = i.data.username.clone();
            sf.secret_key = i.data.password.clone();
        }
    }
    let rdp_identity = src.data.rdp.as_ref().and_then(|d| d.identity_id);
    if let Some(rf) = f.rdp.as_mut()
        && let Some(i) = load_identity(store, rdp_identity)?
    {
        if i.data.is_visible && i.vault_id == vault_id {
            rf.identity_id = Some(i.id);
        } else {
            rf.identity_id = None;
            rf.username = i.data.username.clone();
            rf.password = i.data.password.clone();
            rf.domain = i.data.domain.clone();
        }
    }
    if let Some(rf) = f.rdp.as_mut()
        && !same_vault
    {
        rf.transport_id = None;
        rf.via_host_id = None;
    }
    if creds == CopyCredentials::Personal {
        f.username = String::new();
        f.password = None;
        f.ssh_key_id = None;
        f.identity_id = None;
        f.ssh_id = false;
        f.ssh_id_key_type = None;
        if let Some(tf) = f.telnet.as_mut() {
            tf.username = String::new();
            tf.password = None;
            tf.identity_id = None;
        }
        if let Some(wf) = f.webdav.as_mut() {
            wf.username = String::new();
            wf.password = None;
            wf.identity_id = None;
        }
        if let Some(sf) = f.s3.as_mut() {
            sf.access_key = String::new();
            sf.secret_key = None;
            sf.identity_id = None;
        }
        if let Some(rf) = f.rdp.as_mut() {
            rf.username = String::new();
            rf.password = None;
            rf.domain = None;
            rf.identity_id = None;
        }
    }
    if !same_vault {
        f.ssh_key_id = match f.ssh_key_id {
            Some(kid) if creds == CopyCredentials::Shared => Some(
                match keep_if_in_vault::<SshKey>(store, Some(kid), vault_id)? {
                    Some(k) => k,
                    None => match copied_keys.get(&kid) {
                        Some(k) => *k,
                        None => {
                            let k = keychain::copy_to_vault(store, kid, vault_id, false)?.id;
                            copied_keys.insert(kid, k);
                            k
                        }
                    },
                },
            ),
            other => keep_if_in_vault::<SshKey>(store, other, vault_id)?,
        };
        f.host_chain_id = keep_if_in_vault::<HostChain>(store, f.host_chain_id, vault_id)?;
        f.proxy_id = keep_if_in_vault::<Proxy>(store, f.proxy_id, vault_id)?;
        f.startup_snippet_id = keep_if_in_vault::<Snippet>(store, f.startup_snippet_id, vault_id)?;
        f.tag_ids = tags_in_vault(store, &f.tag_ids, vault_id)?;
    }
    let card = save(store, &f)?;
    // Fields the form does not carry (charset, mosh, colours…) travel raw.
    if let Some(mut s) = ssh.filter(|_| f.ssh)
        && let Some(cid) = store.require::<Host>(card.id)?.data.ssh_config_id
        && let Some(saved) = store.get::<SshConfig>(cid)?
    {
        s.identity_id = saved.data.identity_id;
        s.host_chain_id = saved.data.host_chain_id;
        s.proxy_id = saved.data.proxy_id;
        if !same_vault {
            s.port_knocking_id = None;
        }
        store.update(cid, &s)?;
    }
    Ok(card.id)
}

fn load_identity(store: &Store, id: Option<Uuid>) -> Result<Option<Entity<Identity>>> {
    Ok(match id {
        Some(i) => store.get::<Identity>(i)?,
        None => None,
    })
}

/// Duplicate a host next to the original ("<label> copy").
pub fn duplicate(store: &Store, id: Uuid) -> Result<HostCard> {
    let src = store.require::<Host>(id)?;
    let new_id = copy_host(
        store,
        id,
        src.vault_id,
        src.data.group_id,
        Some(copy_label(&src.data.label)),
    )?;
    cards(store, Some(src.vault_id))?
        .into_iter()
        .find(|c| c.id == new_id)
        .ok_or_else(|| ClientError::not_found(format!("host {new_id}")))
}

/// Move hosts into a group (or to the top level) of the same vault.
pub fn move_hosts(store: &Store, ids: &[Uuid], group_id: Option<Uuid>) -> Result<()> {
    let group = match group_id {
        Some(g) => Some(store.require::<Group>(g)?),
        None => None,
    };
    for id in ids {
        let mut h = store.require::<Host>(*id)?;
        if let Some(g) = &group
            && g.vault_id != h.vault_id
        {
            return Err(ClientError::invalid("group belongs to another vault"));
        }
        if h.data.group_id != group_id {
            h.data.group_id = group_id;
            store.update(h.id, &h.data)?;
        }
    }
    Ok(())
}

/// Copy hosts into another vault (top level of that vault). Returns new ids.
/// See [`crate::vaultmove`], which also moves whole groups.
pub fn copy_to_vault(
    store: &Store,
    ids: &[Uuid],
    vault_id: Uuid,
    creds: CopyCredentials,
) -> Result<Vec<Uuid>> {
    transfer(
        store,
        ids,
        vault_id,
        creds,
        crate::vaultmove::TransferMode::Copy,
    )
}

/// Move hosts into another vault: copy, then delete the originals.
pub fn move_to_vault(
    store: &Store,
    ids: &[Uuid],
    vault_id: Uuid,
    creds: CopyCredentials,
) -> Result<Vec<Uuid>> {
    transfer(
        store,
        ids,
        vault_id,
        creds,
        crate::vaultmove::TransferMode::Move,
    )
}

fn transfer(
    store: &Store,
    ids: &[Uuid],
    vault_id: Uuid,
    creds: CopyCredentials,
    mode: crate::vaultmove::TransferMode,
) -> Result<Vec<Uuid>> {
    let out = crate::vaultmove::apply(
        store,
        &crate::vaultmove::TransferRequest {
            host_ids: ids.to_vec(),
            group_ids: Vec::new(),
            vault_id,
            group_id: None,
            mode,
            with_credentials: creds == CopyCredentials::Shared,
        },
    )?;
    Ok(out.hosts.into_iter().map(|p| p.to).collect())
}

/// Deep-copy a group (SSH defaults, sub-groups and hosts) next to the original.
pub fn duplicate_group(store: &Store, id: Uuid) -> Result<GroupNode> {
    let src = store.require::<Group>(id)?;
    let new_id = copy_group_tree(
        store,
        id,
        src.data.parent_id,
        Some(copy_label(&src.data.label)),
    )?;
    group_node(store, src.vault_id, new_id)
}

fn copy_group_tree(
    store: &Store,
    id: Uuid,
    parent_id: Option<Uuid>,
    label: Option<String>,
) -> Result<Uuid> {
    copy_group_node(store, id, parent_id, label, &mut HashSet::new())
}

// `seen` holds the source groups already copied: a parent cycle from a sync
// conflict would otherwise copy the same groups without end.
fn copy_group_node(
    store: &Store,
    id: Uuid,
    parent_id: Option<Uuid>,
    label: Option<String>,
    seen: &mut HashSet<Uuid>,
) -> Result<Uuid> {
    seen.insert(id);
    let src = store.require::<Group>(id)?;
    let mut f = group_form(store, id)?;
    f.id = None;
    f.parent_id = parent_id;
    if let Some(l) = label {
        f.label = l;
    }
    if f.defaults.identity_id.is_none()
        && let Some(cid) = src.data.ssh_config_id
        && let Some(cfg) = store.get::<SshConfig>(cid)?
        && let Some(iid) = cfg.data.identity_id
        && let Some(i) = store.get::<Identity>(iid)?
    {
        f.defaults.password = i.data.password.clone();
    }
    let new_id = save_group_form(store, &f)?.id;
    let hosts: Vec<Entity<Host>> = store.list(Some(src.vault_id))?;
    for h in hosts.iter().filter(|h| h.data.group_id == Some(id)) {
        copy_host(store, h.id, src.vault_id, Some(new_id), None)?;
    }
    let clusters: Vec<Entity<Cluster>> = store.list(Some(src.vault_id))?;
    let inside: Vec<_> = clusters
        .into_iter()
        .filter(|c| c.data.group_id == Some(id))
        .collect();
    if !inside.is_empty() {
        crate::clusters::check_group(store, Some(new_id))?;
    }
    for c in inside {
        store.insert(
            src.vault_id,
            &Cluster {
                group_id: Some(new_id),
                ..c.data
            },
        )?;
    }
    let links: Vec<Entity<WebLinkItem>> = store.list(Some(src.vault_id))?;
    let inside: Vec<_> = links
        .into_iter()
        .filter(|w| w.data.group_id == Some(id))
        .collect();
    if !inside.is_empty() {
        crate::webitems::check_group(store, Some(new_id))?;
    }
    for w in inside {
        store.insert(
            src.vault_id,
            &WebLinkItem {
                group_id: Some(new_id),
                ..w.data
            },
        )?;
    }
    let groups: Vec<Entity<Group>> = store.list(Some(src.vault_id))?;
    for g in groups.iter().filter(|g| g.data.parent_id == Some(id)) {
        if !seen.contains(&g.id) {
            copy_group_node(store, g.id, Some(new_id), None, seen)?;
        }
    }
    Ok(new_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).expect("store")
    }

    fn new_form(vault_id: Uuid) -> HostForm {
        HostForm {
            rdp: None,
            charset: None,
            backspace: None,
            id: None,
            vault_id,
            label: "prod".into(),
            address: "10.0.0.1".into(),
            group_id: None,
            ssh: true,
            port: Some(2222),
            username: "deploy".into(),
            password: Some("s3cret".into()),
            ssh_key_id: None,
            ssh_certificate_id: None,
            identity_id: None,
            admin_identity_id: None,
            ssh_id: false,
            ssh_id_key_type: None,
            use_mosh: false,
            mosh_server_command: None,
            tag_ids: vec![],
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
            env_variables: vec![],
            keep_alive_interval: None,
            timeout: None,
            oidc_key_id: None,
            transport_id: None,
            color_scheme: None,
            has_password: false,
            has_totp: false,
            files_provider: false,
            shell_integration: None,
            totp_secret: None,
        }
    }

    #[test]
    fn connect_all_walks_sub_groups_in_tree_order_and_skips_file_hosts() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let prod = save_group(&s, vault, None, "prod", None).unwrap().id;
        let web = save_group(&s, vault, None, "web", Some(prod)).unwrap().id;
        let db = save_group(&s, vault, None, "db", Some(prod)).unwrap().id;
        let deep = save_group(&s, vault, None, "replicas", Some(db))
            .unwrap()
            .id;
        let other = save_group(&s, vault, None, "other", None).unwrap().id;
        let host = |label: &str, group: Uuid| {
            let mut f = new_form(vault);
            f.label = label.into();
            f.group_id = Some(group);
            save(&s, &f).unwrap();
        };
        host("lb", prod);
        host("web-1", web);
        host("db-1", db);
        host("db-2", deep);
        host("elsewhere", other);
        let mut files = new_form(vault);
        files.label = "share".into();
        files.group_id = Some(web);
        files.ssh = false;
        files.webdav = Some(Default::default());
        let _ = save(&s, &files);

        let labels: Vec<String> = connect_all(&s, prod)
            .unwrap()
            .into_iter()
            .map(|c| c.label)
            .collect();
        // Sub-groups sort A-Z at equal sort order: db (with replicas) before web.
        assert_eq!(labels, ["lb", "db-1", "db-2", "web-1"]);
        assert!(connect_all(&s, other).unwrap().len() == 1);
    }

    #[test]
    fn shell_integration_override_round_trips_and_defaults_to_follow() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        assert_eq!(form(&s, card.id).unwrap().shell_integration, None);

        let mut f = form(&s, card.id).unwrap();
        f.shell_integration = Some(false);
        save(&s, &f).unwrap();
        assert_eq!(form(&s, card.id).unwrap().shell_integration, Some(false));

        // Hosts serialized before the field existed follow the setting, and
        // a host that follows it does not carry the key.
        let stored = s.require::<Host>(card.id).unwrap();
        let mut json = serde_json::to_value(&stored.data).unwrap();
        assert_eq!(json["shell_integration"], serde_json::Value::Bool(false));
        json.as_object_mut().unwrap().remove("shell_integration");
        let legacy: Host = serde_json::from_value(json).unwrap();
        assert_eq!(legacy.shell_integration, None);
        assert!(
            !serde_json::to_string(&legacy)
                .unwrap()
                .contains("shell_integration")
        );
    }

    #[test]
    fn files_provider_round_trips_and_defaults_off() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        assert!(!card.files_provider);

        let mut f = form(&s, card.id).unwrap();
        f.files_provider = true;
        let card = save(&s, &f).unwrap();
        assert!(card.files_provider);
        assert!(form(&s, card.id).unwrap().files_provider);

        // Hosts serialized before the field existed deserialize as hidden.
        let stored = s.require::<Host>(card.id).unwrap();
        let mut json = serde_json::to_value(&stored.data).unwrap();
        assert_eq!(json["files_provider"], serde_json::Value::Bool(true));
        json.as_object_mut().unwrap().remove("files_provider");
        let legacy: Host = serde_json::from_value(json).unwrap();
        assert!(!legacy.files_provider);
        assert!(
            !serde_json::to_string(&legacy)
                .unwrap()
                .contains("files_provider")
        );
    }

    #[test]
    fn save_creates_inline_config_and_identity() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        assert_eq!(card.username, "deploy");
        assert_eq!(card.port, 2222);
        assert_eq!(card.protocol, "ssh");

        let f = form(&s, card.id).unwrap();
        assert!(f.has_password);
        assert!(f.password.is_none());
        assert_eq!(f.username, "deploy");

        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1);
        assert!(!identities[0].data.is_visible);
    }

    #[test]
    fn edit_keeps_password_unless_cleared() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        let mut f = form(&s, card.id).unwrap();
        f.username = "ops".into();
        save(&s, &f).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.identity.unwrap().data.password.as_deref(), Some("s3cret"));

        f.password = Some(String::new());
        save(&s, &f).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.identity.unwrap().data.password, None);
    }

    #[test]
    fn group_inheritance_shows_in_card() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let cfg_id = s
            .insert(
                vault,
                &SshConfig {
                    port: Some(2200),
                    ..Default::default()
                },
            )
            .unwrap();
        let g = save_group(&s, vault, None, "dc1", None).unwrap();
        let mut gdata = s.require::<Group>(g.id).unwrap().data;
        gdata.ssh_config_id = Some(cfg_id);
        s.update(g.id, &gdata).unwrap();

        let mut f = new_form(vault);
        f.group_id = Some(g.id);
        f.port = None;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.port, 2200);
        assert_eq!(card.group_path, vec!["dc1".to_string()]);
        assert_eq!(groups(&s, Some(vault)).unwrap()[0].host_count, 1);

        delete_group(&s, g.id).unwrap();
        let card = cards(&s, Some(vault)).unwrap().remove(0);
        assert_eq!(card.group_id, None);
        assert_eq!(card.port, 22);
    }

    #[test]
    fn transport_set_on_group_or_host_and_cleared_on_delete() {
        use labterm_core::model::Transport;
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let net = crate::transports::save(
            &s,
            vault,
            None,
            Transport {
                label: "home".into(),
                provider: "netbird".into(),
                management_url: None,
                setup_key: Some("example-setup-key".into()),
                direct_first: false,
                idle_secs: None,
            },
        )
        .unwrap();
        let g = save_group(&s, vault, None, "dc1", None).unwrap();
        set_group_transport(&s, g.id, Some(net.id)).unwrap();
        let mut f = new_form(vault);
        f.group_id = Some(g.id);
        let card = save(&s, &f).unwrap();
        // Inherited from the group, not set on the host itself.
        assert_eq!(form(&s, card.id).unwrap().transport_id, None);
        assert_eq!(
            inherited(&s, Some(g.id)).unwrap().transport_id,
            Some(net.id)
        );
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.transport.map(|t| t.id), Some(net.id));
        let badge = |s: &Store| {
            cards(s, Some(vault))
                .unwrap()
                .into_iter()
                .find(|c| c.id == card.id)
                .unwrap()
                .vpn
        };
        assert_eq!(
            badge(&s),
            Some(HostVpn {
                id: net.id,
                label: "home".into(),
                provider: "netbird".into(),
                inherited: true,
            })
        );

        // Editing the host elsewhere keeps the choice; deleting the network
        // makes hosts connect directly again.
        set_transport(&s, card.id, Some(net.id)).unwrap();
        let mut f = form(&s, card.id).unwrap();
        f.label = "renamed".into();
        save(&s, &f).unwrap();
        assert_eq!(form(&s, card.id).unwrap().transport_id, Some(net.id));
        assert_eq!(badge(&s).map(|v| v.inherited), Some(false));
        crate::transports::delete(&s, net.id).unwrap();
        assert_eq!(form(&s, card.id).unwrap().transport_id, None);
        assert!(s.resolve_host(card.id).unwrap().transport.is_none());
        assert_eq!(badge(&s), None);

        // An id that is no network of this vault is refused.
        assert!(set_transport(&s, card.id, Some(Uuid::new_v4())).is_err());
    }

    #[test]
    fn explicit_none_overrides_what_the_group_sets() {
        use labterm_core::model::Transport;
        use labterm_proto::entities::EXPLICIT_NONE;
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let net = crate::transports::save(
            &s,
            vault,
            None,
            Transport {
                label: "home".into(),
                provider: "netbird".into(),
                management_url: None,
                setup_key: Some("example-setup-key".into()),
                direct_first: false,
                idle_secs: None,
            },
        )
        .unwrap();
        let proxy = s
            .insert(
                vault,
                &Proxy {
                    kind: "socks5".into(),
                    host: "proxy.example.com".into(),
                    port: 1080,
                    ..Default::default()
                },
            )
            .unwrap();
        let jump = save(&s, &new_form(vault)).unwrap();
        let chain = s
            .insert(
                vault,
                &HostChain {
                    label: "via jump".into(),
                    host_ids: vec![jump.id],
                },
            )
            .unwrap();
        let g = save_group(&s, vault, None, "dc1", None).unwrap();
        let mut gf = group_form(&s, g.id).unwrap();
        gf.defaults.transport_id = Some(net.id);
        gf.defaults.proxy_id = Some(proxy);
        gf.defaults.host_chain_id = Some(chain);
        save_group_form(&s, &gf).unwrap();

        // A sub-group says "none" for the network only.
        let sub = save_group(&s, vault, None, "lan", Some(g.id)).unwrap();
        let mut sf = group_form(&s, sub.id).unwrap();
        sf.defaults.transport_id = Some(EXPLICIT_NONE);
        save_group_form(&s, &sf).unwrap();
        assert_eq!(
            group_form(&s, sub.id).unwrap().defaults.transport_id,
            Some(EXPLICIT_NONE)
        );
        let inh = inherited(&s, Some(sub.id)).unwrap();
        assert_eq!(inh.transport_id, None);
        assert_eq!(inh.proxy_id, Some(proxy));

        let mut f = new_form(vault);
        f.group_id = Some(g.id);
        f.proxy_id = Some(EXPLICIT_NONE);
        f.host_chain_id = Some(EXPLICIT_NONE);
        let card = save(&s, &f).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert!(r.proxy.is_none() && r.chain.is_empty());
        assert_eq!(r.ssh.proxy_id, None);
        assert_eq!(r.ssh.host_chain_id, None);
        // The network still comes from the group.
        assert_eq!(r.transport.map(|t| t.id), Some(net.id));
        let back = form(&s, card.id).unwrap();
        assert_eq!(back.proxy_id, Some(EXPLICIT_NONE));
        assert_eq!(back.host_chain_id, Some(EXPLICIT_NONE));

        set_transport(&s, card.id, Some(EXPLICIT_NONE)).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert!(r.transport.is_none());
        let vpn = cards(&s, Some(vault))
            .unwrap()
            .into_iter()
            .find(|c| c.id == card.id)
            .unwrap()
            .vpn;
        assert_eq!(vpn, None);

        // Moving the host under the sub-group keeps its own choices.
        move_hosts(&s, &[card.id], Some(sub.id)).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert!(r.transport.is_none() && r.proxy.is_none() && r.chain.is_empty());

        // Back to "inherit": the group's values apply again.
        let mut f = form(&s, card.id).unwrap();
        f.group_id = Some(g.id);
        f.proxy_id = None;
        f.host_chain_id = None;
        f.transport_id = None;
        save(&s, &f).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.proxy.map(|p| p.id), Some(proxy));
        assert_eq!(r.chain.len(), 1);
        assert_eq!(r.transport.map(|t| t.id), Some(net.id));
    }

    #[test]
    fn explicit_none_survives_copy_to_another_vault() {
        use labterm_proto::entities::EXPLICIT_NONE;
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let other = Uuid::new_v4();
        s.upsert_vault(
            other,
            labterm_core::store::LocalVaultKind::Personal,
            "other",
            None,
            labterm_proto::vault::VaultRole::Manager,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let mut f = new_form(vault);
        f.proxy_id = Some(EXPLICIT_NONE);
        f.host_chain_id = Some(EXPLICIT_NONE);
        f.transport_id = Some(EXPLICIT_NONE);
        f.oidc_key_id = Some(EXPLICIT_NONE);
        let card = save(&s, &f).unwrap();
        let ids = copy_to_vault(&s, &[card.id], other, CopyCredentials::Shared).unwrap();
        let back = form(&s, ids[0]).unwrap();
        assert_eq!(back.proxy_id, Some(EXPLICIT_NONE));
        assert_eq!(back.host_chain_id, Some(EXPLICIT_NONE));
        assert_eq!(back.transport_id, Some(EXPLICIT_NONE));
        assert_eq!(back.oidc_key_id, Some(EXPLICIT_NONE));
        assert!(s.resolve_host(ids[0]).unwrap().ssh.oidc_key_id.is_none());
    }

    #[test]
    fn host_cards_carry_connection_badges() {
        use labterm_core::model::KnownHost;
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        let badges = |s: &Store| {
            cards(s, Some(vault))
                .unwrap()
                .into_iter()
                .find(|c| c.id == card.id)
                .unwrap()
                .badges
        };
        let b = badges(&s);
        assert_eq!(b.auth.as_deref(), Some("password"));
        assert_eq!(b.host_key_trusted, Some(false));
        assert!(!b.jump && !b.gateway && !b.proxy && !b.overlay);

        s.insert(
            vault,
            &KnownHost {
                hostname: "[10.0.0.1]:2222".into(),
                key_type: "ssh-ed25519".into(),
                public_key: "AAAA".into(),
                fingerprint: "SHA256:example".into(),
            },
        )
        .unwrap();
        assert_eq!(badges(&s).host_key_trusted, Some(true));
    }

    #[test]
    fn host_cards_show_where_the_login_comes_from() {
        use labterm_core::model::{HostOverlay, SshConfig, SshKey};
        use labterm_core::store::LocalVaultKind;
        use labterm_proto::entities::OVERLAY_SCOPE_CREDENTIAL;
        let s = store();
        let mk = |kind, name: &str| {
            let id = Uuid::new_v4();
            s.upsert_vault(
                id,
                kind,
                name,
                (kind == LocalVaultKind::Team).then(Uuid::new_v4),
                labterm_proto::vault::VaultRole::Editor,
                Some(&SymmetricKey::generate()),
                1,
            )
            .unwrap();
            id
        };
        let team = mk(LocalVaultKind::Team, "Lab");
        let personal = mk(LocalVaultKind::Personal, "Personal");
        let member = s
            .insert(
                team,
                &Identity {
                    label: "Ops login".into(),
                    per_member: true,
                    is_visible: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let cfg = s
            .insert(
                team,
                &SshConfig {
                    identity_id: Some(member),
                    ..Default::default()
                },
            )
            .unwrap();
        let host = s
            .insert(
                team,
                &Host {
                    label: "db".into(),
                    address: "db.example.com".into(),
                    ssh_config_id: Some(cfg),
                    ..Default::default()
                },
            )
            .unwrap();
        let badges = || {
            cards(&s, Some(team))
                .unwrap()
                .into_iter()
                .find(|c| c.id == host)
                .unwrap()
                .badges
        };
        let b = badges();
        assert!(b.credential_unlinked);
        let c = b.credential.unwrap();
        assert_eq!(c.vault_kind, "team");
        assert_eq!(c.member_label.as_deref(), Some("Ops login"));

        let key = s
            .insert(
                personal,
                &SshKey {
                    label: "k".into(),
                    private_key: "PRIVATE".into(),
                    key_type: "ed25519".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let mine = s
            .insert(
                personal,
                &Identity {
                    label: "YubiKey".into(),
                    ssh_key_id: Some(key),
                    is_visible: true,
                    ..Default::default()
                },
            )
            .unwrap();
        s.insert(
            personal,
            &HostOverlay {
                target_vault_id: team,
                scope: OVERLAY_SCOPE_CREDENTIAL.into(),
                target_id: Some(member),
                identity_id: Some(mine),
                ..Default::default()
            },
        )
        .unwrap();
        let b = badges();
        assert!(!b.credential_unlinked && b.overlay);
        let c = b.credential.unwrap();
        assert_eq!(c.label.as_deref(), Some("YubiKey"));
        assert_eq!((c.vault_id, c.vault_kind.as_str()), (personal, "personal"));
        assert_eq!(c.member_label.as_deref(), Some("Ops login"));

        // The Keychain shows the link from both ends.
        let theirs = crate::keychain::identities(&s, Some(team)).unwrap();
        assert_eq!(theirs[0].linked_label.as_deref(), Some("YubiKey"));
        let ours = crate::keychain::identities(&s, Some(personal)).unwrap();
        assert_eq!(ours[0].linked_to, vec!["Lab · Ops login".to_string()]);
    }

    #[test]
    fn advanced_ssh_fields_round_trip() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.env_variables = vec![
            ("TERM".into(), "xterm".into()),
            ("  ".into(), "dropped".into()),
        ];
        f.keep_alive_interval = Some(30);
        f.timeout = Some(0);
        let card = save(&s, &f).unwrap();
        let f = form(&s, card.id).unwrap();
        assert_eq!(
            f.env_variables,
            vec![("TERM".to_string(), "xterm".to_string())]
        );
        assert_eq!(f.keep_alive_interval, Some(30));
        assert_eq!(f.timeout, None);
        assert!(f.ssh);
        assert!(f.telnet.is_none());
    }

    #[test]
    fn telnet_section_lives_next_to_ssh() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.telnet = Some(TelnetForm {
            port: None,
            username: "admin".into(),
            password: Some("tel".into()),
            ..TelnetForm::default()
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.port, 2222);
        assert_eq!(card.username, "deploy");
        assert_eq!(card.telnet_port, Some(23));
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 2, "one hidden identity per section");

        let f = form(&s, card.id).unwrap();
        assert!(f.ssh);
        let t = f.telnet.clone().expect("telnet section");
        assert_eq!(t.username, "admin");
        assert!(t.has_password);
        assert!(t.password.is_none());
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "ssh");
        assert!(r.telnet.is_some());

        // Removing the Telnet section drops its config and hidden identity.
        let mut f = f;
        f.telnet = None;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.telnet_port, None);
        let telnets: Vec<Entity<TelnetConfig>> = s.list(Some(vault)).unwrap();
        assert!(telnets.is_empty());
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1);
    }

    #[test]
    fn telnet_only_hosts_resolve_as_telnet() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.telnet = Some(TelnetForm {
            port: Some(2323),
            username: "admin".into(),
            ..TelnetForm::default()
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "telnet");
        assert_eq!(card.port, 2323);
        assert_eq!(card.telnet_port, Some(2323));
        assert_eq!(card.username, "admin");
        let sshs: Vec<Entity<SshConfig>> = s.list(Some(vault)).unwrap();
        assert!(sshs.is_empty());
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1, "the SSH login is not kept");

        let mut f = form(&s, card.id).unwrap();
        assert!(!f.ssh);
        assert_eq!(f.username, "");
        // Adding SSH back makes it the primary protocol again.
        f.ssh = true;
        f.username = "deploy".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.port, 22);
        assert_eq!(card.username, "deploy");
        assert_eq!(card.telnet_port, Some(2323));

        // Without any section it is a host with no connection yet.
        f.ssh = false;
        f.telnet = None;
        assert_eq!(save(&s, &f).unwrap().protocol, "none");
        delete(&s, card.id).unwrap();
        let telnets: Vec<Entity<TelnetConfig>> = s.list(Some(vault)).unwrap();
        assert!(telnets.is_empty());
    }

    #[test]
    fn hosts_may_start_without_sections() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.address = "192.0.2.30".into();
        f.ssh = false;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "none");
        assert_eq!(card.username, "");
        assert!(!card.use_mosh);
        let sshs: Vec<Entity<SshConfig>> = s.list(Some(vault)).unwrap();
        assert!(sshs.is_empty());
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "none", "a bare host does not connect as SSH");

        // It stays without sections when edited again.
        let back = form(&s, card.id).unwrap();
        assert!(!back.ssh);
        assert!(back.telnet.is_none());

        // SSH added later makes it an ordinary SSH host.
        let mut f = back;
        f.ssh = true;
        f.username = "deploy".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.username, "deploy");
        assert!(!s.require::<Host>(card.id).unwrap().data.no_sections);

        // Telnet alone, then nothing again.
        let mut f = form(&s, card.id).unwrap();
        f.ssh = false;
        f.telnet = Some(TelnetForm::default());
        assert_eq!(save(&s, &f).unwrap().protocol, "telnet");
        f.telnet = None;
        assert_eq!(save(&s, &f).unwrap().protocol, "none");
    }

    #[test]
    fn older_hosts_without_sections_stay_ssh() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        // A row from before sections were optional (or another client):
        // no section and no flag. It lives on group or tag SSH defaults.
        let id = s
            .insert(
                vault,
                &Host {
                    label: "old".into(),
                    address: "192.0.2.31".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let card = cards(&s, Some(vault))
            .unwrap()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(s.resolve_host(id).unwrap().protocol(), "ssh");
        let f = form(&s, id).unwrap();
        assert!(f.ssh, "it edits as SSH, so saving keeps it SSH");
        assert_eq!(save(&s, &f).unwrap().protocol, "ssh");
    }

    #[test]
    fn web_only_hosts() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let jump = save(&s, &new_form(vault)).unwrap();

        let mut f = new_form(vault);
        f.address = "192.0.2.20".into();
        f.ssh = false;
        f.web = Some(WebForm {
            transport_id: None,
            via_host_id: Some(jump.id),
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "web");
        let back = form(&s, card.id).unwrap();
        assert!(!back.ssh);
        assert_eq!(back.web.unwrap().via_host_id, Some(jump.id));
        #[cfg(feature = "webproxy")]
        assert_eq!(
            crate::webproxy::web_via(&s, card.id).unwrap().map(|v| v.0),
            Some(jump.id)
        );

        // Not through itself, nor through a host without SSH.
        let mut own = form(&s, card.id).unwrap();
        own.web = Some(WebForm {
            transport_id: None,
            via_host_id: Some(card.id),
        });
        assert!(save(&s, &own).is_err());
        own.web = Some(WebForm {
            transport_id: None,
            via_host_id: Some(jump.id),
        });
        // A Web section next to SSH keeps the host an SSH host.
        own.ssh = true;
        assert_eq!(save(&s, &own).unwrap().protocol, "ssh");
    }

    fn rdp(username: &str) -> RdpForm {
        RdpForm {
            username: username.into(),
            password: Some("pw".into()),
            domain: Some(" EXAMPLE ".into()),
            ..RdpForm::default()
        }
    }

    #[test]
    fn rdp_only_hosts_open_their_desktop() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.address = "192.0.2.30".into();
        f.ssh = false;
        f.rdp = Some(RdpForm {
            port: Some(3390),
            ..rdp("alice")
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "rdp");
        assert_eq!(card.port, 3390);
        assert_eq!(card.rdp_port, Some(3390));
        assert_eq!(card.username, "alice");
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "rdp");
        assert!(!r.host.data.is_bare());

        // The login is an inline identity with its domain on it.
        let back = form(&s, card.id).unwrap();
        assert!(!back.ssh);
        let rf = back.rdp.clone().unwrap();
        assert_eq!(rf.username, "alice");
        assert!(rf.has_password);
        assert_eq!(rf.password, None);
        assert_eq!(rf.domain.as_deref(), Some("EXAMPLE"));
        let iid = r.host.data.rdp.as_ref().unwrap().identity_id.unwrap();
        let i = s.require::<Identity>(iid).unwrap();
        assert!(!i.data.is_visible);
        assert_eq!(i.data.password.as_deref(), Some("pw"));

        // Saving the form again keeps the password.
        save(&s, &back).unwrap();
        let i = s.require::<Identity>(iid).unwrap();
        assert_eq!(i.data.password.as_deref(), Some("pw"));
        assert_eq!(i.data.domain.as_deref(), Some("EXAMPLE"));

        // Next to SSH, SSH stays primary; the RDP port is still on the card.
        let mut both = form(&s, card.id).unwrap();
        both.ssh = true;
        let c = save(&s, &both).unwrap();
        assert_eq!(c.protocol, "ssh");
        assert_eq!(c.rdp_port, Some(3390));

        // Removing the section drops its login; the last one leaves a bare host.
        let mut none = form(&s, card.id).unwrap();
        none.ssh = false;
        none.rdp = None;
        assert_eq!(save(&s, &none).unwrap().protocol, "none");
        assert!(s.get::<Identity>(iid).unwrap().is_none());
    }

    #[test]
    fn rdp_section_checks_its_settings() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.rdp = Some(RdpForm {
            security: "kerberos".into(),
            ..rdp("bob")
        });
        assert!(save(&s, &f).is_err(), "unknown security");
        f.rdp = Some(RdpForm {
            width: Some(1280),
            ..rdp("bob")
        });
        assert!(save(&s, &f).is_err(), "width without height");
        f.rdp = Some(RdpForm {
            width: Some(100),
            height: Some(100),
            ..rdp("bob")
        });
        assert!(save(&s, &f).is_err(), "too small");
        f.rdp = Some(RdpForm {
            via_ssh: true,
            ..rdp("bob")
        });
        assert!(save(&s, &f).is_err(), "through SSH needs an SSH section");
        f.rdp = Some(RdpForm {
            cert_pins: vec!["not a pin".into()],
            ..rdp("bob")
        });
        assert!(save(&s, &f).is_err(), "bad pin");

        let pin = {
            use base64::Engine;
            format!(
                "sha256/{}",
                base64::engine::general_purpose::STANDARD.encode([7u8; 32])
            )
        };
        f.ssh = true;
        f.rdp = Some(RdpForm {
            via_ssh: true,
            width: Some(1280),
            height: Some(800),
            security: "nla".into(),
            cert_pins: vec![pin.clone(), pin.clone()],
            ..rdp("bob")
        });
        let card = save(&s, &f).unwrap();
        let d = s.require::<Host>(card.id).unwrap().data.rdp.unwrap();
        assert_eq!((d.width, d.height), (Some(1280), Some(800)));
        assert_eq!(d.cert_pins, vec![pin], "pins are deduplicated");
        assert!(d.via_ssh);
        assert_eq!(d.security, "nla");
    }

    #[test]
    fn rdp_login_travels_with_a_copy() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.rdp = Some(rdp("carol"));
        let card = save(&s, &f).unwrap();
        let copy = duplicate(&s, card.id).unwrap();
        assert_eq!(copy.protocol, "rdp");
        let a = s.require::<Host>(card.id).unwrap().data.rdp.unwrap();
        let b = s.require::<Host>(copy.id).unwrap().data.rdp.unwrap();
        assert_ne!(a.identity_id, b.identity_id, "each host has its own login");
        let i = s.require::<Identity>(b.identity_id.unwrap()).unwrap();
        assert_eq!(i.data.username, "carol");
        assert_eq!(i.data.password.as_deref(), Some("pw"));
        assert_eq!(i.data.domain.as_deref(), Some("EXAMPLE"));
        // Deleting the copy takes its login along, not the original's.
        delete(&s, copy.id).unwrap();
        assert!(s.get::<Identity>(b.identity_id.unwrap()).unwrap().is_none());
        assert!(s.get::<Identity>(a.identity_id.unwrap()).unwrap().is_some());
    }

    #[test]
    fn webdav_section_lives_next_to_ssh() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.webdav = Some(WebDavForm {
            path: "remote.php/dav/files/alice".into(),
            username: "alice".into(),
            password: Some("dav".into()),
            certificate_fingerprint: Some(
                "D6DCE0382A45B8F81F063B705DA84C3C232FEA47D23B6FD02B5A9ACD33F73D8A".into(),
            ),
            ..WebDavForm::default()
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.username, "deploy");
        assert_eq!(
            card.webdav_url.as_deref(),
            Some("https://10.0.0.1/remote.php/dav/files/alice/")
        );
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 2, "one hidden identity per section");

        let f = form(&s, card.id).unwrap();
        let w = f.webdav.clone().expect("webdav section");
        assert_eq!(w.username, "alice");
        assert!(w.has_password);
        assert!(w.password.is_none());
        assert_eq!(
            w.certificate_fingerprint.as_deref(),
            Some(
                "d6:dc:e0:38:2a:45:b8:f8:1f:06:3b:70:5d:a8:4c:3c:23:2f:ea:47:d2:3b:6f:d0:2b:5a:9a:cd:33:f7:3d:8a"
            )
        );
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "ssh");
        assert_eq!(
            r.webdav_identity.as_ref().unwrap().data.password.as_deref(),
            Some("dav")
        );

        // Removing the section drops its config and hidden identity.
        let mut f = f;
        f.webdav = None;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.webdav_url, None);
        let davs: Vec<Entity<WebDavConfig>> = s.list(Some(vault)).unwrap();
        assert!(davs.is_empty());
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1);
    }

    #[test]
    fn s3_section_saves_bucket_and_keys() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.address = "minio.lan".into();
        f.s3 = Some(S3Form {
            bucket: "Backups".into(),
            access_key: "AKIA".into(),
            secret_key: Some("s3cr3t".into()),
            ..S3Form::default()
        });
        assert!(save(&s, &f).is_err(), "bucket names are lowercase");
        let sf = f.s3.as_mut().unwrap();
        sf.bucket = "backups".into();
        sf.port = Some(9000);
        sf.http = true;
        sf.prefix = "/labterm/".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "s3");
        assert_eq!(card.port, 9000);
        assert_eq!(card.username, "AKIA");
        assert_eq!(
            card.s3_url.as_deref(),
            Some("minio.lan:9000/backups/labterm/")
        );
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1, "the SSH login is not kept");

        let f = form(&s, card.id).unwrap();
        assert!(!f.ssh);
        let sf = f.s3.clone().expect("s3 section");
        assert_eq!(sf.bucket, "backups");
        assert_eq!(sf.prefix, "labterm");
        assert_eq!(sf.access_key, "AKIA");
        assert!(sf.has_secret_key);
        assert!(sf.secret_key.is_none());
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "s3");
        assert_eq!(
            r.s3_identity.as_ref().unwrap().data.password.as_deref(),
            Some("s3cr3t")
        );
        let cfg = labterm_core::s3::config_for(&card.address, r.s3.as_ref().unwrap())
            .unwrap()
            .with_identity(r.s3_identity.as_ref().map(|i| &i.data))
            .unwrap();
        assert_eq!(cfg.endpoint, "http://minio.lan:9000/");
        assert_eq!(cfg.access_key, "AKIA");
        assert_eq!(cfg.secret_key, "s3cr3t");

        let mut bad = f.clone();
        bad.s3.as_mut().unwrap().access_key = String::new();
        assert!(save(&s, &bad).is_err(), "access key required");

        let mut f = f;
        f.s3 = None;
        f.ssh = true;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.s3_url, None);
        let cfgs: Vec<Entity<S3Config>> = s.list(Some(vault)).unwrap();
        assert!(cfgs.is_empty());
    }

    #[test]
    fn webdav_only_hosts_take_the_address_from_the_url() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.address = "nas.local".into();
        f.webdav = Some(WebDavForm {
            port: Some(8080),
            path: "dav".into(),
            http: true,
            username: "nas".into(),
            ..WebDavForm::default()
        });
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "webdav");
        assert_eq!(card.address, "nas.local");
        assert_eq!(card.port, 8080);
        assert_eq!(
            card.webdav_url.as_deref(),
            Some("http://nas.local:8080/dav/")
        );
        assert_eq!(card.username, "nas");
        assert!(!card.use_mosh);
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(identities.len(), 1, "the SSH login is not kept");
        let r = s.resolve_host(card.id).unwrap();
        assert_eq!(r.protocol(), "webdav");

        let mut f = form(&s, card.id).unwrap();
        assert!(!f.ssh);
        assert!(f.telnet.is_none());
        let mut bad = f.clone();
        bad.webdav.as_mut().unwrap().port = Some(0);
        assert!(save(&s, &bad).is_err());
        bad.webdav.as_mut().unwrap().port = None;
        bad.webdav.as_mut().unwrap().certificate_fingerprint = Some("zz".into());
        assert!(save(&s, &bad).is_err());
        bad.webdav.as_mut().unwrap().certificate_fingerprint = None;
        bad.webdav.as_mut().unwrap().http = false;
        bad.webdav.as_mut().unwrap().tls_server_name = Some("not a name!".into());
        assert!(save(&s, &bad).is_err());
        bad.webdav.as_mut().unwrap().tls_server_name = None;
        bad.webdav.as_mut().unwrap().ca_certificate = Some("not pem".into());
        assert!(save(&s, &bad).is_err());
        bad.address = String::new();
        bad.webdav.as_mut().unwrap().ca_certificate = None;
        assert!(save(&s, &bad).is_err(), "the address is the share's host");

        // Adding SSH back makes it the primary protocol again.
        f.ssh = true;
        f.username = "deploy".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.protocol, "ssh");
        assert_eq!(card.port, 22);
        assert!(card.webdav_url.is_some());

        delete(&s, card.id).unwrap();
        let davs: Vec<Entity<WebDavConfig>> = s.list(Some(vault)).unwrap();
        assert!(davs.is_empty());
        let identities: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert!(identities.is_empty());
    }

    #[test]
    fn duplicate_keeps_webdav_credentials() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.webdav = Some(WebDavForm {
            path: "/dav/".into(),
            username: "alice".into(),
            password: Some("dav".into()),
            ..WebDavForm::default()
        });
        let card = save(&s, &f).unwrap();
        let copy = duplicate(&s, card.id).unwrap();
        assert_ne!(copy.id, card.id);
        let r = s.resolve_host(copy.id).unwrap();
        let w = r.webdav.expect("webdav travels");
        assert_eq!(w.path, "/dav/");
        let i = r.webdav_identity.expect("identity travels");
        assert_eq!(i.data.username, "alice");
        assert_eq!(i.data.password.as_deref(), Some("dav"));
        assert_ne!(
            i.id,
            s.resolve_host(card.id).unwrap().webdav_identity.unwrap().id
        );
    }

    #[test]
    fn webdav_token_and_client_certificate_live_in_the_identity() {
        const CERT: &str = include_str!("../../labterm-core/tests/fixtures/webdav-client.crt.pem");
        const KEY: &str = include_str!("../../labterm-core/tests/fixtures/webdav-client.key.pem");
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.ssh = false;
        f.webdav = Some(WebDavForm {
            path: "/dav/".into(),
            auth: WEBDAV_AUTH_TOKEN.into(),
            bearer_token: Some(" tok-123 ".into()),
            client_certificate: Some(CERT.into()),
            client_key: Some(KEY.into()),
            ..WebDavForm::default()
        });
        let card = save(&s, &f).unwrap();
        let ident = s.resolve_host(card.id).unwrap().webdav_identity.unwrap();
        assert_eq!(ident.data.bearer_token.as_deref(), Some("tok-123"));
        assert_eq!(ident.data.username, "");
        let cert = ident.data.client_certificate.clone().unwrap();
        assert_eq!(cert.certificate, CERT.trim());
        assert_eq!(cert.private_key, KEY.trim());
        let cfg_id = s
            .require::<Host>(card.id)
            .unwrap()
            .data
            .webdav_config_id
            .unwrap();
        let cfg = s.require::<WebDavConfig>(cfg_id).unwrap().data;
        assert_eq!(cfg.identity_id, Some(ident.id));
        let cfg_json = serde_json::to_string(&cfg).unwrap();
        assert!(!cfg_json.contains("tok-123") && !cfg_json.contains("PRIVATE KEY"));

        // The form reports presence only; `None` keeps both secrets.
        let f = form(&s, card.id).unwrap();
        let w = f.webdav.clone().unwrap();
        assert_eq!(w.auth, WEBDAV_AUTH_TOKEN);
        assert!(w.has_bearer_token);
        assert!(w.bearer_token.is_none());
        assert!(w.client_certificate.is_none() && w.client_key.is_none());
        assert!(w.client_certificate_fingerprint.is_some());
        save(&s, &f).unwrap();
        let ident = s.resolve_host(card.id).unwrap().webdav_identity.unwrap();
        assert_eq!(ident.data.bearer_token.as_deref(), Some("tok-123"));
        assert!(ident.data.client_certificate.is_some());

        // Garbage PEM and a certificate without a key are rejected up front.
        let mut bad = f.clone();
        bad.webdav.as_mut().unwrap().client_certificate = Some("not pem".into());
        bad.webdav.as_mut().unwrap().client_key = Some(KEY.into());
        assert!(save(&s, &bad).is_err());
        let mut fresh = new_form(vault);
        fresh.address = "10.0.0.9".into();
        fresh.webdav = Some(WebDavForm {
            path: "/".into(),
            client_certificate: Some(CERT.into()),
            ..WebDavForm::default()
        });
        assert!(save(&s, &fresh).is_err());

        // Switching back to password auth drops the token; an empty
        // certificate clears the pair.
        let mut f = form(&s, card.id).unwrap();
        {
            let w = f.webdav.as_mut().unwrap();
            w.auth = WEBDAV_AUTH_PASSWORD.into();
            w.username = "alice".into();
            w.password = Some("pw".into());
            w.client_certificate = Some(String::new());
        }
        save(&s, &f).unwrap();
        let ident = s.resolve_host(card.id).unwrap().webdav_identity.unwrap();
        assert_eq!(ident.data.bearer_token, None);
        assert_eq!(ident.data.client_certificate, None);
        assert_eq!(ident.data.username, "alice");
        assert_eq!(ident.data.password.as_deref(), Some("pw"));
        let f = form(&s, card.id).unwrap();
        assert_eq!(f.webdav.unwrap().auth, WEBDAV_AUTH_PASSWORD);
    }

    #[test]
    fn extra_addresses_are_cleaned_and_round_trip() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.address = "nas.example.com".into();
        f.extra_addresses = vec![
            " 192.0.2.10 ".into(),
            "[2001:db8::10]".into(),
            String::new(),
            "NAS.example.com".into(),
            "192.0.2.10".into(),
            "fe80::1%eth0".into(),
            "nas-v6.example.com".into(),
        ];
        let card = save(&s, &f).unwrap();
        let want = [
            "192.0.2.10",
            "2001:db8::10",
            "fe80::1%eth0",
            "nas-v6.example.com",
        ];
        assert_eq!(card.extra_addresses, want);
        assert_eq!(
            s.require::<Host>(card.id).unwrap().data.extra_addresses,
            want
        );
        assert_eq!(form(&s, card.id).unwrap().extra_addresses, want);

        for bad in ["host:22", "a b", "192.0.2.1%eth0", "http://x"] {
            let mut f = new_form(vault);
            f.address = "nas.example.com".into();
            f.extra_addresses = vec![bad.into()];
            assert!(save(&s, &f).is_err(), "{bad}");
        }
        let mut f = new_form(vault);
        f.address = "nas.example.com".into();
        f.extra_addresses = (1..=9).map(|i| format!("192.0.2.{i}")).collect();
        assert!(save(&s, &f).is_err(), "nine addresses");
    }

    #[test]
    fn icon_and_ip_version_round_trip() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.icon = Some("debian".into());
        f.ip_version = "6".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.icon.as_deref(), Some("debian"));
        assert_eq!(card.ip_version, "6");
        let stored = s.require::<Host>(card.id).unwrap().data;
        assert_eq!(stored.ip_version, "6");

        let mut f = form(&s, card.id).unwrap();
        f.icon = Some("auto".into());
        f.ip_version = "auto".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(card.icon, None);
        assert_eq!(card.ip_version, "auto");
        assert_eq!(s.require::<Host>(card.id).unwrap().data.ip_version, "");
    }

    #[test]
    fn ip_version_legacy_spellings_keep_the_choice() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        for (written, stored) in [
            ("ipv4", "4"),
            ("IPv6", "6"),
            ("v4", "4"),
            ("v6", "6"),
            ("prefer4", "prefer4"),
            ("Prefer6", "prefer6"),
        ] {
            // As an older Android or Labterm Web build saved it.
            let id = s
                .insert(
                    vault,
                    &Host {
                        label: "nas".into(),
                        address: "192.0.2.10".into(),
                        ip_version: written.into(),
                        ..Default::default()
                    },
                )
                .unwrap();
            let f = form(&s, id).unwrap();
            assert_eq!(f.ip_version, stored, "{written} shows as {stored}");
            save(&s, &f).unwrap();
            assert_eq!(s.require::<Host>(id).unwrap().data.ip_version, stored);
        }
        // The form value an Android picker used to send.
        let mut f = new_form(vault);
        f.ip_version = "ipv6".into();
        let card = save(&s, &f).unwrap();
        assert_eq!(s.require::<Host>(card.id).unwrap().data.ip_version, "6");
    }

    #[test]
    fn saving_keeps_fields_from_newer_clients() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut newer: Host = serde_json::from_value(serde_json::json!({
            "label": "nas",
            "address": "nas.example.com",
            "extra_addresses": ["192.0.2.10", "2001:db8::10"],
        }))
        .unwrap();
        newer.ip_version = "6".into();
        let id = s.insert(vault, &newer).unwrap();
        let mut f = form(&s, id).unwrap();
        f.notes = "edited by an older build".into();
        save(&s, &f).unwrap();
        let back = serde_json::to_value(s.require::<Host>(id).unwrap().data).unwrap();
        assert_eq!(
            back["extra_addresses"],
            serde_json::json!(["192.0.2.10", "2001:db8::10"])
        );
        assert_eq!(back["notes"], "edited by an older build");
    }

    #[test]
    fn tags_rename_merge_and_delete() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let prod = s
            .insert(
                vault,
                &Tag {
                    label: "prod".into(),
                    color: None,
                    ..Default::default()
                },
            )
            .unwrap();
        let production = s
            .insert(
                vault,
                &Tag {
                    label: "Production".into(),
                    color: Some("#10b981".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        let db = s
            .insert(
                vault,
                &Tag {
                    label: "db".into(),
                    color: None,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut f = new_form(vault);
        f.tag_ids = vec![prod, db];
        let a = save(&s, &f).unwrap();
        let mut f = new_form(vault);
        f.address = "10.0.0.2".into();
        f.tag_ids = vec![prod, production];
        let b = save(&s, &f).unwrap();

        let list = tags(&s, Some(vault)).unwrap();
        assert_eq!(list.iter().find(|t| t.id == prod).unwrap().hosts, 2);
        assert_eq!(list.iter().find(|t| t.id == db).unwrap().hosts, 1);

        // Recolour + rename in place.
        let t = tag_update(&s, db, " database ".into(), Some("A81D33".into())).unwrap();
        assert_eq!(t.label, "database");
        assert_eq!(t.color.as_deref(), Some("#a81d33"));
        assert!(tag_update(&s, db, "x".into(), Some("red".into())).is_err());
        assert!(tag_update(&s, db, "  ".into(), None).is_err());

        // Renaming onto an existing label merges into it (case-insensitive).
        let merged = tag_update(&s, prod, "production".into(), None).unwrap();
        assert_eq!(merged.id, production);
        assert_eq!(merged.hosts, 2);
        assert!(s.get::<Tag>(prod).unwrap().is_none());
        let b_tags = s.require::<Host>(b.id).unwrap().data.tag_ids;
        assert_eq!(b_tags, vec![production]);
        let a_tags = s.require::<Host>(a.id).unwrap().data.tag_ids;
        assert_eq!(a_tags, vec![production, db]);

        // Explicit merge, then delete unlinks everywhere.
        let t = tags_merge(&s, &[db, production], production).unwrap();
        assert_eq!(t.hosts, 2);
        assert!(s.get::<Tag>(db).unwrap().is_none());
        tag_delete(&s, production).unwrap();
        assert!(s.require::<Host>(a.id).unwrap().data.tag_ids.is_empty());
        assert!(
            cards(&s, Some(vault))
                .unwrap()
                .iter()
                .all(|c| c.tags.is_empty())
        );
        assert!(tags(&s, Some(vault)).unwrap().is_empty());
    }

    #[test]
    fn group_icon_round_trips_and_survives_duplicate() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let base = save_group(&s, vault, None, "servers", None).unwrap();
        let mut f = group_form(&s, base.id).unwrap();
        f.icon = Some(" server ".into());
        let g = save_group_form(&s, &f).unwrap();
        assert_eq!(g.icon.as_deref(), Some("server"));
        assert_eq!(
            group_form(&s, g.id).unwrap().icon.as_deref(),
            Some("server")
        );
        let copy = duplicate_group(&s, g.id).unwrap();
        assert_eq!(copy.icon.as_deref(), Some("server"));
        // "auto" / blank clears it again.
        let mut f = group_form(&s, g.id).unwrap();
        f.icon = Some("auto".into());
        assert_eq!(save_group_form(&s, &f).unwrap().icon, None);
    }

    #[test]
    fn host_and_group_colors_are_normalized_and_validated() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.color = Some(" #ABC ".into());
        let card = save(&s, &f).unwrap();
        assert_eq!(card.color.as_deref(), Some("#aabbcc"));
        assert_eq!(form(&s, card.id).unwrap().color.as_deref(), Some("#aabbcc"));

        let mut f = form(&s, card.id).unwrap();
        f.color = Some("1e88e5".into());
        assert_eq!(save(&s, &f).unwrap().color.as_deref(), Some("#1e88e5"));
        f.color = Some("red".into());
        assert!(save(&s, &f).is_err());
        f.color = Some("url(https://example.com/x)".into());
        assert!(save(&s, &f).is_err());
        f.color = Some(String::new());
        assert_eq!(save(&s, &f).unwrap().color, None);

        let g = save_group(&s, vault, None, "servers", None).unwrap();
        let mut gf = group_form(&s, g.id).unwrap();
        gf.color = Some("#43A047".into());
        let g = save_group_form(&s, &gf).unwrap();
        assert_eq!(g.color.as_deref(), Some("#43a047"));
        assert_eq!(
            duplicate_group(&s, g.id).unwrap().color.as_deref(),
            Some("#43a047")
        );
        gf.color = Some("#12".into());
        assert!(save_group_form(&s, &gf).is_err());
    }

    #[test]
    fn custom_icons_round_trip_and_reject_invalid_values() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut host = new_form(vault);
        host.icon = Some("custom:data:data:image/png;base64,AAECAw==".into());
        let card = save(&s, &host).unwrap();
        assert_eq!(
            form(&s, card.id).unwrap().icon.as_deref(),
            Some("custom:data:data:image/png;base64,AAECAw==")
        );

        host.icon = Some("custom:data:data:image/png;base64,AAECAw==".into());
        assert_eq!(
            save(&s, &host).unwrap().icon.as_deref(),
            Some("custom:data:data:image/png;base64,AAECAw==")
        );
        host.icon = Some("custom:unsupported:https://example.com/server.png".into());
        assert!(save(&s, &host).is_err());
        host.icon = Some(format!(
            "custom:data:data:image/png;base64,{}",
            "A".repeat(32 * 1024)
        ));
        assert!(save(&s, &host).is_err());
        host.icon = Some("custom:data:data:text/html;base64,PGh0bWw+".into());
        assert!(save(&s, &host).is_err());

        let group = save_group(&s, vault, None, "custom", None).unwrap();
        let mut group_form = group_form(&s, group.id).unwrap();
        group_form.icon = Some("custom:data:data:image/png;base64,AAECAw==".into());
        assert_eq!(
            save_group_form(&s, &group_form).unwrap().icon.as_deref(),
            Some("custom:data:data:image/png;base64,AAECAw==")
        );
    }

    #[test]
    fn group_defaults_are_inherited_and_editable() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let g = save_group_form(
            &s,
            &GroupForm {
                id: None,
                vault_id: vault,
                label: "dc1".into(),
                parent_id: None,
                icon: None,
                color: None,
                defaults: SshDefaultsForm {
                    port: Some(2200),
                    username: "ops".into(),
                    password: Some("pw".into()),
                    agent_forwarding: true,
                    env_variables: vec![("LANG".into(), "C".into())],
                    ..Default::default()
                },
            },
        )
        .unwrap();
        assert!(g.has_config);

        let inh = inherited(&s, Some(g.id)).unwrap();
        assert_eq!(inh.group_path, vec!["dc1".to_string()]);
        assert_eq!(inh.port, Some(2200));
        assert_eq!(inh.username.as_deref(), Some("ops"));
        assert!(inh.has_password && inh.agent_forwarding);

        // A host with nothing set resolves to the group's values.
        let mut f = new_form(vault);
        f.group_id = Some(g.id);
        f.port = None;
        f.username = String::new();
        f.password = None;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.port, 2200);
        assert_eq!(card.username, "ops");

        // Editing the group keeps the stored password and can drop defaults.
        let mut gf = group_form(&s, g.id).unwrap();
        assert!(gf.defaults.has_password);
        assert_eq!(gf.defaults.username, "ops");
        gf.defaults.port = None;
        gf.defaults.username = String::new();
        gf.defaults.password = Some(String::new());
        gf.defaults.agent_forwarding = false;
        gf.defaults.env_variables.clear();
        let g2 = save_group_form(&s, &gf).unwrap();
        assert!(!g2.has_config);
        let ids: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert!(ids.iter().all(|i| i.data.username != "ops"));
        assert_eq!(cards(&s, Some(vault)).unwrap()[0].port, 22);
    }

    #[test]
    fn tag_defaults_rank_below_groups_and_are_cleaned_up() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let tag_id = s
            .insert(
                vault,
                &Tag {
                    label: "ubuntu".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut tf = tag_form(&s, tag_id).unwrap();
        assert!(tf.defaults.username.is_empty());
        tf.priority = 3;
        tf.defaults.username = "ubuntu".into();
        tf.defaults.port = Some(2222);
        tf.defaults.timeout = Some(5);
        let info = save_tag_form(&s, &tf).unwrap();
        assert!(info.has_config);
        assert_eq!(info.priority, 3);

        let g = save_group_form(
            &s,
            &GroupForm {
                id: None,
                vault_id: vault,
                label: "dc1".into(),
                parent_id: None,
                icon: None,
                color: None,
                defaults: SshDefaultsForm {
                    port: Some(2200),
                    ..Default::default()
                },
            },
        )
        .unwrap();

        let inh = inherited_for(&s, vault, Some(g.id), &[tag_id]).unwrap();
        assert_eq!(inh.port, Some(2200), "group beats tag");
        assert_eq!(inh.timeout, Some(5));
        assert_eq!(inh.username.as_deref(), Some("ubuntu"));
        assert_eq!(inh.tags, vec!["ubuntu"]);

        let mut f = new_form(vault);
        f.group_id = Some(g.id);
        f.tag_ids = vec![tag_id];
        f.port = None;
        f.username = String::new();
        f.password = None;
        let card = save(&s, &f).unwrap();
        assert_eq!(card.port, 2200);
        assert_eq!(card.username, "ubuntu");

        // Clearing the tag's settings removes its config and inline identity.
        let mut tf = tag_form(&s, tag_id).unwrap();
        assert_eq!(tf.defaults.username, "ubuntu");
        tf.defaults = SshDefaultsForm::default();
        assert!(!save_tag_form(&s, &tf).unwrap().has_config);
        let ids: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert!(ids.iter().all(|i| i.data.username != "ubuntu"));

        // Deleting a tag takes its settings with it.
        let mut tf = tag_form(&s, tag_id).unwrap();
        tf.defaults.port = Some(2022);
        save_tag_form(&s, &tf).unwrap();
        let configs = s.list::<SshConfig>(Some(vault)).unwrap().len();
        tag_delete(&s, tag_id).unwrap();
        assert_eq!(s.list::<SshConfig>(Some(vault)).unwrap().len(), configs - 1);
    }

    #[test]
    fn group_cannot_move_into_own_subtree() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let a = save_group(&s, vault, None, "a", None).unwrap();
        let b = save_group(&s, vault, None, "b", Some(a.id)).unwrap();
        assert!(save_group(&s, vault, Some(a.id), "a", Some(b.id)).is_err());
        assert!(save_group(&s, vault, Some(a.id), "a", Some(a.id)).is_err());
    }

    #[test]
    fn duplicate_copies_credentials_and_config() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.env_variables = vec![("TERM".into(), "xterm".into())];
        let card = save(&s, &f).unwrap();
        let copy = duplicate(&s, card.id).unwrap();
        assert_ne!(copy.id, card.id);
        assert_eq!(copy.label, "prod copy");
        assert_eq!(copy.port, 2222);
        assert_eq!(copy.username, "deploy");
        let cf = form(&s, copy.id).unwrap();
        assert!(cf.has_password);
        assert_eq!(cf.env_variables.len(), 1);
        // Two hosts, two inline identities, two ssh configs.
        assert_eq!(cards(&s, Some(vault)).unwrap().len(), 2);
        let ids: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert_eq!(ids.len(), 2);
        let cfgs: Vec<Entity<SshConfig>> = s.list(Some(vault)).unwrap();
        assert_eq!(cfgs.len(), 2);
    }

    fn console(baud: u32) -> SerialForm {
        SerialForm {
            line: SerialLine {
                baud_rate: baud,
                ..SerialLine::default()
            },
            usb_vendor_id: Some(0x0403),
            usb_product_id: Some(0x6001),
            usb_serial_number: Some(" A1B2 ".into()),
            port_label: Some("FTDI FT232R".into()),
        }
    }

    #[test]
    fn console_saves_syncs_without_path_and_round_trips() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(
            &s,
            &HostForm {
                serial: Some(console(9600)),
                ..new_form(vault)
            },
        )
        .unwrap();
        assert_eq!(card.protocol, "ssh", "SSH stays primary next to a console");
        assert_eq!(card.console_summary.as_deref(), Some("9600 8N1"));
        let host = s.require::<Host>(card.id).unwrap();
        let cfg = s
            .require::<SerialConfig>(host.data.serial_config_id.unwrap())
            .unwrap();
        assert!(cfg.data.path.is_empty(), "a device path never syncs");
        assert_eq!(cfg.data.usb_serial_number.as_deref(), Some("A1B2"));

        let mut f = form(&s, card.id).unwrap();
        assert_eq!(f.serial.as_ref().unwrap().line.baud_rate, 9600);
        // Unchanged save keeps the same config row.
        save(&s, &f).unwrap();
        let again = s.require::<Host>(card.id).unwrap();
        assert_eq!(again.data.serial_config_id, host.data.serial_config_id);
        // Removing the section deletes the config.
        f.serial = None;
        save(&s, &f).unwrap();
        assert!(s.get::<SerialConfig>(cfg.id).unwrap().is_none());
        assert!(
            s.require::<Host>(card.id)
                .unwrap()
                .data
                .serial_config_id
                .is_none()
        );
    }

    #[test]
    fn console_only_host_needs_no_address() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(
            &s,
            &HostForm {
                label: "core-sw1 console".into(),
                address: String::new(),
                ssh: false,
                serial: Some(SerialForm::default()),
                ..new_form(vault)
            },
        )
        .unwrap();
        assert_eq!(card.protocol, "serial");
        assert_eq!(card.console_summary.as_deref(), Some("115200 8N1"));
        assert!(card.username.is_empty());
        let f = form(&s, card.id).unwrap();
        assert!(!f.ssh, "a console-only host does not edit as SSH");
        assert_eq!(s.resolve_host(card.id).unwrap().protocol(), "serial");
        // Without the console an address is required again.
        let err = save(&s, &HostForm { serial: None, ..f }).unwrap_err();
        assert_eq!(err.kind, "invalid");
    }

    #[test]
    fn console_rejects_bad_line_and_half_usb_ids() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let bad = |serial: SerialForm| {
            save(
                &s,
                &HostForm {
                    serial: Some(serial),
                    ..new_form(vault)
                },
            )
            .unwrap_err()
            .kind
        };
        assert_eq!(bad(console(0)), "invalid");
        let mut c = console(9600);
        c.line.parity = "mark".into();
        assert_eq!(bad(c), "invalid");
        let mut c = console(9600);
        c.usb_product_id = None;
        assert_eq!(bad(c), "invalid");
        let mut c = console(9600);
        c.line.charset = "klingon".into();
        assert_eq!(bad(c), "invalid");
    }

    #[test]
    fn deleting_host_deletes_its_console() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(
            &s,
            &HostForm {
                serial: Some(console(9600)),
                ..new_form(vault)
            },
        )
        .unwrap();
        let cid = s
            .require::<Host>(card.id)
            .unwrap()
            .data
            .serial_config_id
            .unwrap();
        delete(&s, card.id).unwrap();
        assert!(s.get::<SerialConfig>(cid).unwrap().is_none());
    }

    #[test]
    fn move_hosts_between_groups() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let g = save_group(&s, vault, None, "g", None).unwrap();
        let a = save(&s, &new_form(vault)).unwrap();
        let b = save(
            &s,
            &HostForm {
                label: "b".into(),
                address: "10.0.0.2".into(),
                ..new_form(vault)
            },
        )
        .unwrap();
        move_hosts(&s, &[a.id, b.id], Some(g.id)).unwrap();
        let cards = cards(&s, Some(vault)).unwrap();
        assert!(cards.iter().all(|c| c.group_id == Some(g.id)));
        assert_eq!(groups(&s, Some(vault)).unwrap()[0].host_count, 2);
        move_hosts(&s, &[a.id], None).unwrap();
        assert_eq!(groups(&s, Some(vault)).unwrap()[0].host_count, 1);
    }

    #[test]
    fn duplicate_group_deep_copies_tree() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let root = save_group(&s, vault, None, "root", None).unwrap();
        let child = save_group(&s, vault, None, "child", Some(root.id)).unwrap();
        let mut f = new_form(vault);
        f.group_id = Some(child.id);
        save(&s, &f).unwrap();
        let mut f2 = new_form(vault);
        f2.group_id = Some(root.id);
        f2.address = "10.0.0.9".into();
        save(&s, &f2).unwrap();

        let copy = duplicate_group(&s, root.id).unwrap();
        assert_eq!(copy.label, "root copy");
        assert_eq!(copy.host_count, 1);
        assert_eq!(copy.group_count, 1);
        let all = groups(&s, Some(vault)).unwrap();
        assert_eq!(all.len(), 4);
        let copied_child = all
            .iter()
            .find(|g| g.parent_id == Some(copy.id))
            .expect("copied child");
        assert_eq!(copied_child.label, "child");
        assert_eq!(copied_child.host_count, 1);
        assert_eq!(cards(&s, Some(vault)).unwrap().len(), 4);

        delete_group_recursive(&s, copy.id).unwrap();
        assert_eq!(groups(&s, Some(vault)).unwrap().len(), 2);
        assert_eq!(cards(&s, Some(vault)).unwrap().len(), 2);
    }

    // Two devices that each move one group under the other sync into a
    // parent cycle; the tree walks must end on it.
    #[test]
    fn a_parent_cycle_ends_copy_and_delete() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let a = save_group(&s, vault, None, "a", None).unwrap();
        let b = save_group(&s, vault, None, "b", Some(a.id)).unwrap();
        let mut f = new_form(vault);
        f.group_id = Some(b.id);
        save(&s, &f).unwrap();
        let mut ga = s.require::<Group>(a.id).unwrap();
        ga.data.parent_id = Some(b.id);
        s.update(a.id, &ga.data).unwrap();

        let copy = copy_group_tree(&s, a.id, None, Some("a copy".into())).unwrap();
        let all: Vec<Entity<Group>> = s.list(Some(vault)).unwrap();
        assert_eq!(all.len(), 4);
        assert_eq!(s.list::<Host>(Some(vault)).unwrap().len(), 2);

        delete_group_recursive(&s, copy).unwrap();
        delete_group_recursive(&s, a.id).unwrap();
        assert!(s.list::<Group>(Some(vault)).unwrap().is_empty());
        assert!(s.list::<Host>(Some(vault)).unwrap().is_empty());
    }

    #[test]
    fn last_connected_comes_from_history() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        assert!(card.last_connected.is_none());
        s.record_connection(&labterm_core::store::ConnectionHistory {
            host_id: Some(card.id),
            label: "prod".into(),
            target: "deploy@10.0.0.1:2222".into(),
            protocol: "ssh".into(),
            duration_secs: None,
            error: None,
            ..Default::default()
        })
        .unwrap();
        let card = &cards(&s, Some(vault)).unwrap()[0];
        assert!(card.last_connected.is_some());
    }

    #[test]
    fn delete_removes_inline_entities() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let card = save(&s, &new_form(vault)).unwrap();
        delete(&s, card.id).unwrap();
        assert!(cards(&s, Some(vault)).unwrap().is_empty());
        let cfgs: Vec<Entity<SshConfig>> = s.list(Some(vault)).unwrap();
        let ids: Vec<Entity<Identity>> = s.list(Some(vault)).unwrap();
        assert!(cfgs.is_empty() && ids.is_empty());
    }

    #[test]
    fn legacy_webdav_url_is_split_into_fields() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let mut f = new_form(vault);
        f.address = "cloud.example.com".into();
        f.webdav = Some(WebDavForm {
            path: "/remote.php/dav/".into(),
            ..WebDavForm::default()
        });
        let card = save(&s, &f).unwrap();
        // An entry written by an older client carries the whole URL.
        let r = s.resolve_host(card.id).unwrap();
        let cfg_id = r.host.data.webdav_config_id.unwrap();
        let old = WebDavConfig {
            url: "http://cloud.example.com:8080/remote.php/dav/".into(),
            port: None,
            path: String::new(),
            http: false,
            ..r.webdav.clone().unwrap()
        };
        s.update(cfg_id, &old).unwrap();
        let cards = cards(&s, Some(vault)).unwrap();
        let card = cards.iter().find(|c| c.id == card.id).unwrap();
        assert_eq!(
            card.webdav_url.as_deref(),
            Some("http://cloud.example.com:8080/remote.php/dav/")
        );
        let f = form(&s, card.id).unwrap();
        let w = f.webdav.clone().unwrap();
        assert_eq!(w.port, Some(8080));
        assert!(w.http);
        assert_eq!(w.path, "/remote.php/dav/");
        // Saving the form again moves the entry to the per-field form.
        save(&s, &f).unwrap();
        let r = s.resolve_host(card.id).unwrap();
        let w = r.webdav.unwrap();
        assert!(w.url.is_empty());
        assert_eq!(w.port, Some(8080));
        assert!(w.http);
    }

    fn cluster_in(s: &Store, vault: Uuid, group: Option<Uuid>) -> Uuid {
        s.insert(
            vault,
            &Cluster {
                label: "k3s".into(),
                source: labterm_core::model::CLUSTER_SOURCE_API.into(),
                server: "https://k8s.example.com:6443".into(),
                group_id: group,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn group_ops_carry_web_links() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let parent = save_group(&s, vault, None, "lab", None).unwrap();
        let child = save_group(&s, vault, None, "nas", Some(parent.id)).unwrap();
        let link = |g| {
            s.insert(
                vault,
                &WebLinkItem {
                    label: "ui".into(),
                    url: "https://nas.example.com/".into(),
                    group_id: Some(g),
                    ..WebLinkItem::default()
                },
            )
            .unwrap()
        };
        let w = link(child.id);
        duplicate_group(&s, child.id).unwrap();
        let all: Vec<Entity<WebLinkItem>> = s.list(Some(vault)).unwrap();
        assert_eq!(all.len(), 2);
        delete_group(&s, child.id).unwrap();
        assert_eq!(
            s.require::<WebLinkItem>(w).unwrap().data.group_id,
            Some(parent.id)
        );
        delete_group_recursive(&s, parent.id).unwrap();
        assert!(s.get::<WebLinkItem>(w).unwrap().is_none());
    }

    #[test]
    fn deleting_a_group_moves_its_clusters_up() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let root = save_group(&s, vault, None, "root", None).unwrap();
        let child = save_group(&s, vault, None, "child", Some(root.id)).unwrap();
        let c = cluster_in(&s, vault, Some(child.id));
        delete_group(&s, child.id).unwrap();
        assert_eq!(
            s.require::<Cluster>(c).unwrap().data.group_id,
            Some(root.id)
        );
    }

    #[test]
    fn deleting_a_group_with_contents_deletes_its_clusters() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let root = save_group(&s, vault, None, "root", None).unwrap();
        let child = save_group(&s, vault, None, "child", Some(root.id)).unwrap();
        let c = cluster_in(&s, vault, Some(child.id));
        let keep = cluster_in(&s, vault, None);
        delete_group_recursive(&s, root.id).unwrap();
        assert!(s.get::<Cluster>(c).unwrap().is_none());
        assert!(s.get::<Cluster>(keep).unwrap().is_some());
    }

    #[test]
    fn duplicating_a_group_copies_its_clusters() {
        let s = store();
        let vault = s.local_vault().unwrap().id;
        let root = save_group(&s, vault, None, "root", None).unwrap();
        let child = save_group(&s, vault, None, "child", Some(root.id)).unwrap();
        cluster_in(&s, vault, Some(child.id));
        let copy = duplicate_group(&s, root.id).unwrap();
        let all: Vec<Entity<Cluster>> = s.list(Some(vault)).unwrap();
        assert_eq!(all.len(), 2);
        let copied_child = groups(&s, Some(vault))
            .unwrap()
            .into_iter()
            .find(|g| g.parent_id == Some(copy.id))
            .unwrap();
        assert!(all.iter().any(|c| c.data.group_id == Some(copied_child.id)));
    }
}
