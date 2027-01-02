//! Synced entity model.
//!
//! The server stores every entity as an opaque encrypted blob plus a small set
//! of plaintext routing fields (`id`, `kind`, `vault_id`, versions). The
//! *plaintext* schema of each kind (what is inside `data` once decrypted) is
//! defined here so all clients agree. Relations between entities are expressed
//! as UUIDs inside the encrypted payload.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema;

/// Known entity kinds. Servers accept any of these; unknown kinds are rejected
/// so a buggy client cannot pollute a vault.
pub const KINDS: &[&str] = &[
    "group",
    "host",
    "ssh_config",
    "telnet_config",
    "webdav_config",
    "s3_config",
    "serial_config",
    "identity",
    "ssh_key",
    "ssh_certificate",
    "known_host",
    "snippet",
    "snippet_package",
    "host_snippet",
    "pf_rule",
    "proxy",
    "host_chain",
    "tag",
    "tag_host",
    "port_knocking",
    "cloud_import",
    "workspace",
    "workspace_template",
    "log_bookmark",
    "color_scheme",
    "oidc_provider",
    "transport",
    "host_overlay",
    "vault_pin",
    "ai_key",
    "cluster",
    "project",
    "web_link",
    "secret",
    "labdex",
];

/// Kinds that may only live in a personal (or the device-local) vault: a
/// team vault must never hold them. Servers refuse them in team vaults.
pub const PERSONAL_ONLY_KINDS: &[&str] = &["host_overlay", "vault_pin", "ai_key"];

/// Whether `kind` is one of [`PERSONAL_ONLY_KINDS`].
pub fn is_personal_only_kind(kind: &str) -> bool {
    PERSONAL_ONLY_KINDS.contains(&kind)
}

/// [`HostOverlay::scope`] values.
pub const OVERLAY_SCOPE_HOST: &str = "host";
/// Every host of a group, and of its subgroups.
pub const OVERLAY_SCOPE_GROUP: &str = "group";
/// Every host carrying a tag.
pub const OVERLAY_SCOPE_TAG: &str = "tag";
/// Every host of the team vault.
pub const OVERLAY_SCOPE_VAULT: &str = "vault";
/// Every host whose credential resolves to one member credential
/// ([`payload::Identity::per_member`]): the link that fills it in.
pub const OVERLAY_SCOPE_CREDENTIAL: &str = "credential";
/// Placeholder in a member credential's username: the connecting member's
/// SSH ID handle.
pub const MEMBER_USERNAME_HANDLE: &str = "{handle}";

/// Whether `kind` is a known entity kind.
pub fn is_known_kind(kind: &str) -> bool {
    KINDS.contains(&kind)
}

/// Longest kind name [`is_valid_kind`] accepts.
pub const MAX_KIND_LEN: usize = 32;

/// Whether `kind` is a well-formed kind name: a lowercase letter, then
/// lowercase letters, digits or `_`, at most [`MAX_KIND_LEN`] bytes.
///
/// The server stores payloads it cannot read, so it accepts any such kind,
/// not only [`KINDS`]: newer clients can sync new item types without a
/// server update. Kinds with server-side rules ([`PERSONAL_ONLY_KINDS`])
/// still have to be listed here.
pub fn is_valid_kind(kind: &str) -> bool {
    let mut bytes = kind.bytes();
    kind.len() <= MAX_KIND_LEN
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Kinds that carry secrets a user may want to keep off the server entirely
/// (usernames, passwords, private keys, certificates). Clients can be told
/// to keep these device-local for the Personal vault; see
/// `SyncOptions::sync_credentials` in `labterm-core`.
/// `transport` is one because it carries the network's setup key.
/// `secret` is one because its value is a token or password.
pub const CREDENTIAL_KINDS: &[&str] = &[
    "identity",
    "ssh_key",
    "ssh_certificate",
    "transport",
    "secret",
];

/// Whether `kind` is one of [`CREDENTIAL_KINDS`].
pub fn is_credential_kind(kind: &str) -> bool {
    CREDENTIAL_KINDS.contains(&kind)
}

/// `SshKey::key_type` of a key whose private half is held by an SSH agent
/// (OpenSSH `IdentityFile key.pub` + `IdentitiesOnly`); the vault stores
/// only the public line.
pub const AGENT_KEY_TYPE: &str = "agent";

/// `SshKey::key_type` of an OpenID (opkssh) key: the vault stores no key
/// material, only which [`payload::OidcProvider`] to sign in with. Each
/// device makes a fresh key at sign-in and keeps it with its short-lived
/// certificate.
pub const OPKSSH_KEY_TYPE: &str = "opkssh";

/// [`SshKey::uses`] value: logs in to SSH hosts.
pub const KEY_USE_SSH: &str = "ssh";
/// [`SshKey::uses`] value: Git hosting (GitHub, GitLab, Gitea…).
pub const KEY_USE_GIT: &str = "git";
/// [`SshKey::uses`] value: signs commits, files or releases.
pub const KEY_USE_SIGN: &str = "sign";
/// [`SshKey::uses`] value: automation (CI, deploy, service accounts).
pub const KEY_USE_AUTO: &str = "auto";
/// The built-in key uses, in display order. Any other value is a label the
/// user added; it only filters and groups.
pub const KEY_USES: &[&str] = &[KEY_USE_SSH, KEY_USE_GIT, KEY_USE_SIGN, KEY_USE_AUTO];

/// [`payload::Transport::provider`] of a NetBird network.
pub const TRANSPORT_NETBIRD: &str = "netbird";

/// [`payload::Transport::provider`] of a Tailscale (or Headscale) network.
pub const TRANSPORT_TAILSCALE: &str = "tailscale";

/// [`payload::WebLink::scheme`] of a TLS web UI.
pub const WEB_LINK_HTTPS: &str = "https";

/// [`payload::WebLink::scheme`] of a plain HTTP web UI.
pub const WEB_LINK_HTTP: &str = "http";

/// [`payload::WebRoute::kind`]: straight from this device.
pub const WEB_ROUTE_DIRECT: &str = "direct";
/// [`payload::WebRoute::kind`]: through a VPN network ([`payload::WebRoute::transport_id`]).
pub const WEB_ROUTE_VPN: &str = "vpn";
/// [`payload::WebRoute::kind`]: through an SSH host ([`payload::WebRoute::host_id`]),
/// which connects on with `direct-tcpip`.
pub const WEB_ROUTE_SSH: &str = "ssh";

/// Stored in a reference field of [`payload::SshConfig`] (`proxy_id`,
/// `host_chain_id`, `transport_id`, `oidc_key_id`, `port_knocking_id`,
/// `identity_id`) to say "none" on purpose: the host or group does not
/// inherit what a group or tag below it sets. Any set value wins the merge,
/// so this needs no schema change, and clients that predate it find no
/// record with this id and treat it as none too.
pub const EXPLICIT_NONE: Uuid = Uuid::nil();

/// Whether a reference field says "none" on purpose ([`EXPLICIT_NONE`]).
pub fn is_explicit_none(id: Option<Uuid>) -> bool {
    id == Some(EXPLICIT_NONE)
}

impl payload::SshConfig {
    /// Turn [`EXPLICIT_NONE`] into `None` once the layers are merged, so
    /// code that connects never sees the marker.
    pub fn clear_explicit_none(&mut self) {
        for f in [
            &mut self.identity_id,
            &mut self.host_chain_id,
            &mut self.proxy_id,
            &mut self.gateway_id,
            &mut self.transport_id,
            &mut self.port_knocking_id,
            &mut self.oidc_key_id,
        ] {
            if is_explicit_none(*f) {
                *f = None;
            }
        }
    }
}

impl payload::SshKey {
    /// The private half is not in the vault; an SSH agent signs.
    pub fn is_agent_backed(&self) -> bool {
        self.key_type == AGENT_KEY_TYPE
    }

    /// An OpenID (opkssh) key: no key material in the vault.
    pub fn is_opkssh(&self) -> bool {
        self.key_type == OPKSSH_KEY_TYPE
    }
}

schema! {
    /// Entity as stored and returned by the server.
    pub struct SyncEntity {
        /// See `EntityChange::secret_rotated_at`.
        #[serde(default)]
        #[serde(with = "crate::timestamp::serde::option")]
        pub secret_rotated_at: Option<OffsetDateTime>,
        /// Client-generated UUID (v4).
        pub id: Uuid,
        /// Kind (see [`KINDS`]).
        pub kind: String,
        /// Vault.
        pub vault_id: Uuid,
        /// Optimistic-concurrency version, starts at 1.
        pub version: i64,
        /// Per-vault monotonically increasing change sequence (pull cursor).
        pub seq: i64,
        /// Tombstone.
        pub deleted: bool,
        /// Vault key version `data` was encrypted with.
        pub key_version: i32,
        /// Encrypted payload (envelope, base64). AAD = `termoso/v1/entity/<kind>/<id>`.
        /// Empty for tombstones.
        pub data: String,
        /// Last modification.
        #[serde(with = "crate::timestamp::serde")]
        pub updated_at: OffsetDateTime,
        /// Device that made the last change.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub updated_by_device: Option<Uuid>,
        /// Account that owns that device, so members see who changed an
        /// item last ("last changed by"). The server fills it on pull;
        /// clients never send it. `None` once the device is removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub updated_by_user: Option<Uuid>,
    }
}

fn is_zero(v: &i32) -> bool {
    *v == 0
}

/// Plaintext payload schemas (what `SyncEntity::data` decrypts to).
///
/// These mirror the feature set of the desktop client one-to-one. Optional
/// fields default so that old clients can read new payloads.
pub mod payload {
    use super::*;

    schema! {
        /// Folder in the host tree. `parent_id` → another group.
        #[derive(Default)]
        pub struct Group {
            /// Label.
            pub label: String,
            /// Parent group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub parent_id: Option<Uuid>,
            /// Default ssh_config for hosts in this group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_config_id: Option<Uuid>,
            /// Default telnet_config.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub telnet_config_id: Option<Uuid>,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
            /// Icon chosen by the user (`server`, `zabbix` or `custom:data:…`);
            /// `None` shows the default folder.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Colour chosen by the user (`#rrggbb`); tints the group's icon.
            /// `None` keeps the theme colour.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Id of the group in the system that created it through an API
            /// bridge (CMDB, cloud inventory); lets the bridge find it again.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub external_id: Option<String>,
            /// Web UIs every host in the group gets (see [`Host::web_links`]).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub web_links: Vec<WebLink>,
        }
    }

    schema! {
        /// A connection target.
        #[derive(Default)]
        pub struct Host {
            /// Label.
            pub label: String,
            /// Hostname or IP.
            pub address: String,
            /// The host's other addresses (IPv4, IPv6 or names, at most 8),
            /// raced with `address` when connecting. `address` stays the
            /// host's identity: its host key pins are the ones checked.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub extra_addresses: Vec<String>,
            /// MAC address for Wake-on-LAN (`aa:bb:cc:dd:ee:ff`), if the host sleeps.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub mac_address: Option<String>,
            /// How the Wake-on-LAN packet is sent and whether connecting wakes
            /// the host first. Only used with [`Host::mac_address`].
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub wol: Option<HostWol>,
            /// Group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub group_id: Option<Uuid>,
            /// SSH settings.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_config_id: Option<Uuid>,
            /// Telnet settings.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub telnet_config_id: Option<Uuid>,
            /// WebDAV settings (a file share on this host).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub webdav_config_id: Option<Uuid>,
            /// S3 settings (a bucket on this endpoint).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub s3_config_id: Option<Uuid>,
            /// Serial console settings.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub serial_config_id: Option<Uuid>,
            /// Tags.
            #[serde(default)]
            pub tag_ids: Vec<Uuid>,
            /// Free-form notes.
            #[serde(default)]
            pub notes: String,
            /// Detected OS name.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub os_name: Option<String>,
            /// Icon chosen by the user (`ubuntu`, `zabbix` or `custom:data:…`);
            /// overrides the detected `os_name` for display.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Colour chosen by the user (`#rrggbb`); tints the host's icon.
            /// `None` keeps the icon's own colour.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Preferred IP version: `""` (Auto), `prefer4`, `prefer6`, `4`, `6`.
            #[serde(default)]
            pub ip_version: String,
            /// Backspace mode.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub backspace: Option<String>,
            /// Cloud instance id (for imported hosts).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub cloud_instance_id: Option<String>,
            /// Cloud instance type.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub cloud_instance_type: Option<String>,
            /// Startup snippet.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub startup_snippet_id: Option<Uuid>,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
            /// Id of the host in the system that created it through an API
            /// bridge (CMDB, cloud inventory); lets the bridge find it again.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub external_id: Option<String>,
            /// Expose the host's SFTP / WebDAV share to the system file picker
            /// (Android Storage Access Framework). Off by default so a host
            /// never shows up in other apps unless the user opts in.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub files_provider: bool,
            /// Per-host override of the app's shell integration setting
            /// (typing the OSC 133 hooks into the shell after login):
            /// `None` follows the setting, `Some(false)` never types them
            /// (routers, jump hosts, hosts whose session is a program rather
            /// than a shell), `Some(true)` always does.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub shell_integration: Option<bool>,
            /// Web UIs on the host, opened in Labterm's browser tab through
            /// the host's own path (LAN, VPN network or SSH). Tags and groups
            /// add theirs per scheme and port, lowest first: tags, then the
            /// group chain from the root, then the host. A nearer link with
            /// the same scheme and port replaces a farther one, and a
            /// [`WebLink::hidden`] one removes it.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub web_links: Vec<WebLink>,
            /// The host's Web section: how its web links are reached when
            /// that is not the SSH section's way. A host with only this
            /// section is a web-only host (a router, a NAS UI): it opens in a
            /// browser tab and has no terminal.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub web: Option<HostWeb>,
            /// The host's Docker section: a read-only dashboard of its
            /// containers and Compose stacks, read through the SSH section's
            /// connection. Not a way to connect, so it never makes a host
            /// count as having a section.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub docker: Option<HostDocker>,
            /// The host's RDP section: a remote desktop shown in a Labterm
            /// tab. A host with only this section is an RDP-only host (a
            /// Windows box): it opens its desktop and has no terminal.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub rdp: Option<HostRdp>,
            /// Saved on purpose without any connection section yet (an
            /// address and notes; SSH, Telnet and the rest get added later).
            /// Without this flag a host with no section is an older row that
            /// relies on group or tag SSH defaults, and connects over SSH.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub no_sections: bool,
            /// Fields a newer client wrote that this build doesn't know.
            /// Kept and written back as they are, so editing a host here
            /// never deletes what a newer client added.
            #[serde(flatten)]
            pub unknown: serde_json::Map<String, serde_json::Value>,
        }
    }

    impl Host {
        /// The host carries no SSH, Telnet, WebDAV, S3, serial, Web or RDP
        /// section.
        pub fn has_no_section(&self) -> bool {
            self.ssh_config_id.is_none()
                && self.telnet_config_id.is_none()
                && self.webdav_config_id.is_none()
                && self.s3_config_id.is_none()
                && self.serial_config_id.is_none()
                && self.web.is_none()
                && self.rdp.is_none()
        }

        /// A host with no connection at all: saved without sections on
        /// purpose (see [`Host::no_sections`]). It has nothing to connect
        /// to until a section is added; older rows without sections are SSH.
        pub fn is_bare(&self) -> bool {
            self.no_sections && self.has_no_section()
        }
    }

    /// [`HostDocker::source`]: the Engine API over the SSH connection to the socket.
    pub const DOCKER_SOURCE_API: &str = "api";
    /// [`HostDocker::source`]: the `docker` command over SSH.
    pub const DOCKER_SOURCE_CLI: &str = "cli";

    schema! {
        /// How a host's Docker dashboard reads the engine (its Docker section).
        #[derive(Default, PartialEq, Eq)]
        pub struct HostDocker {
            /// `api` (the Engine API through an SSH stream to the socket;
            /// the default when empty) or `cli` (`docker` commands).
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub source: String,
            /// Socket path for the API; `/var/run/docker.sock` when unset
            /// (rootless: `/run/user/<uid>/docker.sock`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub socket: Option<String>,
            /// Run the CLI through `sudo -n` (passwordless sudo only).
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub sudo: bool,
            /// Only show containers of this Compose project.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub project: Option<String>,
        }
    }

    schema! {
        /// Wake-on-LAN settings of a host (besides its MAC address).
        #[derive(Default, PartialEq, Eq)]
        pub struct HostWol {
            /// Broadcast address to send to (`192.0.2.255`); none = the
            /// limited broadcast 255.255.255.255.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub broadcast: Option<String>,
            /// UDP port; none = ports 9 and 7.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// SSH host to send the packet from, for a host on another subnet
            /// (and the only way from Labterm Web, which can't send UDP).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub via_host_id: Option<Uuid>,
            /// Send the packet before connecting, then retry until the host
            /// answers or the wait ends.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub before_connect: bool,
        }
    }

    schema! {
        /// How a host's web links are reached (its Web section).
        #[derive(Default, PartialEq, Eq)]
        pub struct HostWeb {
            /// VPN network ([`Transport`]) to reach the address through,
            /// when the host has no SSH section to name one.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// SSH host to go through: it connects on to this host's address
            /// (`direct-tcpip`), for a UI only that machine can reach.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub via_host_id: Option<Uuid>,
        }
    }

    /// [`HostRdp::security`]: NLA (CredSSP) only; the login is checked before
    /// a session starts.
    pub const RDP_SECURITY_NLA: &str = "nla";
    /// [`HostRdp::security`]: TLS with the server's own login screen, for
    /// servers without NLA (older xrdp). The password still goes inside TLS.
    pub const RDP_SECURITY_TLS: &str = "tls";

    schema! {
        /// A host's RDP section: how its remote desktop is reached and shown.
        #[derive(Default, PartialEq, Eq)]
        pub struct HostRdp {
            /// Port (default 3389).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// Login (username, password and Windows domain).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// VPN network ([`Transport`]) to reach the address through,
            /// when the host has no SSH section to name one.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// SSH host to go through: it connects on to this host's address
            /// (`direct-tcpip`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub via_host_id: Option<Uuid>,
            /// Go through this host's own SSH section to `localhost` (an RDP
            /// server that only listens on loopback, or a host behind jump
            /// hosts, a proxy or a gateway).
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub via_ssh: bool,
            /// Empty: let the server pick NLA or TLS (NLA when it can);
            /// [`RDP_SECURITY_NLA`] or [`RDP_SECURITY_TLS`] to insist.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub security: String,
            /// Fixed desktop width; `None` follows the tab's size.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub width: Option<u16>,
            /// Fixed desktop height; `None` follows the tab's size.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub height: Option<u16>,
            /// Server keys trusted for this host's RDP port
            /// (`sha256/<base64>` of the certificate's public key, as web
            /// link pins). Pasted, or confirmed by fingerprint on the first
            /// connect; a certificate whose key isn't listed stops the session.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub cert_pins: Vec<String>,
        }
    }

    schema! {
        /// SSH connection settings; may be attached to a host or a group.
        #[derive(Default, PartialEq, Eq)]
        pub struct SshConfig {
            /// Port (default 22).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// Identity used to authenticate.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// Admin credential ([`Identity::is_admin`]) for "Connect as
            /// admin"; the nearest layer that names one wins.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub admin_identity_id: Option<Uuid>,
            /// Jump host chain.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub host_chain_id: Option<Uuid>,
            /// Proxy.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub proxy_id: Option<Uuid>,
            /// Reach the host through this gateway (an API bridge running `labterm-bridge gateway`)
            /// instead of dialling it directly; the bridge id.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub gateway_id: Option<Uuid>,
            /// Reach the host through this overlay network ([`Transport`], e.g.
            /// NetBird) run inside the app, instead of the device's network.
            /// Only clients built with that transport use it.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// Port knocking sequence.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port_knocking_id: Option<Uuid>,
            /// Terminal charset.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub charset: Option<String>,
            /// Color scheme name.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color_scheme: Option<String>,
            /// Font size override.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub font_size: Option<u16>,
            /// Cursor blink.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub cursor_blink: Option<bool>,
            /// Agent forwarding.
            #[serde(default)]
            pub agent_forwarding: bool,
            /// X11 forwarding (trusted) to the local display; clients without
            /// an X server ignore it.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub forward_x11: bool,
            /// Use Mosh.
            #[serde(default)]
            pub use_mosh: bool,
            /// Mosh server command.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub mosh_server_command: Option<String>,
            /// Environment variables to send.
            #[serde(default)]
            pub env_variables: Vec<(String, String)>,
            /// Keep-alive interval seconds.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub keep_alive_interval: Option<u32>,
            /// Connection timeout seconds.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub timeout: Option<u32>,
            /// Extra raw options (`Key=Value`, OpenSSH style).
            #[serde(default)]
            pub extra_options: Vec<String>,
            /// OpenID (opkssh) key tried before the identity's credentials;
            /// inherited through the group chain like the identity.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub oidc_key_id: Option<Uuid>,
        }
    }

    schema! {
        /// A web UI on a host (`https`, port 8006, `/` for Proxmox). The
        /// address is always the host's own, so the browser tab can only
        /// reach the host it belongs to.
        #[derive(Default, PartialEq, Eq)]
        pub struct WebLink {
            /// Shown in menus (`Proxmox`); empty = `scheme port`.
            #[serde(default)]
            pub label: String,
            /// [`super::WEB_LINK_HTTPS`] or [`super::WEB_LINK_HTTP`].
            pub scheme: String,
            /// Port.
            pub port: u16,
            /// Path to open, starting with `/`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub path: String,
            /// Go through an SSH tunnel to the host (`direct-tcpip` to
            /// `localhost`) instead of dialling the port, for services that
            /// listen on loopback only.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub via_ssh: bool,
            /// Removes the link a tag or group gives the host (same scheme
            /// and port) instead of adding one.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub hidden: bool,
            /// Server keys the tab trusts on this port although the device
            /// doesn't (a self-signed or private-CA certificate):
            /// `sha256/<base64>` of the certificate's public key (SPKI),
            /// read over the host's SSH connection or pasted.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub cert_pins: Vec<String>,
        }
    }

    schema! {
        /// Telnet settings.
        #[derive(Default)]
        pub struct TelnetConfig {
            /// Port (default 23).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// Identity.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// Charset.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub charset: Option<String>,
            /// Color scheme.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color_scheme: Option<String>,
        }
    }

    schema! {
        /// WebDAV share settings. Credentials live in the referenced identity
        /// (username + password, a bearer token or a TLS client certificate;
        /// SSH keys do not apply).
        #[derive(Default, PartialEq, Eq)]
        pub struct WebDavConfig {
            /// Base URL of the share as stored before 0.8.2
            /// (`https://cloud.example.com/remote.php/dav/files/alice/`).
            /// Empty once the section uses the host's address with
            /// `port` / `path` / `http` below; kept so older entries and
            /// older clients keep working.
            #[serde(default)]
            pub url: String,
            /// TCP port; `None` = 443 (or 80 with `http`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// Collection path below the host, e.g. `/remote.php/dav/files/alice/`;
            /// empty = `/`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub path: String,
            /// Plain HTTP instead of HTTPS.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub http: bool,
            /// TLS: name sent as SNI and checked against the certificate
            /// when it differs from the host's address (a share behind a
            /// reverse proxy reached by IP, or a hostname not in DNS).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tls_server_name: Option<String>,
            /// TLS: PEM bundle of a private certificate authority the
            /// server certificate must chain to, instead of the system roots.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ca_certificate: Option<String>,
            /// Identity.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// SHA-256 fingerprint (`aa:bb:…`) of a self-signed or private-CA
            /// server certificate the user chose to trust; `None` = system roots.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub certificate_fingerprint: Option<String>,
        }
    }

    schema! {
        /// S3-compatible bucket settings. The host's address is the endpoint
        /// (`s3.eu-central-1.amazonaws.com`, `minio.lan`, an R2 account host).
        /// Credentials live in the referenced identity: `username` is the
        /// access key ID, `password` the secret access key.
        #[derive(Default, PartialEq, Eq)]
        pub struct S3Config {
            /// Bucket name.
            pub bucket: String,
            /// Signing region; empty = `us-east-1` (`auto` for Cloudflare R2).
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub region: String,
            /// TCP port; `None` = 443 (or 80 with `http`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port: Option<u16>,
            /// Path below the host where the S3 API is mounted (a reverse
            /// proxy prefix); empty = `/`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub path: String,
            /// Key prefix the share's root maps to (`backups/2026`); empty =
            /// the bucket root.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub prefix: String,
            /// Plain HTTP instead of HTTPS.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub http: bool,
            /// `bucket.host/key` addressing (AWS default) instead of
            /// `host/bucket/key` (MinIO, RustFS, most self-hosted servers).
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub virtual_host: bool,
            /// TLS: name sent as SNI and checked against the certificate
            /// when it differs from the host's address.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tls_server_name: Option<String>,
            /// TLS: PEM bundle of a private certificate authority the
            /// server certificate must chain to, instead of the system roots.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ca_certificate: Option<String>,
            /// Identity (access key ID + secret).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// SHA-256 fingerprint (`aa:bb:…`) of a self-signed or private-CA
            /// server certificate the user chose to trust; `None` = system roots.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub certificate_fingerprint: Option<String>,
        }
    }

    schema! {
        /// Serial port settings: a host's console. The line settings sync;
        /// which port the cable sits on is found again on each device from
        /// the USB ids below, because device paths differ per machine.
        #[derive(Default, PartialEq, Eq)]
        pub struct SerialConfig {
            /// Device path or COM port. Only quick connects fill it; a host's
            /// console saves it empty so a path from one machine never syncs.
            #[serde(default)]
            pub path: String,
            /// USB vendor id of the console cable, when one was picked.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub usb_vendor_id: Option<u16>,
            /// USB product id of the console cable.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub usb_product_id: Option<u16>,
            /// USB serial number of the cable, when it reports one; tells two
            /// cables of the same model apart.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub usb_serial_number: Option<String>,
            /// Name of the picked cable for display (`FTDI FT232R`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub port_label: Option<String>,
            /// Baud rate.
            pub baud_rate: u32,
            /// Data bits (5–8).
            #[serde(default)]
            pub data_bits: u8,
            /// Stop bits (1 or 2).
            #[serde(default)]
            pub stop_bits: u8,
            /// Parity: `none`, `odd`, `even`.
            #[serde(default)]
            pub parity: String,
            /// Flow control: `none`, `software`, `hardware`.
            #[serde(default)]
            pub flow_control: String,
            /// Text encoding of the device (WHATWG label, e.g. `utf-8`, `koi8-r`); empty = UTF-8.
            #[serde(default)]
            pub charset: String,
        }
    }

    schema! {
        /// Credentials (username + password and/or key).
        #[derive(Default)]
        pub struct Identity {
            /// Label.
            pub label: String,
            /// Username.
            pub username: String,
            /// Password.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub password: Option<String>,
            /// SSH key.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_key_id: Option<Uuid>,
            /// SSH certificate.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_certificate_id: Option<Uuid>,
            /// Hidden from the identities list (inline identity of a host).
            #[serde(default)]
            pub is_visible: bool,
            /// An admin login (`mke-adm`, `root`): only used by "Connect as
            /// admin", never by a plain connect. In a team vault only
            /// managers set or clear it.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub is_admin: bool,
            /// A member credential (team vaults): names a login but holds no
            /// secret. Each member links one of their own credentials to it
            /// with a [`HostOverlay`] of scope
            /// [`super::OVERLAY_SCOPE_CREDENTIAL`]. `username` is empty (use
            /// the member's), a fixed name, or may contain
            /// [`super::MEMBER_USERNAME_HANDLE`].
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub per_member: bool,
            /// Authenticate with the account's SSH ID passkeys (this device's
            /// keys plus the FIDO2 keys attached to the SSH ID). The username
            /// falls back to the SSH ID handle when empty.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub ssh_id: bool,
            /// Passkey type to try first (`None` = ED25519, then the rest).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_id_key_type: Option<crate::sshid::SshIdKeyType>,
            /// Access token sent as `Authorization: Bearer …` (WebDAV). Takes
            /// precedence over username + password.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub bearer_token: Option<String>,
            /// TLS client certificate presented to servers requiring mTLS (WebDAV).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub client_certificate: Option<ClientCertificate>,
            /// TOTP secret (`otpauth://` URI or base32) used to answer the
            /// one-time-code prompt of keyboard-interactive logins.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub totp_secret: Option<String>,
            /// Stable id assigned by an external system (API Bridge, importers)
            /// so repeated syncs update instead of duplicating.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub external_id: Option<String>,
            /// Windows domain the login belongs to (RDP); reused on every
            /// host this login is used on.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub domain: Option<String>,
        }
    }

    schema! {
        /// TLS client certificate + private key, both PEM.
        #[derive(Default, PartialEq, Eq)]
        pub struct ClientCertificate {
            /// Certificate chain, leaf first.
            pub certificate: String,
            /// Unencrypted private key (PKCS#8, RSA or SEC1).
            pub private_key: String,
        }
    }

    schema! {
        /// SSH key. Normally the private half lives here; for
        /// [`AGENT_KEY_TYPE`] keys only `public_key` is set and an SSH agent
        /// on the connecting device does the signing.
        #[derive(Default)]
        pub struct SshKey {
            /// Label.
            pub label: String,
            /// PEM / OpenSSH private key (empty for agent-backed keys).
            #[serde(default)]
            pub private_key: String,
            /// Public key line.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub public_key: Option<String>,
            /// Passphrase.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub passphrase: Option<String>,
            /// Key type (`ed25519`, `rsa`, `ecdsa`, `fido2`, `agent`…).
            #[serde(default)]
            pub key_type: String,
            /// For FIDO2 resident keys: the credential id.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub fido2_credential_id: Option<String>,
            /// FIDO2 key attached to the account's SSH ID (managed from
            /// Settings → SSH ID, not listed in the Keychain).
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub ssh_id: bool,
            /// Stable id assigned by an external system (API Bridge, importers)
            /// so repeated syncs update instead of duplicating.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub external_id: Option<String>,
            /// OpenID sign-in of an [`OPKSSH_KEY_TYPE`] key.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub oidc: Option<OidcKeyOptions>,
            /// What the key is for: built-in [`super::KEY_USES`] values and the user's
            /// own labels. Empty = SSH login, as every key was before uses.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub uses: Vec<String>,
            /// Tags of the key's vault, the same ones hosts carry.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tag_ids: Vec<Uuid>,
            /// Colour chosen by the user (`#rrggbb`); tints the key's tile.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Icon chosen by the user (same values as [`Host::icon`]).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Free notes.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
        }
    }

    schema! {
        /// Which provider an OpenID (opkssh) key signs in with. Empty fields
        /// fall back to the provider, and no provider to the vault's default.
        #[derive(Default, PartialEq, Eq)]
        pub struct OidcKeyOptions {
            /// [`OidcProvider`] in the key's vault; `None` = the vault default.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub provider_id: Option<Uuid>,
            /// Overrides the provider's issuer.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub issuer: Option<String>,
            /// Overrides the provider's client ID.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub client_id: Option<String>,
            /// Certificate principals; empty = opkssh's `opkssh-wildcard`.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub principals: Vec<String>,
            /// The provider account to sign in as (e.g. `mke-adm`); `None` =
            /// whoever signs in. Keys with different accounts never share
            /// a sign-in.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub account: Option<String>,
        }
    }

    schema! {
        /// OpenID provider that opkssh keys sign in with, as hosts list it
        /// in `/etc/opk/providers`. Lives in a vault, so a team vault gives
        /// the whole team the same provider.
        #[derive(Default, PartialEq, Eq)]
        pub struct OidcProvider {
            /// Label.
            pub label: String,
            /// Issuer URL.
            pub issuer: String,
            /// Client ID (a public client with PKCE).
            pub client_id: String,
            /// Only for providers that insist on one; browsers cannot use it.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub client_secret: Option<String>,
            /// Extra scopes; empty = `openid profile email`.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub scopes: Vec<String>,
            /// Used by keys of this vault that name no provider.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub default: bool,
            /// Reuse a certificate this long after sign-in (match the hosts'
            /// expiry policy, e.g. 86400 for `24h`); `None` = until the ID
            /// token expires.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub reuse_secs: Option<u64>,
            /// Expiry policy written to `/etc/opk/providers` by host setup
            /// (`12h`, `24h`, `48h`, `1week`, `oidc`, `oidc-refreshed`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub expiration_policy: Option<String>,
        }
    }

    schema! {
        /// API key the Agent uses to call the model (issue #323). Kept in the member's personal
        /// vault (or the device's local vault when signed out); the app sends it only to the
        /// provider's API, never to a host or the Labterm server.
        #[derive(Default, PartialEq, Eq)]
        pub struct AiKey {
            /// Label.
            pub label: String,
            /// `anthropic` (the Claude API). Others may follow.
            #[serde(default = "ai_provider_anthropic")]
            pub provider: String,
            /// The key itself.
            pub api_key: String,
            /// Model the Agent starts with; `None` = the app's default.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub model: Option<String>,
            /// Used when the Agent opens without a choice.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub default: bool,
        }
    }

    fn ai_provider_anthropic() -> String {
        AI_PROVIDER_ANTHROPIC.into()
    }

    /// [`AiKey::provider`] of the Claude API.
    pub const AI_PROVIDER_ANTHROPIC: &str = "anthropic";

    schema! {
        /// A named secret value for automation (docs/KEYD.md, section 3): a Git hosting
        /// token, an unlock key. `labterm keyd` hands it to a systemd unit as a credential
        /// or to `labterm secret get`, under the host's `[[secret]]` rules, which name it
        /// by [`Secret::name`].
        #[derive(Default, PartialEq, Eq)]
        pub struct Secret {
            /// Name the host's rules use (`gitsync-token`). Unique within a vault.
            pub name: String,
            /// The value, as handed out. Never logged.
            pub value: String,
            /// Last day the value is valid (`YYYY-MM-DD`), when it expires. keyd warns
            /// 14 days ahead.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub expires_on: Option<String>,
            /// Group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub group_id: Option<Uuid>,
            /// Free-form notes (where it comes from, how to rotate it).
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
        }
    }

    schema! {
        /// A Labdex inventory read as a dashboard (the Lab panel, docs/DASHBOARDS.md): its
        /// hosts, whether they are up, and drift. Read-only: the app refuses a token that may
        /// change Labdex. The token lives in the entity, so it is end-to-end encrypted with
        /// the vault like a cluster's.
        #[derive(Default, PartialEq, Eq)]
        pub struct LabdexSource {
            /// Label.
            pub label: String,
            /// Labdex's address (`https://labdex.example.com`, or with a path prefix behind a
            /// proxy). https only.
            pub url: String,
            /// A read-only Labdex API token (`ldx_…`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub token: Option<String>,
            /// Pinned CA bundle (PEM) Labdex's certificate must chain to; `None` = the public
            /// CAs the app ships with.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ca_pem: Option<String>,
            /// Name the certificate must carry when it differs from the URL's host.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tls_server_name: Option<String>,
            /// An SSH host to tunnel through (`None` = straight from this device).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub host_id: Option<Uuid>,
            /// The VPN network that reaches Labdex.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// Free-form notes.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
        }
    }

    schema! {
        /// A web UI as an item of its own (docs/WEB_LINKS.md): a URL, the ways to reach it,
        /// tried in order, and the certificates it may present. It lives in groups like hosts
        /// and clusters and belongs to no host.
        #[derive(Default, PartialEq, Eq)]
        pub struct WebLinkItem {
            /// Label.
            pub label: String,
            /// What the browser tab opens (`https://pve.example.com:8006/`). `http` or
            /// `https`, a host, no user or password.
            pub url: String,
            /// Ways in, tried in order; the first that connects is used. Empty = direct.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub routes: Vec<WebRoute>,
            /// Server keys the tab trusts although the device doesn't, as on
            /// [`WebLink::cert_pins`]. They hold on every route, so no route can bring
            /// another certificate.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub cert_pins: Vec<String>,
            /// Group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub group_id: Option<Uuid>,
            /// Tags.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tag_ids: Vec<Uuid>,
            /// Icon (`custom:data:…`); `None` = the globe.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Colour (`#rrggbb`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Free-form notes.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
        }
    }

    schema! {
        /// One way to reach a [`WebLinkItem`].
        #[derive(Default, PartialEq, Eq)]
        pub struct WebRoute {
            /// [`super::WEB_ROUTE_DIRECT`], [`super::WEB_ROUTE_VPN`] or [`super::WEB_ROUTE_SSH`].
            pub kind: String,
            /// The VPN network, for [`super::WEB_ROUTE_VPN`].
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// The SSH host to go through, for [`super::WEB_ROUTE_SSH`].
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub host_id: Option<Uuid>,
            /// Where the SSH host connects on to, when not the URL's host: `localhost` for a
            /// UI that listens on the SSH host's loopback only. The tab still shows and
            /// checks the URL's name.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub target: Option<String>,
        }
    }

    schema! {
        /// A Kubernetes cluster shown as a dashboard (docs/DASHBOARDS.md). Read-only: Labterm
        /// lists nodes, workloads, pods and events and changes nothing. The credential lives in
        /// the entity, so it is end-to-end encrypted with the vault like a host's password.
        #[derive(Default, PartialEq, Eq)]
        pub struct Cluster {
            /// Label.
            pub label: String,
            /// How the cluster is read: [`CLUSTER_SOURCE_KUBECTL`] (kubectl on
            /// [`Cluster::host_id`]) or [`CLUSTER_SOURCE_API`] (the API server, from the app).
            #[serde(default = "cluster_source_kubectl")]
            pub source: String,
            /// API server URL (`https://k8s.example.com:6443`); the API source only.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub server: String,
            /// Name the server certificate must carry when it differs from the URL's host.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub tls_server_name: Option<String>,
            /// Pinned CA bundle (PEM) the API server's certificate must chain to. Never
            /// learned on first use.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ca_pem: Option<String>,
            /// [`CLUSTER_AUTH_TOKEN`], [`CLUSTER_AUTH_CLIENT_CERT`] or `none`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub auth: String,
            /// Bearer token (a service account's).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub token: Option<String>,
            /// Client certificate (PEM) from a kubeconfig.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub client_cert_pem: Option<String>,
            /// The client certificate's private key (PEM).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub client_key_pem: Option<String>,
            /// kubectl source: the SSH host that runs kubectl. API source: an SSH host to
            /// tunnel through to the API server (`None` = straight from this device).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub host_id: Option<Uuid>,
            /// API source: the VPN network that reaches the API server.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub transport_id: Option<Uuid>,
            /// kubectl source: `--context` (`None` = the host's current context).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub context: Option<String>,
            /// Namespaces to show; empty = all.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub namespaces: Vec<String>,
            /// Group.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub group_id: Option<Uuid>,
            /// Tags.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tag_ids: Vec<Uuid>,
            /// Icon (`kubernetes`, `custom:data:…`); `None` = the Kubernetes icon.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Colour (`#rrggbb`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Free-form notes.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
            /// Tools that run in or next to the cluster: Alertmanager and VictoriaLogs read
            /// through the API server's service proxy, Grafana opened as a host's web link.
            /// A kind with no entry here is looked for by its usual service names.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tools: Vec<ClusterTool>,
        }
    }

    schema! {
        /// One tool of a [`Cluster`].
        #[derive(Default, PartialEq, Eq)]
        pub struct ClusterTool {
            /// [`super::CLUSTER_TOOL_ALERTMANAGER`], [`super::CLUSTER_TOOL_VICTORIALOGS`] or
            /// [`super::CLUSTER_TOOL_GRAFANA`].
            pub kind: String,
            /// The Service's namespace (Alertmanager, VictoriaLogs).
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub namespace: String,
            /// The Service's name.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub service: String,
            /// The Service's port, by name or number.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub port: String,
            /// `https` when the Service speaks TLS; empty = `http`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub scheme: String,
            /// Path the tool is served under (`/alertmanager`); empty = `/`.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub path: String,
            /// Grafana: the web link item that opens it.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub web_link_id: Option<Uuid>,
            /// Grafana, before links were items: the host whose web link
            /// opens it.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub host_id: Option<Uuid>,
            /// Grafana: that web link's scheme.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub link_scheme: String,
            /// Grafana: that web link's port.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub link_port: Option<u16>,
            /// Turned off: not looked for and not shown.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub off: bool,
        }
    }

    /// [`ClusterTool::kind`]: Prometheus Alertmanager (`/api/v2/alerts`).
    pub const CLUSTER_TOOL_ALERTMANAGER: &str = "alertmanager";
    /// [`ClusterTool::kind`]: VictoriaLogs (`/select/logsql/query`).
    pub const CLUSTER_TOOL_VICTORIALOGS: &str = "victorialogs";
    /// [`ClusterTool::kind`]: Grafana, as a web link.
    pub const CLUSTER_TOOL_GRAFANA: &str = "grafana";

    schema! {
        /// A folder on a host where Claude Code runs (docs/CLAUDE_CODE.md). Labterm lists the
        /// Claude Code sessions in it and opens them in a terminal; the conversations stay on
        /// the host. One kind for every feature that works in a host folder.
        #[derive(Default, PartialEq, Eq)]
        pub struct Project {
            /// Label; empty = the folder's last part.
            pub label: String,
            /// The SSH host the folder is on.
            pub host_id: Uuid,
            /// Absolute path on the host, or `~/…` for the login user's home.
            pub path: String,
            /// Icon (`custom:data:…`); `None` = the default project icon.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub icon: Option<String>,
            /// Colour (`#rrggbb`).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// Free-form notes.
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub notes: String,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
        }
    }

    fn cluster_source_kubectl() -> String {
        CLUSTER_SOURCE_KUBECTL.into()
    }

    /// [`Cluster::source`]: kubectl on an SSH host.
    pub const CLUSTER_SOURCE_KUBECTL: &str = "kubectl";
    /// [`Cluster::source`]: the API server.
    pub const CLUSTER_SOURCE_API: &str = "api";
    /// [`Cluster::auth`]: bearer token.
    pub const CLUSTER_AUTH_TOKEN: &str = "token";
    /// [`Cluster::auth`]: client certificate.
    pub const CLUSTER_AUTH_CLIENT_CERT: &str = "client_cert";

    schema! {
        /// Overlay network the app joins by itself, in userspace, to reach
        /// hosts whose [`SshConfig::transport_id`] names it: no system VPN
        /// and no other app. The network only carries the SSH bytes; host
        /// keys are still checked as for a direct connection.
        #[derive(Default, PartialEq, Eq)]
        pub struct Transport {
            /// Label.
            pub label: String,
            /// [`super::TRANSPORT_NETBIRD`] or [`super::TRANSPORT_TAILSCALE`].
            pub provider: String,
            /// Management server (Tailscale: control server, e.g. a
            /// Headscale); `None` = the provider's cloud.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub management_url: Option<String>,
            /// Setup key every device of this vault joins with. Anyone who
            /// can read the vault can use it: prefer a reusable, ephemeral
            /// key limited to a group that the network's ACLs only let
            /// reach SSH. Optional so a sign-in can replace it later.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub setup_key: Option<String>,
            /// Try a host's LAN address directly first (the device is on
            /// the host's network, at home) and use the network only when
            /// that doesn't answer.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub direct_first: bool,
            /// Seconds the network stays up after its last connection
            /// closed; `None` = the app's default (2 minutes), `0` = until
            /// the user disconnects it.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub idle_secs: Option<u32>,
        }
    }

    schema! {
        /// SSH certificate paired with a key.
        #[derive(Default)]
        pub struct SshCertificate {
            /// Label.
            pub label: String,
            /// Certificate content.
            pub certificate: String,
            /// The key it certifies.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_key_id: Option<Uuid>,
        }
    }

    schema! {
        /// Pinned server host key.
        #[derive(Default)]
        pub struct KnownHost {
            /// `host[:port]`.
            pub hostname: String,
            /// Key type.
            pub key_type: String,
            /// Base64 key.
            pub public_key: String,
            /// Fingerprint (SHA256).
            #[serde(default)]
            pub fingerprint: String,
        }
    }

    schema! {
        /// Command snippet.
        #[derive(Default)]
        pub struct Snippet {
            /// Label.
            pub label: String,
            /// Script body; may contain `{{variables}}`.
            pub script: String,
            /// Package.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub package_id: Option<Uuid>,
            /// Close terminal after running.
            #[serde(default)]
            pub close_after_run: bool,
            /// Sort order.
            #[serde(default)]
            pub sort_order: i32,
            /// Stable id assigned by an external system (API Bridge, importers)
            /// so repeated syncs update instead of duplicating.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub external_id: Option<String>,
        }
    }

    schema! {
        /// Snippet folder.
        #[derive(Default)]
        pub struct SnippetPackage {
            /// Label.
            pub label: String,
            /// Parent package.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub parent_id: Option<Uuid>,
        }
    }

    schema! {
        /// Host a snippet is configured to run on (an execution target).
        #[derive(Default)]
        pub struct HostSnippet {
            /// Host.
            pub host_id: Uuid,
            /// Snippet.
            pub snippet_id: Uuid,
            /// Execution order.
            #[serde(default)]
            pub sort_order: i32,
        }
    }

    schema! {
        /// Port-forwarding rule.
        #[derive(Default)]
        pub struct PfRule {
            /// Label.
            pub label: String,
            /// Host providing the tunnel.
            pub host_id: Uuid,
            /// `local`, `remote`, `dynamic`.
            pub kind: String,
            /// Bind address (local side).
            #[serde(default)]
            pub bound_address: String,
            /// Local port.
            pub local_port: u16,
            /// Remote host (not used for dynamic).
            #[serde(default)]
            pub remote_host: String,
            /// Remote port.
            #[serde(default)]
            pub remote_port: u16,
            /// Auto-start when app launches.
            #[serde(default)]
            pub auto_start: bool,
        }
    }

    schema! {
        /// SOCKS / HTTP proxy.
        #[derive(Default)]
        pub struct Proxy {
            /// `socks4`, `socks5`, `http`.
            pub kind: String,
            /// Host.
            pub host: String,
            /// Port.
            pub port: u16,
            /// Identity for proxy auth; takes precedence over the inline
            /// username/password below.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// Inline proxy username (HTTP, SOCKS5; SOCKS4 sends it as the user id).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub username: Option<String>,
            /// Inline proxy password (HTTP, SOCKS5 only).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub password: Option<String>,
        }
    }

    schema! {
        /// Ordered list of jump hosts.
        #[derive(Default)]
        pub struct HostChain {
            /// Label.
            pub label: String,
            /// Hosts in order.
            pub host_ids: Vec<Uuid>,
        }
    }

    schema! {
        /// Tag.
        #[derive(Default)]
        pub struct Tag {
            /// Label.
            pub label: String,
            /// Color (hex).
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub color: Option<String>,
            /// SSH defaults for hosts carrying the tag. Tags rank below
            /// groups: host > group chain (nearest first) > tags > defaults.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub ssh_config_id: Option<Uuid>,
            /// Order among a host's tags when several set the same field:
            /// the higher priority wins, then the label (A before Z), then
            /// the id.
            #[serde(default, skip_serializing_if = "is_zero")]
            pub priority: i32,
            /// Web UIs every host with the tag gets (see [`Host::web_links`]).
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub web_links: Vec<WebLink>,
        }
    }

    schema! {
        /// Host ↔ tag link.
        #[derive(Default)]
        pub struct TagHost {
            /// Host.
            pub host_id: Uuid,
            /// Tag.
            pub tag_id: Uuid,
        }
    }

    schema! {
        /// Port knocking sequence.
        #[derive(Default)]
        pub struct PortKnocking {
            /// Label.
            pub label: String,
            /// Ports in order.
            pub ports: Vec<u16>,
            /// Delay between knocks (ms).
            #[serde(default)]
            pub delay_ms: u32,
        }
    }

    schema! {
        /// Cloud provider import credentials.
        #[derive(Default)]
        pub struct CloudImport {
            /// Label.
            pub label: String,
            /// `aws`, `digitalocean`, `gcp`, `azure`, `hetzner`…
            pub provider: String,
            /// Provider-specific credentials JSON.
            pub credentials: serde_json::Value,
            /// Regions to scan.
            #[serde(default)]
            pub regions: Vec<String>,
            /// Target group for imported hosts.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub group_id: Option<Uuid>,
        }
    }

    schema! {
        /// A member's own credentials for hosts of a team vault. Lives only
        /// in the member's personal or local vault and points at the team
        /// item by id; team items never point back. See
        /// `docs/personal-overlays.md`.
        #[derive(Default, PartialEq, Eq)]
        pub struct HostOverlay {
            /// Label.
            #[serde(default)]
            pub label: String,
            /// The team vault whose hosts this applies to.
            pub target_vault_id: Uuid,
            /// [`super::OVERLAY_SCOPE_HOST`], `group`, `tag`, `vault` or
            /// `credential`.
            pub scope: String,
            /// Host, group, tag or member credential in the team vault;
            /// `None` for `vault`.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub target_id: Option<Uuid>,
            /// Credentials in the overlay's own vault.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub identity_id: Option<Uuid>,
            /// Your own admin credential (in the overlay's vault) for
            /// "Connect as admin"; wins over the team's.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub admin_identity_id: Option<Uuid>,
            /// OpenID (opkssh) key in the overlay's own vault.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub oidc_key_id: Option<Uuid>,
            /// `host` scope: the address the overlay was made for. When the
            /// team changes the host's address the overlay pauses.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub pinned_address: Option<String>,
            /// `host` scope: the SSH port the overlay was made for.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub pinned_port: Option<u16>,
            /// `host` scope: how the connection reached the host when the
            /// overlay was made (proxy, gateway, overlay network, jump
            /// hosts); `None` = dialled directly. When the team changes it
            /// the overlay pauses, like for a changed address.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub pinned_route: Option<String>,
            /// Forward the SSH agent. Never taken from the team's settings.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub agent_forwarding: bool,
            /// Forward X11. Never taken from the team's settings.
            #[serde(default, skip_serializing_if = "std::ops::Not::not")]
            pub forward_x11: bool,
        }
    }

    schema! {
        /// A vault the user pinned to the top of their vault switchers.
        /// Lives only in the user's personal (or local) vault, so pins
        /// follow the user across devices and a team never sees them.
        #[derive(Default, PartialEq, Eq)]
        pub struct VaultPin {
            /// The pinned vault (any vault the user can open).
            pub vault_id: Uuid,
            /// Sort key among the user's pins; lower comes first.
            #[serde(default)]
            pub order: i64,
        }
    }

    schema! {
        /// Saved workspace (layout of tabs / splits).
        #[derive(Default)]
        pub struct Workspace {
            /// Label.
            pub label: String,
            /// Layout tree JSON (client-defined).
            pub layout: serde_json::Value,
        }
    }

    schema! {
        /// Bookmark inside a session log.
        #[derive(Default)]
        pub struct LogBookmark {
            /// Session log id.
            pub log_id: Uuid,
            /// Byte offset.
            pub offset: u64,
            /// Note.
            #[serde(default)]
            pub note: String,
        }
    }

    schema! {
        /// User-defined terminal colour scheme (imported or built in the
        /// editor). Referenced from `Host::color_scheme` / `Group::color_scheme`
        /// by entity id. Colours are `#rrggbb`; `selection` may carry alpha.
        #[derive(Default)]
        pub struct ColorScheme {
            /// Display name.
            pub name: String,
            /// Background.
            pub background: String,
            /// Default text.
            pub foreground: String,
            /// Cursor.
            pub cursor: String,
            /// Selection background (`#rrggbbaa`); derived from the foreground when absent.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub selection: Option<String>,
            /// The 16 ANSI colours in xterm order: black, red, green, yellow,
            /// blue, magenta, cyan, white, then the bright eight.
            pub ansi: Vec<String>,
        }
    }
}

#[cfg(test)]
mod kind_tests {
    use super::*;

    #[test]
    fn every_known_kind_is_valid() {
        for k in KINDS {
            assert!(is_valid_kind(k), "{k}");
        }
    }

    #[test]
    fn valid_kind_names() {
        assert!(is_valid_kind("spaceship"));
        assert!(is_valid_kind("vpn_network2"));
        assert!(is_valid_kind(&"a".repeat(MAX_KIND_LEN)));
        for bad in ["", "Host", "2fa", "_x", "a-b", "a b", "kind!", "ü"] {
            assert!(!is_valid_kind(bad), "{bad:?}");
        }
        assert!(!is_valid_kind(&"a".repeat(MAX_KIND_LEN + 1)));
    }
}
