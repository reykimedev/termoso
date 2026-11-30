//! `manifest.toml`: who a plugin is, which hooks it implements and which effects it may ask for.
//!
//! ```toml
//! abi = 1
//! id = "dev.labdex.opkssh"
//! name = "OpenPubkey SSH"
//! version = "0.1.0"
//! publisher = "<base64 Ed25519 public key>"
//! wasm_sha256 = "<hex SHA-256 of plugin.wasm>"
//! hooks = ["credential.provide", "host.action"]
//!
//! [effects]
//! http = ["{issuer}"]            # an origin, or a url setting whose origin is used
//! browser_login = ["{issuer}"]
//! ui_notice = true
//! ssh_exec = true
//! cache_bytes = 65536
//! ssh_certify = { key_type = "opkssh", extensions = ["openpubkey-pkt"] }
//! jws_sign = { key_type = "opkssh", typ = "CIC", alg = "ES256" }
//!
//! [[settings]]
//! name = "issuer"
//! kind = "url"
//! ```
//!
//! Everything is checked when the manifest is parsed, so a manifest that exists is well-formed.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ABI_VERSION;

/// Most origins one effect may list.
pub const MAX_ORIGINS: usize = 16;
/// Most device-local cache a plugin may ask for.
pub const MAX_CACHE_BYTES: u32 = 256 * 1024;
/// Most settings one plugin may declare.
pub const MAX_SETTINGS: usize = 32;

/// Why a manifest was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ManifestError {
    /// Not TOML, an unknown field, or a wrong type.
    #[error("manifest is not valid: {0}")]
    Syntax(String),
    /// A field has a value the ABI does not accept.
    #[error("manifest field `{field}`: {reason}")]
    Field {
        /// The field.
        field: &'static str,
        /// What is wrong with it.
        reason: String,
    },
}

fn field(field: &'static str, reason: impl Into<String>) -> ManifestError {
    ManifestError::Field {
        field,
        reason: reason.into(),
    }
}

/// A place in the host where a plugin can be called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Hook {
    /// Before connecting with a key of a type the plugin registers: return a certificate.
    #[serde(rename = "credential.provide")]
    CredentialProvide,
    /// When a host key is checked: add a hint or reject. Never accepts a key.
    #[serde(rename = "hostkey.attest")]
    HostkeyAttest,
    /// An action the user picks on a host.
    #[serde(rename = "host.action")]
    HostAction,
    /// Return host records for the user to preview and import.
    #[serde(rename = "hosts.import")]
    HostsImport,
}

impl Hook {
    /// The name used in manifests and messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Hook::CredentialProvide => "credential.provide",
            Hook::HostkeyAttest => "hostkey.attest",
            Hook::HostAction => "host.action",
            Hook::HostsImport => "hosts.import",
        }
    }

    /// Whether a call of this hook may ask for `effect` at all, whatever the manifest says.
    /// Signing exists only to make a credential; commands run only when the user picked an
    /// action; an attestation can look things up but not interact with the user.
    pub fn allows(self, effect: EffectKind) -> bool {
        use EffectKind::*;
        match self {
            Hook::CredentialProvide => matches!(
                effect,
                HttpFetch | BrowserLogin | SshCertify | JwsSign | UiNotice | Cache
            ),
            Hook::HostkeyAttest => matches!(effect, HttpFetch | Cache),
            Hook::HostAction => matches!(effect, HttpFetch | SshExec | UiNotice | Cache),
            Hook::HostsImport => matches!(effect, HttpFetch | BrowserLogin | UiNotice | Cache),
        }
    }
}

/// The kinds of effect a plugin can ask for (see [`crate::Effect`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    /// `http.fetch`.
    HttpFetch,
    /// `browser.login`.
    BrowserLogin,
    /// `ssh.certify`.
    SshCertify,
    /// `jws.sign`.
    JwsSign,
    /// `ssh.exec`.
    SshExec,
    /// `ui.notice`.
    UiNotice,
    /// `cache.get` and `cache.put`.
    Cache,
}

impl EffectKind {
    /// Every kind, in a fixed order.
    pub const ALL: [EffectKind; 7] = [
        EffectKind::HttpFetch,
        EffectKind::BrowserLogin,
        EffectKind::SshCertify,
        EffectKind::JwsSign,
        EffectKind::SshExec,
        EffectKind::UiNotice,
        EffectKind::Cache,
    ];
}

/// What kind of value a setting holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingKind {
    /// Plain text.
    Text,
    /// A secret: stored encrypted in the vault, shown masked, passed only to this plugin.
    Secret,
    /// An https URL. Its origin may be named in an effect's origin list as `{name}`.
    Url,
}

/// One setting the plugin reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    /// `[a-z0-9_]{1,32}`.
    pub name: String,
    /// What it holds.
    pub kind: SettingKind,
    /// Whether the plugin cannot work without it.
    #[serde(default)]
    pub required: bool,
}

/// Rules for `ssh.certify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifyRule {
    /// The key type the plugin registers; only keys of this type are ever certified for it.
    pub key_type: String,
    /// Certificate extensions it may set. No critical options are ever allowed.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Longest validity it may ask for; absent means any (opkssh certificates are valid
    /// forever, the PK token inside carries the expiry).
    #[serde(default)]
    pub max_validity_secs: Option<u64>,
}

/// Rules for `jws.sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwsRule {
    /// The key type whose key signs.
    pub key_type: String,
    /// Required `typ` of the protected header.
    pub typ: String,
    /// Required `alg`: `ES256` or `EdDSA`.
    pub alg: String,
}

/// The effects a plugin declares.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effects {
    /// Origins `http.fetch` may reach.
    #[serde(default)]
    pub http: Vec<String>,
    /// Origins `browser.login` may open.
    #[serde(default)]
    pub browser_login: Vec<String>,
    /// `ssh.certify`, if used.
    #[serde(default)]
    pub ssh_certify: Option<CertifyRule>,
    /// `jws.sign`, if used.
    #[serde(default)]
    pub jws_sign: Option<JwsRule>,
    /// `ssh.exec` in host actions.
    #[serde(default)]
    pub ssh_exec: bool,
    /// `ui.notice`.
    #[serde(default)]
    pub ui_notice: bool,
    /// Device-local cache size; 0 = no cache.
    #[serde(default)]
    pub cache_bytes: u32,
}

/// A parsed and validated `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// ABI version, must be [`ABI_VERSION`].
    pub abi: u32,
    /// Reverse-DNS id (`dev.labdex.opkssh`).
    pub id: String,
    /// Display name.
    pub name: String,
    /// `MAJOR.MINOR.PATCH` with an optional `-pre` suffix.
    pub version: String,
    /// Base64 Ed25519 public key of the publisher that signed the manifest.
    pub publisher: String,
    /// Lowercase hex SHA-256 of `plugin.wasm`.
    pub wasm_sha256: String,
    /// Hooks implemented.
    pub hooks: Vec<Hook>,
    /// Effects it may ask for.
    #[serde(default)]
    pub effects: Effects,
    /// Settings it reads.
    #[serde(default)]
    pub settings: Vec<Setting>,
}

impl Manifest {
    /// Parse and validate `manifest.toml`.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let m: Manifest = toml::from_str(text).map_err(|e| ManifestError::Syntax(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }

    /// The publisher key.
    pub fn publisher_key(&self) -> [u8; 32] {
        // Checked in `validate`.
        let raw = STANDARD.decode(&self.publisher).unwrap_or_default();
        raw.try_into().unwrap_or([0; 32])
    }

    /// The effect kinds this manifest declares.
    pub fn declared_effects(&self) -> BTreeSet<EffectKind> {
        let e = &self.effects;
        let mut out = BTreeSet::new();
        if !e.http.is_empty() {
            out.insert(EffectKind::HttpFetch);
        }
        if !e.browser_login.is_empty() {
            out.insert(EffectKind::BrowserLogin);
        }
        if e.ssh_certify.is_some() {
            out.insert(EffectKind::SshCertify);
        }
        if e.jws_sign.is_some() {
            out.insert(EffectKind::JwsSign);
        }
        if e.ssh_exec {
            out.insert(EffectKind::SshExec);
        }
        if e.ui_notice {
            out.insert(EffectKind::UiNotice);
        }
        if e.cache_bytes > 0 {
            out.insert(EffectKind::Cache);
        }
        out
    }

    /// The setting called `name`.
    pub fn setting(&self, name: &str) -> Option<&Setting> {
        self.settings.iter().find(|s| s.name == name)
    }

    fn validate(&self) -> Result<(), ManifestError> {
        if self.abi != ABI_VERSION {
            return Err(field("abi", format!("only ABI {ABI_VERSION} is supported")));
        }
        if !is_plugin_id(&self.id) {
            return Err(field(
                "id",
                "must be reverse-DNS: lowercase labels of a-z, 0-9 and -",
            ));
        }
        if self.name.is_empty()
            || self.name.chars().count() > 64
            || self.name.chars().any(char::is_control)
        {
            return Err(field("name", "1 to 64 characters, no control characters"));
        }
        if !is_version(&self.version) {
            return Err(field(
                "version",
                "must be MAJOR.MINOR.PATCH with an optional -pre suffix",
            ));
        }
        match STANDARD.decode(&self.publisher) {
            Ok(k) if k.len() == 32 => {}
            _ => return Err(field("publisher", "must be a base64 Ed25519 public key")),
        }
        if self.wasm_sha256.len() != 64
            || !self
                .wasm_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(field("wasm_sha256", "must be 64 lowercase hex digits"));
        }
        if self.hooks.is_empty() {
            return Err(field("hooks", "at least one hook"));
        }
        let unique: BTreeSet<_> = self.hooks.iter().collect();
        if unique.len() != self.hooks.len() {
            return Err(field("hooks", "listed twice"));
        }

        if self.settings.len() > MAX_SETTINGS {
            return Err(field("settings", format!("at most {MAX_SETTINGS}")));
        }
        let mut names = BTreeSet::new();
        for s in &self.settings {
            if s.name.is_empty()
                || s.name.len() > 32
                || !s
                    .name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            {
                return Err(field("settings", format!("bad setting name {:?}", s.name)));
            }
            if !names.insert(s.name.as_str()) {
                return Err(field("settings", format!("{:?} declared twice", s.name)));
            }
        }

        let e = &self.effects;
        self.validate_origins("effects.http", &e.http)?;
        self.validate_origins("effects.browser_login", &e.browser_login)?;
        if e.cache_bytes > MAX_CACHE_BYTES {
            return Err(field(
                "effects.cache_bytes",
                format!("at most {MAX_CACHE_BYTES}"),
            ));
        }
        if let Some(c) = &e.ssh_certify {
            if !is_token(&c.key_type) {
                return Err(field("effects.ssh_certify", "bad key_type"));
            }
            if c.extensions.len() > 16 || !c.extensions.iter().all(|x| is_extension_name(x)) {
                return Err(field("effects.ssh_certify", "bad extension name"));
            }
        }
        if let Some(j) = &e.jws_sign {
            if !is_token(&j.key_type) || !is_token(&j.typ) {
                return Err(field("effects.jws_sign", "bad key_type or typ"));
            }
            if !matches!(j.alg.as_str(), "ES256" | "EdDSA") {
                return Err(field("effects.jws_sign", "alg must be ES256 or EdDSA"));
            }
        }
        // An effect no declared hook may use is a mistake in the manifest; refusing it here
        // keeps the install screen honest about what the plugin can actually do.
        for kind in self.declared_effects() {
            if !self.hooks.iter().any(|h| h.allows(kind)) {
                return Err(field(
                    "effects",
                    format!("{kind:?} is not usable by any declared hook"),
                ));
            }
        }
        Ok(())
    }

    fn validate_origins(&self, name: &'static str, list: &[String]) -> Result<(), ManifestError> {
        if list.len() > MAX_ORIGINS {
            return Err(field(name, format!("at most {MAX_ORIGINS} origins")));
        }
        for entry in list {
            if let Some(setting) = entry.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                match self.setting(setting) {
                    Some(s) if s.kind == SettingKind::Url => {}
                    _ => {
                        return Err(field(
                            name,
                            format!("{entry} must name a setting of kind url"),
                        ));
                    }
                }
            } else if literal_origin(entry).is_none() {
                return Err(field(name, format!("{entry} is not an https origin")));
            }
        }
        Ok(())
    }
}

/// `https://host[:port]` with nothing after it (a trailing `/` is fine), as an origin string.
pub(crate) fn literal_origin(s: &str) -> Option<String> {
    let u = Url::parse(s).ok()?;
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return None;
    }
    https_origin(&u)
}

/// The origin of an https URL without credentials, as `https://host[:port]`.
pub(crate) fn https_origin(u: &Url) -> Option<String> {
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    u.host_str()?;
    Some(u.origin().ascii_serialization())
}

/// [`https_origin`], or `http://` to this machine (`localhost`, `127.0.0.1`, `[::1]`): a local
/// test provider. Only a url setting, which the user typed, can name such an origin; literal
/// manifest origins are always https.
pub(crate) fn setting_origin(u: &Url) -> Option<String> {
    let loopback = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if u.scheme() == "http" && loopback && u.username().is_empty() && u.password().is_none() {
        return Some(u.origin().ascii_serialization());
    }
    https_origin(u)
}

fn is_plugin_id(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    s.len() <= 128
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

fn is_version(s: &str) -> bool {
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    s.len() <= 32
        && parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
}

/// A short identifier: `[A-Za-z0-9._-]{1,64}`.
pub(crate) fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An OpenSSH certificate extension name (`openpubkey-pkt`, `permit-pty`, `x@example.com`).
pub(crate) fn is_extension_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn manifest(extra: &str) -> String {
        format!(
            "abi = 1\nid = \"dev.example.test\"\nname = \"Test\"\nversion = \"0.1.0\"\n\
             publisher = \"{KEY}\"\nwasm_sha256 = \"{}\"\nhooks = [\"credential.provide\"]\n{extra}",
            "0".repeat(64)
        )
    }

    #[test]
    fn parses_a_full_manifest() {
        let m = Manifest::parse(&manifest(
            "[effects]\nhttp = [\"{issuer}\", \"https://login.example.com\"]\nbrowser_login = [\"{issuer}\"]\n\
             ssh_certify = { key_type = \"opkssh\", extensions = [\"openpubkey-pkt\"] }\n\
             jws_sign = { key_type = \"opkssh\", typ = \"CIC\", alg = \"ES256\" }\ncache_bytes = 1024\n\
             [[settings]]\nname = \"issuer\"\nkind = \"url\"\nrequired = true\n",
        ))
        .unwrap();
        assert_eq!(m.hooks, vec![Hook::CredentialProvide]);
        assert_eq!(m.declared_effects().len(), 5);
    }

    #[test]
    fn refuses_bad_fields() {
        let bad = [
            manifest("").replace("abi = 1", "abi = 2"),
            manifest("").replace("dev.example.test", "Example"),
            manifest("").replace("0.1.0", "1.0"),
            manifest("unknown = 1\n"),
            manifest("[effects]\nhttp = [\"http://plain.example.com\"]\n"),
            manifest("[effects]\nhttp = [\"https://example.com/path\"]\n"),
            manifest("[effects]\nhttp = [\"https://user:pw@example.com\"]\n"),
            manifest("[effects]\nhttp = [\"{missing}\"]\n"),
            manifest("[effects]\nhttp = [\"{t}\"]\n[[settings]]\nname = \"t\"\nkind = \"text\"\n"),
            // credential.provide may not run commands.
            manifest("[effects]\nssh_exec = true\n"),
            manifest("[effects]\njws_sign = { key_type = \"k\", typ = \"CIC\", alg = \"none\" }\n"),
            manifest("[effects]\ncache_bytes = 999999999\n"),
            manifest("").replace("[\"credential.provide\"]", "[]"),
            manifest("").replace(
                "[\"credential.provide\"]",
                "[\"host.action\", \"host.action\"]",
            ),
        ];
        for text in bad {
            assert!(Manifest::parse(&text).is_err(), "accepted:\n{text}");
        }
    }

    #[test]
    fn hook_matrix_keeps_signing_and_exec_apart() {
        assert!(Hook::CredentialProvide.allows(EffectKind::SshCertify));
        assert!(!Hook::CredentialProvide.allows(EffectKind::SshExec));
        assert!(Hook::HostAction.allows(EffectKind::SshExec));
        assert!(!Hook::HostAction.allows(EffectKind::JwsSign));
        for kind in EffectKind::ALL {
            let ok = matches!(kind, EffectKind::HttpFetch | EffectKind::Cache);
            assert_eq!(Hook::HostkeyAttest.allows(kind), ok, "{kind:?}");
        }
    }
}
