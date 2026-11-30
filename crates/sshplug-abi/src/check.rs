//! The one place that decides whether a plugin may have an effect performed.
//!
//! Every host runs every effect through [`Policy::check`] before doing anything. An effect passes
//! only when all of these hold: the current hook may use that kind of effect at all, the manifest
//! declares it, the user granted it, and its arguments fit the manifest's rules (origins, key
//! type, extensions, header and size limits). A refusal ends the hook call.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use url::Url;

use crate::manifest::{EffectKind, Hook, Manifest, is_token, literal_origin, setting_origin};
use crate::message::{CertTemplate, Effect};

/// Longest URL an effect may carry.
pub const MAX_URL: usize = 8 * 1024;
/// Largest request body.
pub const MAX_BODY: usize = 64 * 1024;
/// Largest response body the host hands back for `http.fetch`.
pub const MAX_RESPONSE_BODY: usize = 1024 * 1024;
/// Most request headers.
pub const MAX_HEADERS: usize = 32;
/// Largest `jws.sign` header or payload (base64url text).
pub const MAX_JWS_PART: usize = 64 * 1024;
/// Largest certificate extension value (an opkssh PK token is a few KiB).
pub const MAX_EXTENSION_VALUE: usize = 16 * 1024;
/// Most certificate principals.
pub const MAX_PRINCIPALS: usize = 32;
/// Largest `ssh.exec` script.
pub const MAX_SCRIPT: usize = 64 * 1024;
/// Longest `ui.notice` text, in characters.
pub const MAX_NOTICE_CHARS: usize = 2000;

/// Headers a plugin may not set: the host owns cookies, framing and the target host.
const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "cookie",
    "host",
    "keep-alive",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Why an effect (or a call) was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}refused: {reason}", kind.map(|k| format!("{k:?} ")).unwrap_or_default())]
pub struct Refusal {
    /// The effect kind, when the refusal is about one.
    pub kind: Option<EffectKind>,
    /// Why.
    pub reason: String,
}

fn refuse(kind: EffectKind, reason: impl Into<String>) -> Refusal {
    Refusal {
        kind: Some(kind),
        reason: reason.into(),
    }
}

/// The effect kinds the user granted a plugin at install time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants(BTreeSet<EffectKind>);

impl Grants {
    /// Nothing granted.
    pub fn none() -> Self {
        Self::default()
    }

    /// Everything the manifest declares (what "Install" grants after the review screen).
    pub fn all_declared(manifest: &Manifest) -> Self {
        Self(manifest.declared_effects())
    }

    /// Exactly these kinds.
    pub fn of(kinds: impl IntoIterator<Item = EffectKind>) -> Self {
        Self(kinds.into_iter().collect())
    }

    /// Whether `kind` is granted.
    pub fn contains(&self, kind: EffectKind) -> bool {
        self.0.contains(&kind)
    }
}

/// An effect that passed the check, with what the host needs to perform it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedEffect {
    /// The effect as the plugin asked for it.
    pub effect: Effect,
    /// Origin of the URL, for `http.fetch` and `browser.login` (also what the audit log shows).
    pub origin: Option<String>,
    /// For `jws.sign`: the exact ASCII the host signs (`protected.payload`).
    pub signing_input: Option<String>,
}

impl CheckedEffect {
    /// The kind.
    pub fn kind(&self) -> EffectKind {
        self.effect.kind()
    }
}

/// What one hook call of one plugin may do.
#[derive(Debug, Clone)]
pub struct Policy {
    manifest: Manifest,
    hook: Hook,
    grants: Grants,
    http: BTreeSet<String>,
    browser: BTreeSet<String>,
}

impl Policy {
    /// The policy for calling `hook` on the plugin with `settings` (its own settings for the vault
    /// the host lives in). Origins named as `{setting}` resolve from these settings; a missing or
    /// non-https value simply allows nothing, except `http://` to this machine (a local test
    /// provider the user set up).
    pub fn new(
        manifest: &Manifest,
        grants: Grants,
        hook: Hook,
        settings: &Map<String, Value>,
    ) -> Result<Self, Refusal> {
        if !manifest.hooks.contains(&hook) {
            return Err(Refusal {
                kind: None,
                reason: format!("plugin does not implement {}", hook.as_str()),
            });
        }
        let declared = manifest.declared_effects();
        if let Some(extra) = grants.0.iter().find(|k| !declared.contains(k)) {
            return Err(Refusal {
                kind: Some(*extra),
                reason: "granted but not declared in the manifest".into(),
            });
        }
        let resolve = |list: &[String]| -> BTreeSet<String> {
            list.iter()
                .filter_map(|entry| {
                    match entry.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        Some(name) => settings
                            .get(name)
                            .and_then(Value::as_str)
                            .and_then(|v| Url::parse(v).ok())
                            .and_then(|u| setting_origin(&u)),
                        None => literal_origin(entry),
                    }
                })
                .collect()
        };
        Ok(Self {
            http: resolve(&manifest.effects.http),
            browser: resolve(&manifest.effects.browser_login),
            manifest: manifest.clone(),
            hook,
            grants,
        })
    }

    /// The hook this policy is for.
    pub fn hook(&self) -> Hook {
        self.hook
    }

    /// The manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Origins `http.fetch` may reach in this call.
    pub fn http_origins(&self) -> &BTreeSet<String> {
        &self.http
    }

    /// Decide on `effect`.
    pub fn check(&self, effect: Effect) -> Result<CheckedEffect, Refusal> {
        let kind = effect.kind();
        if !self.hook.allows(kind) {
            return Err(refuse(
                kind,
                format!("not allowed in {}", self.hook.as_str()),
            ));
        }
        if !self.manifest.declared_effects().contains(&kind) {
            return Err(refuse(kind, "not declared in the manifest"));
        }
        if !self.grants.contains(kind) {
            return Err(refuse(kind, "not granted"));
        }
        let mut origin = None;
        let mut signing_input = None;
        let effects = &self.manifest.effects;
        match &effect {
            Effect::HttpFetch {
                method,
                url,
                headers,
                body,
            } => {
                if !matches!(method.as_str(), "GET" | "POST") {
                    return Err(refuse(kind, "method must be GET or POST"));
                }
                origin = Some(self.allowed_origin(kind, url, &self.http)?);
                if headers.len() > MAX_HEADERS {
                    return Err(refuse(kind, "too many headers"));
                }
                for (name, value) in headers {
                    let lower = name.to_ascii_lowercase();
                    if !is_header_name(name)
                        || FORBIDDEN_HEADERS.contains(&lower.as_str())
                        || lower.starts_with("proxy-")
                    {
                        return Err(refuse(kind, format!("header {name:?} not allowed")));
                    }
                    if value.len() > MAX_URL || value.chars().any(|c| c.is_control() && c != '\t') {
                        return Err(refuse(kind, format!("header {name:?} has a bad value")));
                    }
                }
                if body.as_ref().is_some_and(|b| b.len() > MAX_BODY) {
                    return Err(refuse(kind, "body too large"));
                }
            }
            Effect::BrowserLogin { authorize_url } => {
                origin = Some(self.allowed_origin(kind, authorize_url, &self.browser)?);
            }
            Effect::SshCertify(t) => {
                let rule = effects
                    .ssh_certify
                    .as_ref()
                    .ok_or_else(|| refuse(kind, "no rule"))?;
                check_template(t, &rule.key_type, &rule.extensions, rule.max_validity_secs)
                    .map_err(|r| refuse(kind, r))?;
            }
            Effect::JwsSign { protected, payload } => {
                let rule = effects
                    .jws_sign
                    .as_ref()
                    .ok_or_else(|| refuse(kind, "no rule"))?;
                for part in [protected, payload] {
                    if part.is_empty() || part.len() > MAX_JWS_PART || !is_base64url(part) {
                        return Err(refuse(kind, "parts must be unpadded base64url"));
                    }
                }
                let header = URL_SAFE_NO_PAD
                    .decode(protected)
                    .ok()
                    .and_then(|h| serde_json::from_slice::<Map<String, Value>>(&h).ok())
                    .ok_or_else(|| refuse(kind, "protected header is not a JSON object"))?;
                if header.get("typ").and_then(Value::as_str) != Some(rule.typ.as_str())
                    || header.get("alg").and_then(Value::as_str) != Some(rule.alg.as_str())
                {
                    return Err(refuse(
                        kind,
                        format!("header must have typ {} and alg {}", rule.typ, rule.alg),
                    ));
                }
                // An SSH user-auth signature input starts with a length-prefixed binary session
                // id; this one is base64url text with one dot, so the two can never coincide.
                signing_input = Some(format!("{protected}.{payload}"));
            }
            Effect::SshExec { script } => {
                if script.is_empty() || script.len() > MAX_SCRIPT || script.contains('\0') {
                    return Err(refuse(kind, "script empty, too long or contains NUL"));
                }
            }
            Effect::UiNotice { text } => {
                if text.is_empty()
                    || text.chars().count() > MAX_NOTICE_CHARS
                    || text
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\t')
                {
                    return Err(refuse(
                        kind,
                        "text empty, too long or has control characters",
                    ));
                }
            }
            Effect::CacheGet { key } => {
                if !is_token(key) {
                    return Err(refuse(kind, "bad cache key"));
                }
            }
            Effect::CachePut { key, value } => {
                if !is_token(key) {
                    return Err(refuse(kind, "bad cache key"));
                }
                if value.len() > effects.cache_bytes as usize {
                    return Err(refuse(kind, "value larger than the plugin's cache"));
                }
            }
        }
        Ok(CheckedEffect {
            effect,
            origin,
            signing_input,
        })
    }

    fn allowed_origin(
        &self,
        kind: EffectKind,
        url: &str,
        allowed: &BTreeSet<String>,
    ) -> Result<String, Refusal> {
        if url.len() > MAX_URL {
            return Err(refuse(kind, "URL too long"));
        }
        let parsed = Url::parse(url).map_err(|_| refuse(kind, "not a URL"))?;
        // http passes here only for loopback, and then only matches an origin that came from a
        // url setting (see `setting_origin`).
        let origin = setting_origin(&parsed)
            .ok_or_else(|| refuse(kind, "must be https without credentials"))?;
        if !allowed.contains(&origin) {
            return Err(refuse(kind, format!("{origin} is not a declared origin")));
        }
        Ok(origin)
    }
}

fn check_template(
    t: &CertTemplate,
    key_type: &str,
    extensions: &[String],
    max_validity: Option<u64>,
) -> Result<(), String> {
    if t.key_type != key_type {
        return Err(format!("only keys of type {key_type} can be certified"));
    }
    if t.principals.is_empty() || t.principals.len() > MAX_PRINCIPALS {
        return Err(format!("1 to {MAX_PRINCIPALS} principals"));
    }
    if t.principals
        .iter()
        .any(|p| p.is_empty() || p.len() > 256 || p.chars().any(char::is_control))
    {
        return Err("bad principal".into());
    }
    if t.key_id.len() > 256 || t.key_id.chars().any(char::is_control) {
        return Err("bad key id".into());
    }
    if t.valid_after >= t.valid_before {
        return Err("valid_after must be before valid_before".into());
    }
    if let Some(max) = max_validity
        && t.valid_before - t.valid_after > max
    {
        return Err(format!("valid for longer than {max} s"));
    }
    if !t.critical_options.is_empty() {
        return Err("critical options are not allowed".into());
    }
    for (name, value) in &t.extensions {
        if !extensions.contains(name) {
            return Err(format!("extension {name:?} not declared"));
        }
        if value.len() > MAX_EXTENSION_VALUE {
            return Err(format!("extension {name:?} too large"));
        }
    }
    Ok(())
}

fn is_base64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_header_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn manifest(hooks: &str, effects: &str) -> Manifest {
        Manifest::parse(&format!(
            "abi = 1\nid = \"dev.example.test\"\nname = \"Test\"\nversion = \"0.1.0\"\n\
             publisher = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\nwasm_sha256 = \"{}\"\n\
             hooks = {hooks}\n[effects]\n{effects}\n[[settings]]\nname = \"issuer\"\nkind = \"url\"\n",
            "0".repeat(64)
        ))
        .unwrap()
    }

    fn opkssh() -> Manifest {
        manifest(
            "[\"credential.provide\", \"host.action\"]",
            "http = [\"{issuer}\", \"https://static.example.com\"]\nbrowser_login = [\"{issuer}\"]\n\
             ssh_exec = true\nui_notice = true\ncache_bytes = 16\n\
             ssh_certify = { key_type = \"opkssh\", extensions = [\"openpubkey-pkt\"] }\n\
             jws_sign = { key_type = \"opkssh\", typ = \"CIC\", alg = \"ES256\" }",
        )
    }

    fn settings() -> Map<String, Value> {
        json!({"issuer": "https://id.example.com/application/o/lab/"})
            .as_object()
            .unwrap()
            .clone()
    }

    fn policy(hook: Hook) -> Policy {
        let m = opkssh();
        Policy::new(&m, Grants::all_declared(&m), hook, &settings()).unwrap()
    }

    fn get(url: &str) -> Effect {
        Effect::HttpFetch {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            body: None,
        }
    }

    fn template() -> CertTemplate {
        CertTemplate {
            key_type: "opkssh".into(),
            principals: vec!["opkssh-wildcard".into()],
            key_id: "alice@example.com".into(),
            valid_after: 0,
            valid_before: u64::MAX,
            extensions: [("openpubkey-pkt".to_string(), "x".to_string())].into(),
            critical_options: Default::default(),
        }
    }

    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    #[test]
    fn fetch_reaches_only_declared_origins() {
        let p = policy(Hook::CredentialProvide);
        let ok = p
            .check(get(
                "https://id.example.com/.well-known/openid-configuration",
            ))
            .unwrap();
        assert_eq!(ok.origin.as_deref(), Some("https://id.example.com"));
        assert!(p.check(get("https://static.example.com/a")).is_ok());
        for bad in [
            "https://evil.example.net/",
            "http://id.example.com/",
            "https://id.example.com:8443/",
            "https://user@id.example.com/",
            "https://id.example.com.evil.example.net/",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(p.check(get(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn missing_setting_allows_nothing() {
        let m = opkssh();
        let p = Policy::new(
            &m,
            Grants::all_declared(&m),
            Hook::CredentialProvide,
            &Map::new(),
        )
        .unwrap();
        assert!(p.check(get("https://id.example.com/")).is_err());
        assert!(p.check(get("https://static.example.com/")).is_ok());
        let mut plain = Map::new();
        plain.insert("issuer".into(), json!("http://id.example.com/"));
        let p = Policy::new(
            &m,
            Grants::all_declared(&m),
            Hook::CredentialProvide,
            &plain,
        )
        .unwrap();
        assert!(p.check(get("http://id.example.com/")).is_err());
    }

    #[test]
    fn http_only_to_this_machine_and_only_through_a_setting() {
        let m = opkssh();
        let mut local = Map::new();
        local.insert("issuer".into(), json!("http://localhost:9998/"));
        let p = Policy::new(
            &m,
            Grants::all_declared(&m),
            Hook::CredentialProvide,
            &local,
        )
        .unwrap();
        assert!(p.check(get("http://localhost:9998/token")).is_ok());
        for bad in [
            "http://localhost:9999/",
            "http://127.0.0.1:9998/",
            "http://user@localhost:9998/",
            "http://static.example.com/",
        ] {
            assert!(p.check(get(bad)).is_err(), "{bad}");
        }
        // A manifest cannot name a plain-http origin itself.
        assert!(literal_origin("http://localhost:9998").is_none());
    }

    #[test]
    fn fetch_refuses_cookies_framing_and_odd_methods() {
        let p = policy(Hook::CredentialProvide);
        for (name, value) in [
            ("Cookie", "a=b"),
            ("host", "x"),
            ("Transfer-Encoding", "chunked"),
            ("Proxy-Authorization", "x"),
            ("X-Ok", "line\r\nInjected: 1"),
            ("Bad Name", "x"),
        ] {
            let e = Effect::HttpFetch {
                method: "GET".into(),
                url: "https://id.example.com/".into(),
                headers: vec![(name.into(), value.into())],
                body: None,
            };
            assert!(p.check(e).is_err(), "{name}");
        }
        let ok = Effect::HttpFetch {
            method: "POST".into(),
            url: "https://id.example.com/token".into(),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some("grant_type=authorization_code".into()),
        };
        assert!(p.check(ok).is_ok());
        let put = Effect::HttpFetch {
            method: "PUT".into(),
            url: "https://id.example.com/".into(),
            headers: vec![],
            body: None,
        };
        assert!(p.check(put).is_err());
    }

    #[test]
    fn hooks_limit_effects_even_when_declared() {
        let exec = Effect::SshExec {
            script: "true".into(),
        };
        assert!(policy(Hook::HostAction).check(exec.clone()).is_ok());
        assert!(policy(Hook::CredentialProvide).check(exec).is_err());
        assert!(
            policy(Hook::HostAction)
                .check(Effect::SshCertify(template()))
                .is_err()
        );
        let m = opkssh();
        assert!(Policy::new(&m, Grants::all_declared(&m), Hook::HostsImport, &settings()).is_err());
    }

    #[test]
    fn grants_limit_effects() {
        let m = opkssh();
        let p = Policy::new(
            &m,
            Grants::of([EffectKind::HttpFetch]),
            Hook::CredentialProvide,
            &settings(),
        )
        .unwrap();
        assert!(p.check(get("https://id.example.com/")).is_ok());
        assert!(p.check(Effect::SshCertify(template())).is_err());
        let undeclared = manifest("[\"host.action\"]", "ui_notice = true");
        assert!(
            Policy::new(
                &undeclared,
                Grants::of([EffectKind::SshExec]),
                Hook::HostAction,
                &settings()
            )
            .is_err()
        );
    }

    #[test]
    fn certify_follows_the_rule() {
        let p = policy(Hook::CredentialProvide);
        assert!(p.check(Effect::SshCertify(template())).is_ok());
        let mut t = template();
        t.key_type = "ssh-ed25519".into();
        assert!(p.check(Effect::SshCertify(t)).is_err(), "other key types");
        let mut t = template();
        t.extensions.insert("permit-pty".into(), String::new());
        assert!(
            p.check(Effect::SshCertify(t)).is_err(),
            "undeclared extension"
        );
        let mut t = template();
        t.critical_options
            .insert("force-command".into(), "sh".into());
        assert!(p.check(Effect::SshCertify(t)).is_err(), "critical options");
        let mut t = template();
        t.principals.clear();
        assert!(p.check(Effect::SshCertify(t)).is_err(), "no principals");
        let mut t = template();
        t.valid_after = t.valid_before;
        assert!(p.check(Effect::SshCertify(t)).is_err(), "empty validity");

        let short = manifest(
            "[\"credential.provide\"]",
            "ssh_certify = { key_type = \"opkssh\", max_validity_secs = 86400 }",
        );
        let p = Policy::new(
            &short,
            Grants::all_declared(&short),
            Hook::CredentialProvide,
            &settings(),
        )
        .unwrap();
        let mut t = template();
        t.extensions.clear();
        assert!(
            p.check(Effect::SshCertify(t.clone())).is_err(),
            "forever > 1 day"
        );
        t.valid_before = 86400;
        assert!(p.check(Effect::SshCertify(t)).is_ok());
    }

    #[test]
    fn jws_sign_needs_the_declared_header_and_returns_the_signing_input() {
        let p = policy(Hook::CredentialProvide);
        let protected = b64(&json!({"typ": "CIC", "alg": "ES256", "rz": "abc"}));
        let payload = b64(&json!({"sub": "alice"}));
        let ok = p
            .check(Effect::JwsSign {
                protected: protected.clone(),
                payload: payload.clone(),
            })
            .unwrap();
        assert_eq!(ok.signing_input, Some(format!("{protected}.{payload}")));

        for header in [
            json!({"typ": "JWT", "alg": "ES256"}),
            json!({"typ": "CIC", "alg": "none"}),
            json!({"alg": "ES256"}),
            json!(["CIC"]),
        ] {
            let e = Effect::JwsSign {
                protected: b64(&header),
                payload: payload.clone(),
            };
            assert!(p.check(e).is_err(), "{header}");
        }
        // Raw bytes, padding and dots are refused, so nothing but `header.payload` gets signed.
        for (prot, pay) in [
            (protected.clone(), "AAAA=".to_string()),
            (protected.clone(), "a.b".to_string()),
            (protected.clone(), "\0\0\0\x0bssh-userauth".to_string()),
            (protected.clone(), String::new()),
        ] {
            assert!(
                p.check(Effect::JwsSign {
                    protected: prot,
                    payload: pay
                })
                .is_err()
            );
        }
    }

    #[test]
    fn notice_cache_and_exec_limits() {
        let p = policy(Hook::HostAction);
        assert!(
            p.check(Effect::UiNotice {
                text: "Code: 1234\nGo".into()
            })
            .is_ok()
        );
        assert!(
            p.check(Effect::UiNotice {
                text: "\x1b[2J".into()
            })
            .is_err()
        );
        assert!(
            p.check(Effect::UiNotice {
                text: String::new()
            })
            .is_err()
        );
        assert!(
            p.check(Effect::CachePut {
                key: "k".into(),
                value: "0123456789abcdef".into()
            })
            .is_ok()
        );
        assert!(
            p.check(Effect::CachePut {
                key: "k".into(),
                value: "0123456789abcdefg".into()
            })
            .is_err()
        );
        assert!(p.check(Effect::CacheGet { key: "../k".into() }).is_err());
        assert!(
            p.check(Effect::SshExec {
                script: "a\0b".into()
            })
            .is_err()
        );
        assert!(
            p.check(Effect::SshExec {
                script: String::new()
            })
            .is_err()
        );
    }
}
