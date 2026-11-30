//! The JSON messages that cross the ABI boundary.
//!
//! The host calls `plugin_call` with a [`GuestInput`]: first a [`Request`], then, every time the
//! plugin asked for an effect, that effect's [`EffectResult`]. The plugin answers each with a
//! [`GuestOutput`]. One instance serves one hook call, so the plugin may keep state in memory
//! between those steps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::manifest::{EffectKind, Hook};

/// Host to plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestInput {
    /// Start a hook call.
    Request(Request),
    /// The outcome of the effect the plugin asked for last.
    EffectResult(EffectResult),
}

/// A hook call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Which hook.
    pub hook: Hook,
    /// Hook-specific input (the host, the key entry's public fields, ...).
    pub input: Value,
    /// The plugin's own settings, as the user set them for this vault.
    #[serde(default)]
    pub settings: Map<String, Value>,
    /// Current time, Unix seconds (the plugin has no clock of its own).
    pub now: i64,
}

/// Plugin to host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestOutput {
    /// The hook's result; the call is over.
    Done(Value),
    /// Perform this effect and call again with its result.
    Effect(Effect),
    /// The plugin gave up; the call is over.
    Error(String),
}

/// What the host sends back for an effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectResult {
    /// It worked. The shape per effect is documented on [`Effect`].
    Ok(Value),
    /// It failed (network error, the user cancelled, ...). The plugin may try something else.
    Error(String),
}

/// An OpenSSH certificate for core to fill in and sign. Core supplies the public key (of a key it
/// made for this plugin's key type) and the signature; the plugin never sees a private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertTemplate {
    /// Key type the certificate is for; must be the manifest's `ssh_certify.key_type`.
    pub key_type: String,
    /// Principals.
    pub principals: Vec<String>,
    /// Key id.
    #[serde(default)]
    pub key_id: String,
    /// Unix seconds.
    pub valid_after: u64,
    /// Unix seconds; `u64::MAX` for "forever".
    pub valid_before: u64,
    /// Extensions; names must be listed in the manifest.
    #[serde(default)]
    pub extensions: BTreeMap<String, String>,
    /// Critical options; always refused when not empty.
    #[serde(default)]
    pub critical_options: BTreeMap<String, String>,
}

/// An effect a plugin asks the host to perform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect")]
pub enum Effect {
    /// An HTTPS request to a declared origin, without cookies and without following redirects
    /// to other origins. Result: `{"status": 200, "headers": [["k", "v"]], "body": "..."}`.
    #[serde(rename = "http.fetch")]
    HttpFetch {
        /// `GET` or `POST`.
        method: String,
        /// Absolute https URL.
        url: String,
        /// Request headers.
        #[serde(default)]
        headers: Vec<(String, String)>,
        /// UTF-8 body (`application/x-www-form-urlencoded` or JSON).
        #[serde(default)]
        body: Option<String>,
    },
    /// Open the system browser (a popup on the web) at `authorize_url` after the host's own
    /// notice, and return where the provider redirected to. Result: `{"redirect_url": "..."}`.
    #[serde(rename = "browser.login")]
    BrowserLogin {
        /// Authorization URL on a declared origin. The host appends nothing.
        authorize_url: String,
    },
    /// Certify the key core made for the plugin's key type. Result: `{"certificate": "<openssh>"}`.
    #[serde(rename = "ssh.certify")]
    SshCertify(CertTemplate),
    /// Sign `protected.payload` (both base64url, no padding) with the key core made for the
    /// plugin's key type. Result: `{"signature": "<base64url>"}`.
    #[serde(rename = "jws.sign")]
    JwsSign {
        /// base64url of the protected header JSON.
        protected: String,
        /// base64url of the payload.
        payload: String,
    },
    /// Run a script on the open session after the user saw and confirmed it.
    /// Result: `{"exit_status": 0, "stdout": "...", "stderr": "..."}`.
    #[serde(rename = "ssh.exec")]
    SshExec {
        /// Shell script.
        script: String,
    },
    /// Show plain text in a host dialog. Result: `null`.
    #[serde(rename = "ui.notice")]
    UiNotice {
        /// The text.
        text: String,
    },
    /// Read from the plugin's device-local cache. Result: `{"value": "..." | null}`.
    #[serde(rename = "cache.get")]
    CacheGet {
        /// `[A-Za-z0-9._-]{1,64}`.
        key: String,
    },
    /// Write to the plugin's device-local cache. Result: `null`.
    #[serde(rename = "cache.put")]
    CachePut {
        /// `[A-Za-z0-9._-]{1,64}`.
        key: String,
        /// The value.
        value: String,
    },
}

impl Effect {
    /// The kind, for grants and the audit log.
    pub fn kind(&self) -> EffectKind {
        match self {
            Effect::HttpFetch { .. } => EffectKind::HttpFetch,
            Effect::BrowserLogin { .. } => EffectKind::BrowserLogin,
            Effect::SshCertify(_) => EffectKind::SshCertify,
            Effect::JwsSign { .. } => EffectKind::JwsSign,
            Effect::SshExec { .. } => EffectKind::SshExec,
            Effect::UiNotice { .. } => EffectKind::UiNotice,
            Effect::CacheGet { .. } | Effect::CachePut { .. } => EffectKind::Cache,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_is_stable() {
        let e: GuestOutput = serde_json::from_str(
            r#"{"effect":{"effect":"http.fetch","method":"GET","url":"https://id.example.com/x"}}"#,
        )
        .unwrap();
        assert_eq!(
            e,
            GuestOutput::Effect(Effect::HttpFetch {
                method: "GET".into(),
                url: "https://id.example.com/x".into(),
                headers: vec![],
                body: None,
            })
        );
        let r = GuestInput::Request(Request {
            hook: Hook::HostAction,
            input: Value::Null,
            settings: Map::new(),
            now: 1,
        });
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"request":{"hook":"host.action","input":null,"settings":{},"now":1}}"#
        );
        let done: GuestOutput = serde_json::from_str(r#"{"done":{"a":1}}"#).unwrap();
        assert!(matches!(done, GuestOutput::Done(_)));
    }
}
