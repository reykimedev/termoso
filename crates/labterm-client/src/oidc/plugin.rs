//! The opkssh sign-in through the sandboxed opkssh plugin (`plugins/opkssh`).
//!
//! The app keeps everything that holds or proves something: it makes the P-256 key, binds the
//! loopback redirect, opens the browser, makes the HTTPS requests and does both signatures (the
//! CIC JWS and the self-signed certificate). The plugin only decides what to ask for, and every
//! request passes `Policy::check` against its manifest first. The plugin never sees the key.

use std::sync::OnceLock;
use std::time::Duration;

use labterm_oidc_cert::loopback::Loopback;
use labterm_oidc_cert::ssh_key::{Certificate, PrivateKey};
use labterm_oidc_cert::{PkToken, jose, reqwest, sshcert};
use serde_json::{Map, Value, json};
use sshplug_abi::check::MAX_RESPONSE_BODY;
use sshplug_abi::{CheckedEffect, Effect, EffectResult, Grants, Hook, Policy};
use sshplug_host::{Host, Limits, Plugin, Step};

use super::{LOGIN_TIMEOUT, OidcKeySettings, OpenBrowser};
use crate::error::{ClientError, Result};

/// Timeout of one HTTPS request.
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn err(message: impl Into<String>) -> ClientError {
    ClientError::new("oidc", message)
}

/// The opkssh plugin, compiled once per process.
fn plugin() -> Result<&'static Plugin> {
    static PLUGIN: OnceLock<std::result::Result<Plugin, String>> = OnceLock::new();
    PLUGIN
        .get_or_init(|| {
            // The browser sign-in alone may take LOGIN_TIMEOUT.
            let limits = Limits {
                wall_clock: LOGIN_TIMEOUT + Duration::from_secs(120),
                ..Limits::default()
            };
            let host = Host::new(limits).map_err(|e| e.to_string())?;
            let package = labterm_plugins::OPKSSH
                .package()
                .map_err(|e| e.to_string())?;
            host.load(package).map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| err(format!("opkssh plugin: {e}")))
}

/// The plugin's settings for one key.
fn settings(s: &OidcKeySettings) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("issuer".into(), s.issuer.trim().into());
    m.insert("client_id".into(), s.client_id.trim().into());
    if let Some(secret) = s.client_secret.as_deref().filter(|v| !v.is_empty()) {
        m.insert("client_secret".into(), secret.into());
    }
    if !s.scopes.is_empty() {
        m.insert("scopes".into(), s.scopes.join(" ").into());
    }
    if let Some(account) = s.account.as_deref() {
        m.insert("account".into(), account.into());
    }
    if !s.principals.is_empty() {
        m.insert("principals".into(), s.principals.join(" ").into());
    }
    m
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// What a sign-in produced.
pub(super) struct SignedIn {
    pub key: PrivateKey,
    pub certificate: Certificate,
    pub pk_token: PkToken,
}

/// Performs the effects of one hook call.
struct Effects<'a> {
    key: &'a PrivateKey,
    loopback: Loopback,
    browser: &'a dyn OpenBrowser,
    http: reqwest::Client,
    signed_in_browser: bool,
    certificate: Option<Certificate>,
}

impl Effects<'_> {
    async fn perform(&mut self, checked: &CheckedEffect) -> std::result::Result<Value, String> {
        match &checked.effect {
            Effect::HttpFetch {
                method,
                url,
                headers,
                body,
            } => {
                let mut req = match method.as_str() {
                    "POST" => self.http.post(url),
                    _ => self.http.get(url),
                };
                for (k, v) in headers {
                    req = req.header(k, v);
                }
                if let Some(b) = body {
                    req = req.body(b.clone());
                }
                let mut resp = req.send().await.map_err(|e| e.to_string())?;
                let status = resp.status().as_u16();
                let headers: Vec<(String, String)> = resp
                    .headers()
                    .iter()
                    .filter(|(k, _)| k.as_str() != "set-cookie")
                    .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned())))
                    .collect();
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                    if body.len() + chunk.len() > MAX_RESPONSE_BODY {
                        return Err("response too large".into());
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(json!({
                    "status": status,
                    "headers": headers,
                    "body": String::from_utf8_lossy(&body),
                }))
            }
            Effect::BrowserLogin { authorize_url } => {
                if self.signed_in_browser {
                    return Err("only one browser sign-in per connection".into());
                }
                self.signed_in_browser = true;
                // The provider must send the browser back to this app's own listener.
                let redirect = url::Url::parse(authorize_url)
                    .ok()
                    .and_then(|u| {
                        u.query_pairs()
                            .find(|(k, _)| k == "redirect_uri")
                            .map(|(_, v)| v.into_owned())
                    })
                    .unwrap_or_default();
                if redirect != self.loopback.redirect_uri {
                    return Err("the sign-in does not return to this app".into());
                }
                self.browser.open(authorize_url)?;
                let redirect = tokio::time::timeout(LOGIN_TIMEOUT, self.loopback.wait())
                    .await
                    .map_err(|_| "timed out waiting for the browser".to_owned())?
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "redirect_url": redirect.as_str() }))
            }
            Effect::JwsSign { .. } => {
                let input = checked.signing_input.as_deref().ok_or("no signing input")?;
                let signature = jose::sign_es256(self.key, input).map_err(|e| e.to_string())?;
                Ok(json!({ "signature": signature }))
            }
            Effect::SshCertify(t) => {
                // The policy checked key type, extensions and critical options.
                let template = sshcert::Template {
                    principals: t.principals.clone(),
                    key_id: t.key_id.clone(),
                    valid_after: t.valid_after,
                    valid_before: t.valid_before,
                    extensions: t.extensions.clone(),
                };
                let cert = sshcert::certify(self.key, &template, &sshcert::random_nonce())
                    .map_err(|e| e.to_string())?;
                let line = sshcert::to_openssh(&cert).map_err(|e| e.to_string())?;
                self.certificate = Some(cert);
                Ok(json!({ "certificate": line }))
            }
            // Not declared by the opkssh plugin, so the policy never lets these through.
            _ => Err("not available for sign-in".into()),
        }
    }
}

/// Run the opkssh plugin's `credential.provide` hook: a fresh key, the browser sign-in, and the
/// certificate the app made for it.
pub(super) async fn sign_in(
    settings_: &OidcKeySettings,
    browser: &dyn OpenBrowser,
) -> Result<SignedIn> {
    let plugin = plugin()?;
    let key = labterm_oidc_cert::generate_key().map_err(|e| err(e.to_string()))?;
    let (x, y) = jose::public_jwk(&key).map_err(|e| err(e.to_string()))?;
    let loopback = Loopback::bind_opkssh()
        .await
        .map_err(|e| err(e.to_string()))?;
    let input = json!({
        "public_key": {"kty": "EC", "crv": "P-256", "x": x, "y": y},
        "redirect_uri": loopback.redirect_uri,
    });
    let settings = settings(settings_);
    let manifest = plugin.manifest();
    let policy = Policy::new(
        manifest,
        Grants::all_declared(manifest),
        Hook::CredentialProvide,
        &settings,
    )
    .map_err(|e| err(e.to_string()))?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .build()
        .map_err(|e| err(e.to_string()))?;
    let mut effects = Effects {
        key: &key,
        loopback,
        browser,
        http,
        signed_in_browser: false,
        certificate: None,
    };

    let plugin_err = |e: sshplug_host::HostError| match e {
        // The plugin's own message is the useful one (a provider error, a wrong account).
        sshplug_host::HostError::Plugin { message, .. } => err(message),
        e => err(e.to_string()),
    };
    let (mut call, mut step) = plugin
        .start(policy, input, settings, now() as i64)
        .map_err(plugin_err)?;
    let done = loop {
        match step {
            Step::Done(v) => break v,
            Step::Effect(checked) => {
                tracing::debug!(
                    kind = ?checked.kind(),
                    origin = checked.origin.as_deref().unwrap_or_default(),
                    "opkssh plugin effect"
                );
                let result = match effects.perform(&checked).await {
                    Ok(v) => EffectResult::Ok(v),
                    Err(e) => EffectResult::Error(e),
                };
                step = call.resume(result).map_err(plugin_err)?;
            }
        }
    };

    // Only a certificate this app made in this call counts; what it says comes from the PK
    // token inside it, not from the plugin's answer.
    let certificate = effects
        .certificate
        .take()
        .ok_or_else(|| err("the opkssh plugin finished without a certificate"))?;
    let line = sshcert::to_openssh(&certificate).map_err(|e| err(e.to_string()))?;
    if done.get("certificate").and_then(Value::as_str) != Some(line.as_str()) {
        return Err(err("the opkssh plugin returned another certificate"));
    }
    let pk_token = sshcert::pk_token_of(&certificate)
        .ok_or_else(|| err("the certificate carries no PK token"))
        .and_then(|c| PkToken::from_compact(c).map_err(|e| err(e.to_string())))?;
    Ok(SignedIn {
        key,
        certificate,
        pk_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_map_trims_and_joins() {
        let s = OidcKeySettings {
            issuer: " https://auth.example.com/ ".into(),
            client_id: "opkssh".into(),
            client_secret: Some(String::new()),
            scopes: vec!["groups".into(), "email".into()],
            principals: vec!["alice".into()],
            account: Some("mke-adm".into()),
            reuse_secs: None,
        };
        assert_eq!(
            Value::Object(settings(&s)),
            json!({
                "issuer": "https://auth.example.com/", "client_id": "opkssh",
                "scopes": "groups email", "principals": "alice", "account": "mke-adm",
            })
        );
    }

    #[test]
    fn bundled_plugin_loads() {
        let p = plugin().unwrap();
        assert_eq!(p.manifest().id, "dev.labdex.opkssh");
    }
}
