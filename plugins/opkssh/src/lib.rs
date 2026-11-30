//! OpenPubkey SSH (opkssh) sign-in as a plugin.
//!
//! Hook `credential.provide` for keys of type `opkssh`. The app makes a fresh P-256 key, binds
//! the loopback redirect and calls the hook with
//!
//! ```json
//! {"public_key": {"kty": "EC", "crv": "P-256", "x": "…", "y": "…"},
//!  "redirect_uri": "http://localhost:3000/login-callback"}
//! ```
//!
//! and the provider settings (`issuer`, `client_id`, optional `client_secret`, `scopes`,
//! `account`, `principals`). The plugin runs the login the way opkssh does:
//!
//! 1. `http.fetch` the discovery document.
//! 2. `browser.login` with an authorization request whose `nonce` commits to the public key
//!    (the CIC), with PKCE.
//! 3. `http.fetch` the token endpoint with the code; check the ID token.
//! 4. `jws.sign` the ID token's payload under the CIC header: with the ID token, the PK token.
//! 5. `ssh.certify` a certificate that carries the PK token, as opkssh writes it.
//!
//! It answers `{"certificate": "…", "identity": "…", "iat": …, "exp": …}`. It never sees the
//! private key, and the app checks every request against the manifest (`manifest.toml`).

pub mod protocol;

use protocol::{Discovery, Jwk, Login, Provider, Random, TokenResponse};
use serde::Deserialize;
use sshplug_guest::{Effect, Hook, Request, Value, effect, json, ok};

/// The hook input.
#[derive(Deserialize)]
struct Input {
    public_key: Jwk,
    redirect_uri: String,
}

/// Status and body of an `http.fetch` result.
fn response(v: &Value, what: &str) -> Result<String, String> {
    let status = v.get("status").and_then(Value::as_u64).unwrap_or(0);
    let body = v.get("body").and_then(Value::as_str).unwrap_or_default();
    if !(200..300).contains(&status) {
        // OAuth errors are JSON `{error, error_description}`; show the start of them.
        let detail: String = body.chars().take(300).collect();
        return Err(format!("{what}: HTTP {status}: {detail}"));
    }
    Ok(body.to_owned())
}

async fn fetch(
    method: &str,
    url: &str,
    body: Option<String>,
    what: &str,
) -> Result<String, String> {
    let mut headers = vec![("Accept".into(), "application/json".into())];
    if body.is_some() {
        headers.push((
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        ));
    }
    let r = ok(effect(Effect::HttpFetch {
        method: method.into(),
        url: url.into(),
        headers,
        body,
    })
    .await)
    .map_err(|e| format!("{what}: {e}"))?;
    response(&r, what)
}

fn field(v: &Value, name: &str, what: &str) -> Result<String, String> {
    v.get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{what}: the app sent no {name}"))
}

/// The `credential.provide` hook.
pub async fn handle(req: Request) -> Result<Value, String> {
    if req.hook != Hook::CredentialProvide {
        return Err(format!("{} is not implemented", req.hook.as_str()));
    }
    let input: Input = serde_json::from_value(req.input).map_err(|e| format!("hook input: {e}"))?;
    let provider = Provider::from_settings(&req.settings)?;

    let body = fetch("GET", &provider.discovery_url(), None, "discovery").await?;
    let discovery = Discovery::parse(&provider, &body)?;

    let mut random = Random {
        rz: [0; 32],
        state: [0; 16],
        verifier: [0; 32],
    };
    sshplug_guest::random(&mut random.rz);
    sshplug_guest::random(&mut random.state);
    sshplug_guest::random(&mut random.verifier);
    let login = Login::new(
        &provider,
        &discovery,
        &input.public_key,
        &input.redirect_uri,
        &random,
    )?;

    let r = ok(effect(Effect::BrowserLogin {
        authorize_url: login.authorize_url.clone(),
    })
    .await)?;
    let code = login.code_from_redirect(&field(&r, "redirect_url", "sign-in")?)?;

    let body = fetch(
        "POST",
        &discovery.token_endpoint,
        Some(login.token_body(&provider, &code)),
        "token endpoint",
    )
    .await?;
    let tokens: TokenResponse =
        serde_json::from_str(&body).map_err(|e| format!("token response: {e}"))?;
    let id_token = tokens
        .id_token
        .ok_or("token response has no id_token")?
        .trim()
        .to_owned();
    let claims = login.check_id_token(&provider, &id_token, req.now)?;

    let (_, payload, _) = protocol::split_compact(&id_token)?;
    let protected = login.cic.protected();
    let r = ok(effect(Effect::JwsSign {
        protected: protected.clone(),
        payload: payload.to_owned(),
    })
    .await)?;
    let pkt = protocol::pk_token(&id_token, &protected, &field(&r, "signature", "jws.sign")?)?;

    let template = protocol::cert_template(&provider, &claims, pkt);
    let r = ok(effect(Effect::SshCertify(template)).await)?;
    let certificate = field(&r, "certificate", "ssh.certify")?;

    Ok(json!({
        "certificate": certificate,
        "identity": claims.email.clone().unwrap_or(claims.sub.clone()),
        "iat": claims.iat,
        "exp": claims.exp,
    }))
}

#[cfg(target_arch = "wasm32")]
sshplug_guest::export_plugin!(handle);
