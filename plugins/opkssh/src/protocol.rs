//! The OpenPubkey login, without I/O: settings, discovery, the authorization request that
//! carries the key commitment as `nonce`, the redirect, the ID token checks, the PK token and the
//! certificate template. Randomness and the time are passed in, so all of it runs natively in
//! tests and inside the plugin alike.
//!
//! The certified key never appears here: the app makes it and passes only its public half (as a
//! JWK). The app signs the CIC (`jws.sign`) and the certificate (`ssh.certify`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use sshplug_guest::CertTemplate;
use url::Url;

/// Key type the plugin registers with the app; the app makes a P-256 key for it.
pub const KEY_TYPE: &str = "opkssh";
/// JWS algorithm of that key.
pub const ALG: &str = "ES256";
/// Placeholder principal opkssh puts in certificates so that `opkssh verify`, not sshd, decides
/// who may log in as which user.
pub const WILDCARD_PRINCIPAL: &str = "opkssh-wildcard";
/// Extension holding the compact PK token.
pub const EXT_PKT: &str = "openpubkey-pkt";
/// The `permit-*` extensions opkssh sets.
pub const PERMIT_EXTENSIONS: [&str; 5] = [
    "permit-X11-forwarding",
    "permit-agent-forwarding",
    "permit-port-forwarding",
    "permit-pty",
    "permit-user-rc",
];

/// A URL the login may fetch or hand to the browser: `https`, or `http` to this machine (tests,
/// a local Dex). The app checks origins again for every request.
pub fn web_url(what: &str, raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("{what} is not a URL: {e}"))?;
    let loopback = matches!(
        url.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    );
    match url.scheme() {
        "https" if url.host_str().is_some() => Ok(url),
        "http" if loopback => Ok(url),
        _ => Err(format!("{what} must be an https:// URL")),
    }
}

/// The plugin's settings: one provider client plus what the certificate names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provider {
    /// Issuer URL, exactly as in the ID token's `iss` and the hosts' `/etc/opk/providers`.
    pub issuer: String,
    /// Client ID (the `aud` hosts expect).
    pub client_id: String,
    /// Only for providers that insist on a secret for public clients (Google).
    pub client_secret: Option<String>,
    /// Scopes; empty means `openid profile email`.
    pub scopes: Vec<String>,
    /// The account to sign in as: sent as `login_hint` with `prompt=login`, and the ID token
    /// must name this user.
    pub account: Option<String>,
    /// Certificate principals; empty means [`WILDCARD_PRINCIPAL`].
    pub principals: Vec<String>,
}

fn text(settings: &Map<String, Value>, name: &str) -> Option<String> {
    settings
        .get(name)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn words(settings: &Map<String, Value>, name: &str) -> Vec<String> {
    text(settings, name)
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

impl Provider {
    /// Read and check the settings.
    pub fn from_settings(settings: &Map<String, Value>) -> Result<Self, String> {
        let p = Self {
            issuer: text(settings, "issuer").ok_or("no issuer set")?,
            client_id: text(settings, "client_id").ok_or("no client ID set")?,
            client_secret: text(settings, "client_secret"),
            scopes: words(settings, "scopes"),
            account: text(settings, "account"),
            principals: words(settings, "principals"),
        };
        web_url("issuer", &p.issuer)?;
        Ok(p)
    }

    /// Where discovery lives.
    pub fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        )
    }

    fn scope(&self) -> String {
        if self.scopes.is_empty() {
            "openid profile email".into()
        } else if self.scopes.iter().any(|s| s == "openid") {
            self.scopes.join(" ")
        } else {
            format!("openid {}", self.scopes.join(" "))
        }
    }

    /// Whether the ID token claims are for [`Self::account`] (always true without one): its
    /// `preferred_username` or `email`, or the email's local part, case-insensitive. Hosts still
    /// enforce their own opkssh policy; this only stops picking the wrong account.
    pub fn is_account(&self, claims: &Claims) -> bool {
        let Some(want) = self.account.as_deref() else {
            return true;
        };
        let want = want.to_lowercase();
        let email = claims.email.as_deref().map(str::to_lowercase);
        claims.preferred_username.as_deref().map(str::to_lowercase) == Some(want.clone())
            || email.as_deref() == Some(want.as_str())
            || email
                .as_deref()
                .and_then(|e| e.split_once('@'))
                .is_some_and(|(local, _)| local == want)
    }
}

/// The parts of the provider's discovery document the login needs.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Discovery {
    /// Must equal the configured issuer.
    pub issuer: String,
    /// Where the browser goes.
    pub authorization_endpoint: String,
    /// Where the code is exchanged.
    pub token_endpoint: String,
}

impl Discovery {
    /// Parse and check against the configured issuer (OIDC Discovery §4.3).
    pub fn parse(p: &Provider, body: &str) -> Result<Self, String> {
        let d: Self = serde_json::from_str(body).map_err(|e| format!("discovery document: {e}"))?;
        if d.issuer != p.issuer {
            return Err(format!(
                "discovery names issuer {:?}, expected {:?}",
                d.issuer, p.issuer
            ));
        }
        web_url("authorization_endpoint", &d.authorization_endpoint)?;
        web_url("token_endpoint", &d.token_endpoint)?;
        Ok(d)
    }
}

/// The public half of the key the app made, as a JWK.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    /// `EC`.
    pub kty: String,
    /// `P-256`.
    pub crv: String,
    /// base64url x coordinate.
    pub x: String,
    /// base64url y coordinate.
    pub y: String,
}

impl Jwk {
    fn check(&self) -> Result<(), String> {
        let coord = |c: &str| URL_SAFE_NO_PAD.decode(c).is_ok_and(|b| b.len() == 32);
        if self.kty != "EC" || self.crv != "P-256" || !coord(&self.x) || !coord(&self.y) {
            return Err("the app's key is not a P-256 public key".into());
        }
        Ok(())
    }
}

/// Client instance claims: the JWS protected header that commits to the key.
///
/// The verifier (Go, `openpubkey/pktoken/clientinstance`) recomputes the commitment as
/// `BASE64URL(SHA3-256(json.Marshal(header)))` over the decoded header map. Go marshals maps with
/// sorted keys and no whitespace, so the header is written in exactly that form and the same
/// bytes are hashed and sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cic {
    header: String,
}

impl Cic {
    /// Claims for `key` with the random value `rz` (hex).
    pub fn new(key: &Jwk, rz: &[u8]) -> Result<Self, String> {
        key.check()?;
        let rz = hex(rz);
        let (x, y) = (&key.x, &key.y);
        // Every value is base64url or hex (checked above), so no JSON escaping applies.
        let header = format!(
            r#"{{"alg":"{ALG}","rz":"{rz}","typ":"CIC","upk":{{"alg":"{ALG}","crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}}}"#
        );
        Ok(Self { header })
    }

    /// The header JSON.
    pub fn header(&self) -> &str {
        &self.header
    }

    /// base64url of the header, the JWS `protected` part.
    pub fn protected(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.header.as_bytes())
    }

    /// The commitment sent as OIDC `nonce`: `BASE64URL(SHA3-256(header))`.
    pub fn nonce(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha3_256::digest(self.header.as_bytes()))
    }
}

/// Randomness one login uses, drawn by the caller.
pub struct Random {
    /// CIC `rz`, 32 bytes.
    pub rz: [u8; 32],
    /// OAuth `state`, 16 bytes.
    pub state: [u8; 16],
    /// PKCE verifier, 32 bytes.
    pub verifier: [u8; 32],
}

/// One login in flight.
pub struct Login {
    /// Open this in the browser.
    pub authorize_url: String,
    redirect_uri: String,
    state: String,
    verifier: String,
    /// The key commitment.
    pub cic: Cic,
}

impl Login {
    /// Start a login that commits to `key`; the provider sends the browser to `redirect_uri`.
    pub fn new(
        p: &Provider,
        d: &Discovery,
        key: &Jwk,
        redirect_uri: &str,
        random: &Random,
    ) -> Result<Self, String> {
        let cic = Cic::new(key, &random.rz)?;
        let state = URL_SAFE_NO_PAD.encode(random.state);
        let verifier = URL_SAFE_NO_PAD.encode(random.verifier);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = web_url("authorization_endpoint", &d.authorization_endpoint)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", &p.scope())
            .append_pair("state", &state)
            .append_pair("nonce", &cic.nonce())
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(account) = &p.account {
            // Ask for this user, not whoever the browser is signed in as.
            url.query_pairs_mut()
                .append_pair("login_hint", account)
                .append_pair("prompt", "login");
        }
        Ok(Self {
            authorize_url: url.into(),
            redirect_uri: redirect_uri.to_owned(),
            state,
            verifier,
            cic,
        })
    }

    /// The code from the redirect the provider sent the browser to.
    pub fn code_from_redirect(&self, redirect: &str) -> Result<String, String> {
        let redirect = Url::parse(redirect).map_err(|e| format!("redirect: {e}"))?;
        let (mut code, mut state, mut error, mut description) = (None, None, None, None);
        for (k, v) in redirect.query_pairs() {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error = Some(v.into_owned()),
                "error_description" => description = Some(v.into_owned()),
                _ => {}
            }
        }
        if state.as_deref() != Some(self.state.as_str()) {
            return Err("state does not match this login".into());
        }
        if let Some(e) = error {
            return Err(match description {
                Some(d) => format!("{e}: {d}"),
                None => e,
            });
        }
        code.ok_or_else(|| "redirect has no code".into())
    }

    /// The form-encoded token request body for `code`.
    pub fn token_body(&self, p: &Provider, code: &str) -> String {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("client_id", &p.client_id)
            .append_pair("code_verifier", &self.verifier);
        if let Some(s) = &p.client_secret {
            form.append_pair("client_secret", s);
        }
        form.finish()
    }

    /// Check the ID token belongs to this login: issuer, audience, nonce, expiry and account.
    /// The provider's signature is not checked: the token came straight from the token endpoint
    /// and every host verifies it against the provider's keys.
    pub fn check_id_token(&self, p: &Provider, id_token: &str, now: i64) -> Result<Claims, String> {
        let claims = claims(id_token)?;
        if claims.iss != p.issuer {
            return Err(format!(
                "ID token issuer {:?}, expected {:?}",
                claims.iss, p.issuer
            ));
        }
        if !claims.aud.contains(&p.client_id) {
            return Err("ID token audience does not include the client ID".into());
        }
        if claims.nonce.as_deref() != Some(self.cic.nonce().as_str()) {
            return Err(
                "ID token nonce does not commit to this key (provider ignored the nonce?)".into(),
            );
        }
        if claims.exp.is_some_and(|exp| exp <= now.max(0) as u64) {
            return Err("ID token already expired".into());
        }
        if !p.is_account(&claims) {
            return Err(format!(
                "signed in as {}, but this key uses the account {}",
                claims
                    .preferred_username
                    .as_deref()
                    .or(claims.email.as_deref())
                    .unwrap_or(&claims.sub),
                p.account.as_deref().unwrap_or_default()
            ));
        }
        Ok(claims)
    }
}

/// The token endpoint's answer (the field used).
#[derive(Deserialize)]
pub struct TokenResponse {
    /// The ID token.
    pub id_token: Option<String>,
}

/// `aud` is a string or an array of strings.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// Single audience.
    One(String),
    /// Several.
    Many(Vec<String>),
}

impl Audience {
    /// Whether `client_id` is among them.
    pub fn contains(&self, client_id: &str) -> bool {
        match self {
            Audience::One(a) => a == client_id,
            Audience::Many(v) => v.iter().any(|a| a == client_id),
        }
    }
}

/// The ID token claims the login looks at.
#[derive(Clone, Debug, Deserialize)]
pub struct Claims {
    /// Issuer.
    pub iss: String,
    /// Subject.
    pub sub: String,
    /// Audience.
    pub aud: Audience,
    /// Issued at (Unix seconds).
    #[serde(default)]
    pub iat: Option<u64>,
    /// Expiry (Unix seconds).
    #[serde(default)]
    pub exp: Option<u64>,
    /// The commitment.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Becomes the certificate's key id, as in opkssh.
    #[serde(default)]
    pub email: Option<String>,
    /// The user name at the provider.
    #[serde(default)]
    pub preferred_username: Option<String>,
}

/// `(protected, payload, signature)` of a compact JWS.
pub fn split_compact(token: &str) -> Result<(&str, &str, &str), String> {
    let mut parts = token.trim().split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() => Ok((h, p, s)),
        _ => Err("ID token is not a compact JWS".into()),
    }
}

/// Decode the payload of a compact JWS (signature not checked, see [`Login::check_id_token`]).
pub fn claims(id_token: &str) -> Result<Claims, String> {
    let (_, payload, _) = split_compact(id_token)?;
    let raw = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| format!("ID token payload is not base64url: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("ID token claims: {e}"))
}

/// The PK token in OpenPubkey's compact form `payload:op_protected:op_signature:cic_protected:
/// cic_signature`, from the ID token and the app's signature over `cic_protected.payload`.
pub fn pk_token(
    id_token: &str,
    cic_protected: &str,
    cic_signature: &str,
) -> Result<String, String> {
    let (op_h, payload, op_s) = split_compact(id_token)?;
    if cic_signature.is_empty() {
        return Err("empty CIC signature".into());
    }
    Ok([payload, op_h, op_s, cic_protected, cic_signature].join(":"))
}

/// The certificate opkssh hosts accept: valid forever (the PK token carries the expiry that
/// `opkssh verify` enforces), opkssh's `permit-*` extensions and the PK token. The app adds the
/// key, a random nonce and the self-signature.
pub fn cert_template(p: &Provider, claims: &Claims, pkt: String) -> CertTemplate {
    let mut extensions: BTreeMap<String, String> = PERMIT_EXTENSIONS
        .iter()
        .map(|e| ((*e).to_owned(), String::new()))
        .collect();
    extensions.insert(EXT_PKT.into(), pkt);
    CertTemplate {
        key_type: KEY_TYPE.into(),
        principals: if p.principals.is_empty() {
            vec![WILDCARD_PRINCIPAL.into()]
        } else {
            p.principals.clone()
        },
        key_id: claims.email.clone().unwrap_or_default(),
        valid_after: 0,
        valid_before: u64::MAX,
        extensions,
        critical_options: BTreeMap::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn provider() -> Provider {
        Provider::from_settings(
            json!({"issuer": "https://auth.example.com/application/o/opkssh/", "client_id": "opkssh"})
                .as_object()
                .unwrap(),
        )
        .unwrap()
    }

    fn disc() -> Discovery {
        Discovery {
            issuer: provider().issuer,
            authorization_endpoint: "https://auth.example.com/authorize?x=1".into(),
            token_endpoint: "https://auth.example.com/token".into(),
        }
    }

    fn jwk() -> Jwk {
        Jwk {
            kty: "EC".into(),
            crv: "P-256".into(),
            x: URL_SAFE_NO_PAD.encode([1u8; 32]),
            y: URL_SAFE_NO_PAD.encode([2u8; 32]),
        }
    }

    fn random() -> Random {
        Random {
            rz: [3; 32],
            state: [4; 16],
            verifier: [5; 32],
        }
    }

    fn param(url: &str, name: &str) -> Option<String> {
        Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    fn id_token(claims: Value) -> String {
        format!(
            "eyJhbGciOiJSUzI1NiJ9.{}.c2ln",
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn settings_are_checked() {
        let s = |v: Value| Provider::from_settings(v.as_object().unwrap());
        assert!(s(json!({"client_id": "x"})).is_err());
        assert!(s(json!({"issuer": "https://a.example.com/"})).is_err());
        assert!(s(json!({"issuer": "http://a.example.com/", "client_id": "x"})).is_err());
        let p = s(json!({
            "issuer": "http://localhost:9998/", "client_id": " x ", "client_secret": "",
            "scopes": "groups  email", "account": " mke-adm ", "principals": "a b",
        }))
        .unwrap();
        assert_eq!(p.client_id, "x");
        assert_eq!(p.client_secret, None);
        assert_eq!(p.scope(), "openid groups email");
        assert_eq!(p.account.as_deref(), Some("mke-adm"));
        assert_eq!(p.principals, ["a", "b"]);
        assert_eq!(
            p.discovery_url(),
            "http://localhost:9998/.well-known/openid-configuration"
        );
    }

    #[test]
    fn discovery_must_name_the_issuer_and_web_endpoints() {
        let body = |d: &Discovery| {
            json!({"issuer": d.issuer, "authorization_endpoint": d.authorization_endpoint,
                   "token_endpoint": d.token_endpoint})
            .to_string()
        };
        assert_eq!(
            Discovery::parse(&provider(), &body(&disc())).unwrap(),
            disc()
        );
        let other = Discovery {
            issuer: "https://evil.example.com/".into(),
            ..disc()
        };
        assert!(Discovery::parse(&provider(), &body(&other)).is_err());
        for bad in [
            "javascript:alert(1)",
            "http://auth.example.com/a",
            "file:///x",
        ] {
            let d = Discovery {
                authorization_endpoint: bad.into(),
                ..disc()
            };
            assert!(Discovery::parse(&provider(), &body(&d)).is_err(), "{bad}");
        }
    }

    #[test]
    fn cic_header_is_sorted_compact_json_and_nonce_its_sha3() {
        let cic = Cic::new(&jwk(), &[0xab]).unwrap();
        let v: Value = serde_json::from_str(cic.header()).unwrap();
        assert_eq!(v["typ"], "CIC");
        assert_eq!(v["rz"], "ab");
        assert_eq!(v["upk"]["x"], jwk().x);
        // serde_json's Map is sorted, like Go's json.Marshal of a map.
        assert_eq!(v.to_string(), cic.header());
        assert_eq!(
            cic.nonce(),
            URL_SAFE_NO_PAD.encode(Sha3_256::digest(cic.header().as_bytes()))
        );
        let bad = Jwk {
            x: "not\"base64".into(),
            ..jwk()
        };
        assert!(Cic::new(&bad, &[1]).is_err());
    }

    #[test]
    fn authorize_url_carries_pkce_commitment_and_account() {
        let login = Login::new(
            &provider(),
            &disc(),
            &jwk(),
            "http://localhost:3000/login-callback",
            &random(),
        )
        .unwrap();
        let u = &login.authorize_url;
        assert_eq!(param(u, "x").as_deref(), Some("1"), "keeps existing query");
        assert_eq!(param(u, "response_type").as_deref(), Some("code"));
        assert_eq!(param(u, "client_id").as_deref(), Some("opkssh"));
        assert_eq!(param(u, "scope").as_deref(), Some("openid profile email"));
        assert_eq!(param(u, "nonce"), Some(login.cic.nonce()));
        assert_eq!(param(u, "code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(param(u, "login_hint"), None);
        let body = login.token_body(&provider(), "the code");
        let verifier = url::form_urlencoded::parse(body.as_bytes())
            .find(|(k, _)| k == "code_verifier")
            .unwrap()
            .1
            .into_owned();
        assert_eq!(
            param(u, "code_challenge").unwrap(),
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        );
        assert!(body.contains("code=the+code"));
        assert!(!body.contains("client_secret"));

        let adm = Provider {
            account: Some("mke-adm".into()),
            client_secret: Some("s".into()),
            ..provider()
        };
        let login =
            Login::new(&adm, &disc(), &jwk(), "http://localhost:3000/cb", &random()).unwrap();
        assert_eq!(
            param(&login.authorize_url, "login_hint").as_deref(),
            Some("mke-adm")
        );
        assert_eq!(
            param(&login.authorize_url, "prompt").as_deref(),
            Some("login")
        );
        assert!(login.token_body(&adm, "c").contains("client_secret=s"));
    }

    #[test]
    fn redirect_checks_state_and_errors() {
        let login = Login::new(
            &provider(),
            &disc(),
            &jwk(),
            "http://localhost:3000/cb",
            &random(),
        )
        .unwrap();
        let state = param(&login.authorize_url, "state").unwrap();
        let ok = format!("http://localhost:3000/cb?code=c1&state={state}");
        assert_eq!(login.code_from_redirect(&ok).unwrap(), "c1");
        assert!(
            login
                .code_from_redirect("http://localhost:3000/cb?code=c1&state=nope")
                .is_err()
        );
        let denied = format!(
            "http://localhost:3000/cb?error=access_denied&error_description=no&state={state}"
        );
        assert_eq!(
            login.code_from_redirect(&denied).unwrap_err(),
            "access_denied: no"
        );
    }

    #[test]
    fn id_token_checks() {
        let login = Login::new(
            &provider(),
            &disc(),
            &jwk(),
            "http://localhost:3000/cb",
            &random(),
        )
        .unwrap();
        let good = json!({
            "iss": provider().issuer, "sub": "u1", "aud": ["opkssh"],
            "iat": 1000, "exp": 2000, "nonce": login.cic.nonce(), "email": "a@example.com",
        });
        let c = login
            .check_id_token(&provider(), &id_token(good.clone()), 1500)
            .unwrap();
        assert_eq!(c.email.as_deref(), Some("a@example.com"));
        for (field, value, now) in [
            ("iss", json!("https://evil.example.com/"), 1500),
            ("aud", json!("someone-else"), 1500),
            ("nonce", json!("not-ours"), 1500),
            ("exp", json!(2000), 2000),
        ] {
            let mut c = good.clone();
            c[field] = value;
            assert!(
                login
                    .check_id_token(&provider(), &id_token(c), now)
                    .is_err(),
                "{field} not checked"
            );
        }
        let adm = Provider {
            account: Some("mke-adm".into()),
            ..provider()
        };
        let mut c = good.clone();
        c["preferred_username"] = json!("MKE-adm");
        assert!(login.check_id_token(&adm, &id_token(c), 1500).is_ok());
        let e = login
            .check_id_token(&adm, &id_token(good.clone()), 1500)
            .unwrap_err();
        assert!(e.contains("mke-adm"), "{e}");
        let mut c = good;
        c["email"] = json!("Mke-Adm@example.com");
        assert!(login.check_id_token(&adm, &id_token(c), 1500).is_ok());
    }

    #[test]
    fn pk_token_and_template() {
        let idt = "aA.eyJpc3MiOiJpIiwic3ViIjoicyIsImF1ZCI6ImMifQ.bB";
        let pkt = pk_token(idt, "cC", "dD").unwrap();
        assert_eq!(
            pkt,
            "eyJpc3MiOiJpIiwic3ViIjoicyIsImF1ZCI6ImMifQ:aA:bB:cC:dD"
        );
        let c = claims(idt).unwrap();
        let t = cert_template(&provider(), &c, pkt.clone());
        assert_eq!(t.principals, [WILDCARD_PRINCIPAL]);
        assert_eq!(t.key_id, "");
        assert_eq!((t.valid_after, t.valid_before), (0, u64::MAX));
        assert_eq!(t.extensions.get(EXT_PKT), Some(&pkt));
        assert_eq!(t.extensions.len(), 6);
        let named = Provider {
            principals: vec!["alice".into()],
            ..provider()
        };
        assert_eq!(cert_template(&named, &c, pkt).principals, ["alice"]);
    }
}
