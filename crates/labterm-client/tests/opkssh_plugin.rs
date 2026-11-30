//! The opkssh sign-in through the sandboxed plugin, without Docker: a stand-in OpenID provider
//! on 127.0.0.1 and a scripted browser. `opkssh_e2e.rs` runs the same path against real opkssh.
#![cfg(feature = "oidc-cert")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use labterm_client::oidc::{self, OidcKeySettings, OpenBrowser};
use labterm_oidc_cert::ssh_key::{Certificate, PrivateKey};
use labterm_oidc_cert::{PkToken, jose, reqwest, sshcert};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CLIENT_ID: &str = "labterm-test";
const EMAIL: &str = "alice@example.com";

/// What the provider saw in the authorization request.
#[derive(Default)]
struct Seen {
    nonce: String,
    challenge: String,
    token_requests: usize,
}

/// A minimal provider: discovery, an authorize endpoint that signs the user in at once, and a
/// token endpoint that checks PKCE and returns an ID token with the nonce.
async fn provider() -> (String, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().unwrap().port()
    );
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (iss, state) = (issuer.clone(), seen.clone());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (iss, seen) = (iss.clone(), state.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                    if n == 0 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + len {
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string();
                let target = head.split_whitespace().nth(1).unwrap().to_owned();
                let url = reqwest::Url::parse(&format!("{iss}{}", &target[1..])).unwrap();
                let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
                let reply = match url.path() {
                    "/.well-known/openid-configuration" => ok_json(serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}authorize"),
                        "token_endpoint": format!("{iss}token"),
                    })),
                    "/authorize" => {
                        assert_eq!(query["client_id"], CLIENT_ID);
                        assert_eq!(query["code_challenge_method"], "S256");
                        let mut s = seen.lock().unwrap();
                        s.nonce = query["nonce"].clone();
                        s.challenge = query["code_challenge"].clone();
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: {}?code=c1&state={}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            query["redirect_uri"], query["state"]
                        )
                    }
                    "/token" => {
                        let form: HashMap<String, String> =
                            url::form_urlencoded::parse(body.as_bytes())
                                .into_owned()
                                .collect();
                        let mut s = seen.lock().unwrap();
                        s.token_requests += 1;
                        assert_eq!(form["grant_type"], "authorization_code");
                        assert_eq!(form["code"], "c1");
                        assert_eq!(
                            URL_SAFE_NO_PAD
                                .encode(Sha256::digest(form["code_verifier"].as_bytes())),
                            s.challenge,
                            "PKCE verifier"
                        );
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let claims = serde_json::json!({
                            "iss": iss, "sub": "u1", "aud": CLIENT_ID, "iat": now,
                            "exp": now + 3600, "nonce": s.nonce, "email": EMAIL,
                        });
                        let id_token = format!(
                            "{}.{}.c2ln",
                            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#),
                            URL_SAFE_NO_PAD.encode(claims.to_string())
                        );
                        ok_json(serde_json::json!({ "id_token": id_token }))
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .into(),
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (issuer, seen)
}

fn ok_json(v: serde_json::Value) -> String {
    let body = v.to_string();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Follows the provider's redirect to the app's loopback listener, as a browser would.
struct Browser;

impl OpenBrowser for Browser {
    fn open(&self, url: &str) -> Result<(), String> {
        let url = url.to_owned();
        tokio::spawn(async move {
            let b = reqwest::Client::builder().no_proxy().build().unwrap();
            b.get(&url)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        });
        Ok(())
    }
}

#[tokio::test]
async fn sign_in_through_the_plugin_makes_an_opkssh_certificate() {
    let (issuer, seen) = provider().await;
    let settings = OidcKeySettings {
        issuer,
        client_id: CLIENT_ID.into(),
        ..Default::default()
    };
    let fresh = oidc::login(&settings, &Browser).await.unwrap();
    assert_eq!(fresh.identity, EMAIL);
    assert_eq!(seen.lock().unwrap().token_requests, 1);

    let key = PrivateKey::from_openssh(fresh.private_key.as_bytes()).unwrap();
    let cert = Certificate::from_openssh(&fresh.certificate).unwrap();
    // Self-signed by the app's key, valid forever, opkssh's shape.
    assert_eq!(cert.public_key(), key.public_key().key_data());
    assert_eq!(cert.signature_key(), key.public_key().key_data());
    assert_eq!(
        cert.valid_principals(),
        [sshcert::OPKSSH_WILDCARD_PRINCIPAL]
    );
    assert_eq!(cert.key_id(), EMAIL);
    assert_eq!((cert.valid_after(), cert.valid_before()), (0, u64::MAX));
    assert!(cert.critical_options().is_empty());

    // The PK token: the provider's nonce commits to the CIC, the CIC names the app's key, and
    // the app signed the ID token's payload with it.
    let pkt = PkToken::from_compact(sshcert::pk_token_of(&cert).unwrap()).unwrap();
    assert_eq!(
        pkt.claims.nonce.as_deref(),
        Some(seen.lock().unwrap().nonce.as_str())
    );
    let (cic_h, payload, cic_s) = jose::split_compact(&pkt.cic_token).unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(cic_h).unwrap()).unwrap();
    let (x, y) = jose::public_jwk(&key).unwrap();
    assert_eq!(header["upk"]["x"], x);
    assert_eq!(header["upk"]["y"], y);
    let expected = jose::sign_es256(&key, &format!("{cic_h}.{payload}")).unwrap();
    // ECDSA signatures are randomised; check it verifies instead of comparing bytes.
    assert_eq!(cic_s.len(), expected.len());
    use p256::ecdsa::signature::Verifier;
    let sig = p256::ecdsa::Signature::from_slice(&URL_SAFE_NO_PAD.decode(cic_s).unwrap()).unwrap();
    jose::signing_key(&key)
        .unwrap()
        .verifying_key()
        .verify(format!("{cic_h}.{payload}").as_bytes(), &sig)
        .unwrap();
}

#[tokio::test]
async fn a_provider_on_another_origin_is_refused() {
    // Discovery that sends the browser somewhere the settings do not name.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().unwrap().port()
    );
    let iss = issuer.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let reply = ok_json(serde_json::json!({
            "issuer": iss,
            "authorization_endpoint": "https://login.example.net/authorize",
            "token_endpoint": format!("{iss}token"),
        }));
        let _ = sock.write_all(reply.as_bytes()).await;
    });
    struct NeverOpen;
    impl OpenBrowser for NeverOpen {
        fn open(&self, url: &str) -> Result<(), String> {
            panic!("opened {url}");
        }
    }
    let settings = OidcKeySettings {
        issuer,
        client_id: CLIENT_ID.into(),
        ..Default::default()
    };
    let e = match oidc::login(&settings, &NeverOpen).await {
        Ok(_) => panic!("signed in"),
        Err(e) => e.to_string(),
    };
    assert!(e.contains("not a declared origin"), "{e}");
}

/// Throwaway key the opkssh fixture token commits to (`labterm-oidc-cert/tests/fixtures`).
fn fixture_key() -> PrivateKey {
    use labterm_oidc_cert::ssh_key::private::{EcdsaKeypair, KeypairData};
    use p256::elliptic_curve::sec1::ToSec1Point;
    let scalar = "c1290dbdea45e05ad3278f66b02f8840887233000686b91c05ab3045c5f434a0";
    let bytes: Vec<u8> = (0..scalar.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&scalar[i..i + 2], 16).unwrap())
        .collect();
    let secret = p256::SecretKey::from_slice(&bytes).unwrap();
    let pair = EcdsaKeypair::NistP256 {
        public: secret.public_key().to_sec1_point(false),
        private: secret.into(),
    };
    PrivateKey::new(KeypairData::Ecdsa(pair), "").unwrap()
}

#[test]
fn plugin_template_signed_by_the_app_is_byte_compatible_with_opkssh() {
    let compact = include_str!("../../labterm-oidc-cert/tests/fixtures/opkssh_pkt.txt").trim();
    let golden = include_bytes!("../../labterm-oidc-cert/tests/fixtures/opkssh_cert_tbs.bin");
    let pkt = PkToken::from_compact(compact).unwrap();
    let claims = opkssh_plugin::protocol::claims(&pkt.id_token).unwrap();
    let t = opkssh_plugin::protocol::cert_template(
        &opkssh_plugin::protocol::Provider::default(),
        &claims,
        pkt.compact(),
    );
    let template = sshcert::Template {
        principals: t.principals,
        key_id: t.key_id,
        valid_after: t.valid_after,
        valid_before: t.valid_before,
        extensions: t.extensions,
    };
    let cert = sshcert::certify(&fixture_key(), &template, &[0u8; 32]).unwrap();
    let blob = cert.to_bytes().unwrap();
    assert_eq!(
        &blob[..golden.len()],
        &golden[..],
        "to-be-signed part differs"
    );
}

#[test]
fn plugin_cic_header_matches_the_built_in_one() {
    let key = fixture_key();
    let (x, y) = jose::public_jwk(&key).unwrap();
    let jwk: opkssh_plugin::protocol::Jwk =
        serde_json::from_value(serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}))
            .unwrap();
    let rz = [0x5au8; 32];
    let rz_hex: String = rz.iter().map(|b| format!("{b:02x}")).collect();
    let ours = opkssh_plugin::protocol::Cic::new(&jwk, &rz).unwrap();
    let built_in = jose::Cic::with_rz(&key, &rz_hex).unwrap();
    assert_eq!(ours.header(), built_in.header());
    assert_eq!(ours.nonce(), built_in.nonce());
}
