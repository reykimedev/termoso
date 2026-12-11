//! A Labdex source read from a stand-in Labdex over TLS: the pinned CA is enforced before the
//! token leaves, the token goes in the header, a token that can write stops the read, and the
//! hosts and drift end up on the dashboard.

#![cfg(feature = "dashboards")]

use std::sync::{Arc, Mutex};

use labterm_client::labdex::read;
use labterm_core::model::LabdexSource;
use labterm_core::transport::{BoxStream, TransportDial};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::{self, pki_types};

struct Local;

impl TransportDial for Local {
    fn label(&self) -> String {
        "test".into()
    }

    fn dial<'a>(
        &'a self,
        _host: &'a str,
        port: u16,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>,
    > {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn pki() -> (String, Arc<rustls::ServerConfig>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    (ca_cert.pem(), Arc::new(server))
}

const HOSTS: &str = r#"[{"name":"web-01","zone":"DC_TC","site":"home","status":"active","live":"up"},{"name":"db-01","zone":"DC_TC","site":"home","status":"active","live":"down"}]"#;
const DRIFT: &str = r#"{"items":[{"integration":"dns","site":"home","action":"records","label":"DNS records","schedule_minutes":60,"state":"drift","changes":2}],"summary":{}}"#;

/// Answers like Labdex; `read_only` decides what the token is. Records every request head.
async fn labdex(cfg: Arc<rustls::ServerConfig>, read_only: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                    buf.drain(..end);
                    log.lock().unwrap().push(head.clone());
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    let (status, body) = if !head
                        .contains("Authorization: Bearer ldx_good_token\r\n")
                    {
                        ("401 UNAUTHORIZED", r#"{"error":"sign in"}"#.to_owned())
                    } else if path == "/lab/api/auth/status" {
                        (
                            "200 OK",
                            format!(r#"{{"user":{{"username":"mike","read_only":{read_only}}}}}"#),
                        )
                    } else if path.starts_with("/lab/api/hosts?") {
                        ("200 OK", HOSTS.to_owned())
                    } else if path == "/lab/api/drift" {
                        ("200 OK", DRIFT.to_owned())
                    } else {
                        ("404 NOT FOUND", "{}".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

fn source(port: u16, ca: Option<String>, token: &str) -> LabdexSource {
    LabdexSource {
        label: "lab".into(),
        url: format!("https://localhost:{port}/lab"),
        token: Some(token.into()),
        ca_pem: ca,
        ..Default::default()
    }
}

#[tokio::test]
async fn reads_hosts_and_drift_with_a_read_only_token() {
    let (ca, cfg) = pki();
    let (port, seen) = labdex(cfg, true).await;
    let d = read(&Local, &source(port, Some(ca), "ldx_good_token"), "Labdex")
        .await
        .unwrap();
    assert_eq!(d.source, "Labdex as mike (read-only)");
    assert_eq!(d.tables[0].rows[0].id, "db-01", "problems first");
    assert_eq!(d.tables[1].rows[0].id, "dns/records");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen.iter().all(|h| h.starts_with("GET ")), "reads only");
}

#[tokio::test]
async fn a_token_that_can_write_stops_the_read() {
    let (ca, cfg) = pki();
    let (port, seen) = labdex(cfg, false).await;
    let e = read(&Local, &source(port, Some(ca), "ldx_good_token"), "Labdex")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("read-only"), "{e}");
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "nothing read after the check"
    );
}

#[tokio::test]
async fn an_untrusted_certificate_gets_no_token() {
    let (_, cfg) = pki();
    let (other_ca, _) = pki();
    let (port, seen) = labdex(cfg.clone(), true).await;
    // A CA that didn't sign Labdex's certificate.
    assert!(
        read(
            &Local,
            &source(port, Some(other_ca), "ldx_good_token"),
            "Labdex"
        )
        .await
        .is_err()
    );
    // The public CAs don't know the test CA either.
    assert!(
        read(&Local, &source(port, None, "ldx_good_token"), "Labdex")
            .await
            .is_err()
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "no request before TLS trusted the server"
    );
}

#[tokio::test]
async fn a_refused_token_is_an_error() {
    let (ca, cfg) = pki();
    let (port, _) = labdex(cfg, true).await;
    let e = read(&Local, &source(port, Some(ca), "ldx_bad"), "Labdex")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("401"), "{e}");
}
