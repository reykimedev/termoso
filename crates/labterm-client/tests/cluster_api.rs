//! A cluster read from a stand-in API server over TLS: the pinned CA is enforced before any
//! credential leaves, the token goes in the header, and the lists end up on the dashboard.

#![cfg(feature = "dashboards")]

use std::sync::{Arc, Mutex};

use labterm_client::clusters::read_api;
use labterm_core::model::Cluster;
use labterm_core::transport::{BoxStream, TransportDial};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::{self, pki_types};

/// Dials 127.0.0.1 straight (the app's `DirectDial` lives behind another feature).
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

struct Pki {
    ca_pem: String,
    server: Arc<rustls::ServerConfig>,
}

fn pki() -> Pki {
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
    Pki {
        ca_pem: ca_cert.pem(),
        server: Arc::new(server),
    }
}

const NODES: &str = r#"{"kind":"NodeList","items":[{"metadata":{"name":"cp-1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}"#;

/// Serves canned lists on keep-alive connections; records every request head.
async fn api_server(cfg: Arc<rustls::ServerConfig>) -> (u16, Arc<Mutex<Vec<String>>>) {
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
                    let (status, body) = if !head.contains("Authorization: Bearer good-token\r\n") {
                        (
                            "401 Unauthorized",
                            r#"{"kind":"Status","message":"Unauthorized"}"#.to_owned(),
                        )
                    } else if path == "/api/v1" {
                        ("200 OK", r#"{"groupVersion":"v1","resources":[{"name":"pods","namespaced":true,"kind":"Pod","verbs":["list"]},{"name":"secrets","namespaced":true,"kind":"Secret","verbs":["list"]}]}"#.to_owned())
                    } else if path == "/apis" {
                        ("200 OK", r#"{"groups":[{"name":"cert-manager.io","preferredVersion":{"groupVersion":"cert-manager.io/v1"}},{"name":"down.example.com","preferredVersion":{"groupVersion":"down.example.com/v1"}}]}"#.to_owned())
                    } else if path == "/apis/cert-manager.io/v1" {
                        ("200 OK", r#"{"groupVersion":"cert-manager.io/v1","resources":[{"name":"certificates","namespaced":true,"kind":"Certificate","verbs":["list"]}]}"#.to_owned())
                    } else if path == "/apis/down.example.com/v1" {
                        ("503 Service Unavailable", r#"{"kind":"Status","message":"the server is currently unable to handle the request"}"#.to_owned())
                    } else if path.starts_with("/api/v1/namespaces/app/pods?")
                        && head.contains("as=Table")
                    {
                        ("200 OK", r#"{"kind":"Table","metadata":{},"columnDefinitions":[{"name":"Name","type":"string"},{"name":"Status","type":"string"}],"rows":[{"cells":["web-1","Running"],"object":{"metadata":{"name":"web-1","namespace":"app"}}}]}"#.to_owned())
                    } else if path == "/api/v1/namespaces/app/secrets/db" {
                        ("200 OK", r#"{"kind":"Secret","metadata":{"name":"db","namespace":"app"},"data":{"pw":"c2VjcmV0"}}"#.to_owned())
                    } else if path == "/api/v1/services" {
                        ("200 OK", r#"{"kind":"ServiceList","items":[{"metadata":{"name":"kps-alertmanager","namespace":"monitoring"},"spec":{"clusterIP":"10.43.0.9","ports":[{"name":"http-web","port":9093}]}},{"metadata":{"name":"victoria-logs","namespace":"logs"},"spec":{"ports":[{"name":"http","port":9428}]}}]}"#.to_owned())
                    } else if path == "/api/v1/namespaces/monitoring/services/kps-alertmanager:http-web/proxy/api/v2/alerts" {
                        ("200 OK", r#"[{"labels":{"alertname":"KubePodCrashLooping","severity":"warning","namespace":"app","pod":"web-1"},"annotations":{"summary":"Pod is crash looping."},"startsAt":"2026-12-08T11:00:00Z","status":{"state":"active"},"fingerprint":"a1"}]"#.to_owned())
                    } else if path.starts_with("/api/v1/namespaces/logs/services/victoria-logs:http/proxy/select/logsql/query?query=_time%3A15m%20%28error%29") {
                        ("200 OK", "{\"_time\":\"2026-12-08T13:04:06Z\",\"_msg\":\"db down\",\"kubernetes.pod_name\":\"web-1\",\"level\":\"error\"}\n".to_owned())
                    } else if path.contains("/services/gone:80/proxy") {
                        ("503 Service Unavailable", r#"{"kind":"Status","message":"no endpoints available for service \"gone\""}"#.to_owned())
                    } else if path == "/apis/networking.k8s.io/v1/networkpolicies" {
                        ("200 OK", r#"{"items":[{"metadata":{"namespace":"app","name":"deny"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}}]}"#.to_owned())
                    } else if path == "/api/v1/pods" {
                        ("200 OK", r#"{"items":[{"metadata":{"namespace":"app","name":"web-1","labels":{"app":"web"}},"status":{"phase":"Running"}}]}"#.to_owned())
                    } else if path.starts_with("/apis/kyverno.io/") || path.starts_with("/apis/wgpolicyk8s.io/") {
                        ("404 Not Found", "404 page not found".to_owned())
                    } else if path == "/api/v1/nodes" {
                        ("200 OK", NODES.to_owned())
                    } else if path.contains("metrics.k8s.io") {
                        ("404 Not Found", "404 page not found".to_owned())
                    } else {
                        ("200 OK", r#"{"kind":"List","items":[]}"#.to_owned())
                    };
                    // Alternate framings so both paths of the parser run.
                    let resp = if path.contains("deployments") {
                        format!(
                            "HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                            body.len()
                        )
                    } else {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

fn cluster(port: u16, ca: &str, token: &str) -> Cluster {
    Cluster {
        label: "test".into(),
        source: "api".into(),
        server: format!("https://localhost:{port}"),
        ca_pem: Some(ca.to_owned()),
        auth: "token".into(),
        token: Some(token.to_owned()),
        ..Cluster::default()
    }
}

#[tokio::test]
async fn reads_lists_over_pinned_tls() {
    let p = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let d = read_api(&Local, &cluster(port, &p.ca_pem, "good-token"), "API")
        .await
        .unwrap();
    let nodes = d.cards.iter().find(|c| c.id == "nodes").unwrap();
    assert_eq!(nodes.value, "1/1");
    let nodes = d.tables.iter().find(|t| t.id == "nodes").unwrap();
    assert_eq!(nodes.rows[0].id, "cp-1");
    // Missing metrics-server is a hint, not an error.
    assert!(d.notes.iter().any(|n| n.contains("metrics-server")));
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 7);
    assert!(seen.iter().all(|h| h.starts_with("GET ")));
}

#[tokio::test]
async fn wrong_ca_never_sends_the_token() {
    let p = pki();
    let other = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let err = read_api(&Local, &cluster(port, &other.ca_pem, "good-token"), "API")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("pinned CA"), "{err}");
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bad_token_stops_the_read() {
    let p = pki();
    let (port, _) = api_server(p.server.clone()).await;
    let err = read_api(&Local, &cluster(port, &p.ca_pem, "bad"), "API")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("401"), "{err}");
}

#[tokio::test]
async fn no_pin_no_connection() {
    let p = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let mut c = cluster(port, &p.ca_pem, "good-token");
    c.ca_pem = None;
    let err = read_api(&Local, &c, "API").await.unwrap_err();
    assert!(err.to_string().contains("Pin the cluster's CA"), "{err}");
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn browses_kinds_lists_and_objects() {
    use labterm_client::clusters::{find_kind, kinds_api, list_api, object_api};
    let p = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let mut c = cluster(port, &p.ca_pem, "good-token");
    c.namespaces = vec!["app".into()];
    let kinds = kinds_api(&Local, &c).await.unwrap();
    let ids: Vec<String> = kinds.iter().map(|k| k.id()).collect();
    // A group whose aggregated API is down is left out, not an error.
    assert_eq!(ids, ["pods", "secrets", "certificates.cert-manager.io"]);
    let pods = find_kind(&kinds, "pods").unwrap();
    let list = list_api(&Local, &c, &pods).await.unwrap();
    assert_eq!(list.table.rows[0].id, "app/web-1");
    assert_eq!(list.table.columns[0].id, "namespace");
    let secrets = find_kind(&kinds, "secrets").unwrap();
    let yaml = object_api(&Local, &c, &secrets, Some("app"), "db", false)
        .await
        .unwrap();
    assert!(yaml.contains("(hidden)") && !yaml.contains("c2VjcmV0"));
    assert!(seen.lock().unwrap().iter().all(|h| h.starts_with("GET ")));
}

#[tokio::test]
async fn reads_alertmanager_and_victorialogs_through_the_proxy() {
    use labterm_client::clusters::{Tool, alerts_api, logs_api, tools_api};
    let p = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let c = cluster(port, &p.ca_pem, "good-token");
    let found = tools_api(&Local, &c).await.unwrap();
    assert!(found.notes.is_empty());
    let kinds: Vec<&str> = found.tools.iter().map(|t| t.kind.as_str()).collect();
    assert_eq!(kinds, ["alertmanager", "victorialogs"]);
    let alerts = alerts_api(&Local, &c, &found.tools[0], "API")
        .await
        .unwrap();
    assert_eq!(alerts.cards[0].value, "1");
    assert_eq!(alerts.tables[0].rows[0].cells[3].text, "web-1");
    let logs = logs_api(&Local, &c, &found.tools[1], "error", "15m", "API")
        .await
        .unwrap();
    assert_eq!(logs.tables[0].rows[0].cells[4].text, "db down");
    let gone = Tool {
        kind: "alertmanager".into(),
        namespace: "monitoring".into(),
        service: "gone".into(),
        port: "80".into(),
        ..Default::default()
    };
    let err = alerts_api(&Local, &c, &gone, "API")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("503") && err.contains("no endpoints"), "{err}");
    assert!(seen.lock().unwrap().iter().all(|h| h.starts_with("GET ")));
}

#[tokio::test]
async fn reads_network_policies_without_kyverno() {
    use labterm_client::clusters::policies_api;
    let p = pki();
    let (port, seen) = api_server(p.server.clone()).await;
    let c = cluster(port, &p.ca_pem, "good-token");
    let d = policies_api(&Local, &c, "API").await.unwrap();
    assert_eq!(d.cards[0].value, "1");
    let pods = d.tables.iter().find(|t| t.id == "pod-reach").unwrap();
    assert_eq!(pods.rows[0].cells[2].text, "deny all");
    assert!(
        d.notes
            .iter()
            .any(|n| n.contains("Kyverno is not installed")),
        "{:?}",
        d.notes
    );
    assert!(!d.tables.iter().any(|t| t.id.starts_with("kyverno")));
    assert!(seen.lock().unwrap().iter().all(|h| h.starts_with("GET ")));
}

// rustls 0.23.48 deprecates the ring provider because ring has no post-quantum key
// exchange. The workspace keeps ring on purpose (no C toolchain for Android and wasm),
// so the allow lives in one place per file until we move to a PQ-capable provider.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
