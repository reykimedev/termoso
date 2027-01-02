//! Reading a cluster from its API server. [`requests`] lists the `GET`s (all reads); the caller
//! sends them over a TLS connection whose certificate matched the cluster's pinned CA, then hands
//! each answer to [`add`].

use crate::explain;
use crate::kube::{Section, Snapshot};
use crate::kubectl::valid_namespace;
use crate::{Error, Result};

/// The API server URL parts a connection needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
    /// `host:port` as the `Host` header carries it.
    pub authority: String,
    /// Path prefix from the URL (`/k8s/clusters/c-1` behind Rancher), without a trailing slash.
    pub prefix: String,
}

/// `https://k8s.example.com:6443` → host, port, prefix. Only https.
pub fn server(url: &str) -> Result<Server> {
    let url = url.trim();
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::Invalid("the API server address must start with https://".into()))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::Invalid("the API server address has no host".into()));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let end = v6
            .find(']')
            .ok_or_else(|| Error::Invalid("bad IPv6 address".into()))?;
        let host = &v6[..end];
        let port = match v6[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| Error::Invalid("bad port".into()))?,
            None => 443,
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_owned(),
                p.parse().map_err(|_| Error::Invalid("bad port".into()))?,
            ),
            None => (authority.to_owned(), 443),
        }
    };
    let prefix = path.trim_end_matches('/').to_owned();
    if prefix.contains(['?', '#', ' ']) {
        return Err(Error::Invalid("the API server address has a query".into()));
    }
    Ok(Server {
        host,
        port,
        authority: authority.to_owned(),
        prefix,
    })
}

/// One `GET` and the section its answer belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub section: Section,
    pub path: String,
}

/// The reads for one refresh. `namespaces` empty = the whole cluster.
pub fn requests(prefix: &str, namespaces: &[String]) -> Result<Vec<Request>> {
    for ns in namespaces {
        if !valid_namespace(ns) {
            return Err(Error::Invalid(format!("not a namespace name: {ns}")));
        }
    }
    let mut out = vec![Request {
        section: Section::Nodes,
        path: format!("{prefix}/api/v1/nodes"),
    }];
    let scoped = |group: &str, resource: &str, query: &str| -> Vec<String> {
        if namespaces.is_empty() {
            vec![format!("{prefix}{group}/{resource}{query}")]
        } else {
            namespaces
                .iter()
                .map(|ns| format!("{prefix}{group}/namespaces/{ns}/{resource}{query}"))
                .collect()
        }
    };
    for (group, resource) in [
        ("/api/v1", "pods"),
        ("/apis/apps/v1", "deployments"),
        ("/apis/apps/v1", "statefulsets"),
        ("/apis/apps/v1", "daemonsets"),
        ("/apis/batch/v1", "jobs"),
        ("/apis/batch/v1", "cronjobs"),
        ("/api/v1", "persistentvolumeclaims"),
    ] {
        for path in scoped(group, resource, "") {
            out.push(Request {
                section: Section::Workloads,
                path,
            });
        }
    }
    for path in scoped("/api/v1", "events", "?fieldSelector=type%3DWarning") {
        out.push(Request {
            section: Section::Events,
            path,
        });
    }
    out.push(Request {
        section: Section::NodeMetrics,
        path: format!("{prefix}/apis/metrics.k8s.io/v1beta1/nodes"),
    });
    for path in scoped("/apis/metrics.k8s.io/v1beta1", "pods", "") {
        out.push(Request {
            section: Section::PodMetrics,
            path,
        });
    }
    Ok(out)
}

/// Take one answer. 401 stops the refresh (the credential is wrong); everything else that is
/// not 200 is remembered as a failure of that section.
pub fn add(snap: &mut Snapshot, section: Section, status: u16, body: &[u8]) -> Result<()> {
    if status == 401 {
        return Err(Error::Invalid(explain::with_hint(
            "the cluster refused the credential (401 Unauthorized)",
        )));
    }
    if status == 200 {
        let v: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| Error::Parse(format!("{} list: {e}", section.name())))?;
        snap.add_list(section, &v);
        return Ok(());
    }
    let message = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(str::to_owned))
        .unwrap_or_default();
    snap.failed(section, &format!("{status} {message}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_urls() {
        let s = server("https://k8s.example.com:6443").unwrap();
        assert_eq!(
            (s.host.as_str(), s.port, s.prefix.as_str()),
            ("k8s.example.com", 6443, "")
        );
        let s = server("https://192.0.2.10/k8s/clusters/c-1/").unwrap();
        assert_eq!((s.port, s.prefix.as_str()), (443, "/k8s/clusters/c-1"));
        let s = server("https://[2001:db8::1]:6443").unwrap();
        assert_eq!((s.host.as_str(), s.port), ("2001:db8::1", 6443));
        assert!(server("http://k8s.example.com").is_err());
        assert!(server("https://user@k8s.example.com").is_err());
    }

    #[test]
    fn request_paths() {
        let all = requests("", &[]).unwrap();
        assert_eq!(all[0].path, "/api/v1/nodes");
        assert!(all.iter().any(|r| r.path == "/apis/apps/v1/deployments"));
        assert!(
            all.iter()
                .any(|r| r.path == "/api/v1/events?fieldSelector=type%3DWarning")
        );
        let ns = requests("/p", &["app".into()]).unwrap();
        assert!(ns.iter().any(|r| r.path == "/p/api/v1/namespaces/app/pods"));
        assert!(
            ns.iter()
                .any(|r| r.path == "/p/apis/metrics.k8s.io/v1beta1/namespaces/app/pods")
        );
        assert!(requests("", &["../x".into()]).is_err());
    }

    #[test]
    fn answers() {
        let mut snap = Snapshot::default();
        add(
            &mut snap,
            Section::Nodes,
            200,
            br#"{"kind":"NodeList","items":[{"metadata":{"name":"n"}}]}"#,
        )
        .unwrap();
        add(&mut snap, Section::NodeMetrics, 404, b"404 page not found").unwrap();
        add(
            &mut snap,
            Section::Events,
            403,
            br#"{"message":"events is forbidden"}"#,
        )
        .unwrap();
        assert!(add(&mut snap, Section::Nodes, 401, b"").is_err());
        assert_eq!(snap.nodes.len(), 1);
        assert!(snap.node_metrics.is_none());
        assert_eq!(
            snap.failures,
            vec![(Section::Events, "403 events is forbidden".to_owned())]
        );
    }
}
