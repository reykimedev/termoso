//! Reading a cluster with `kubectl` on an SSH host that already has a kubeconfig.
//!
//! [`script`] builds one fixed, read-only shell command (only `kubectl get`); the caller runs it
//! with a size and time limit and gives the output to [`parse`]. Context and namespaces are
//! checked against Kubernetes' own name rules before they reach the shell, and quoted anyway.

use serde_json::Value;

use crate::explain;
use crate::kube::{Section, Snapshot};
use crate::{Error, Result};

const MARK: &str = "@@labterm-kube:";

/// Largest output read back, in bytes.
pub const MAX_OUTPUT: usize = 48 * 1024 * 1024;

/// A namespace name (RFC 1123 label).
pub fn valid_namespace(ns: &str) -> bool {
    !ns.is_empty()
        && ns.len() <= 63
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !ns.starts_with('-')
        && !ns.ends_with('-')
}

/// A kubeconfig context name: what kubeconfigs use in practice (`kind-dev`, `arn:aws:eks:…/x`,
/// `admin@k3s`), without anything a shell treats specially.
pub fn valid_context(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= 253
        && c.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':' | b'/')
        })
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The command to run on the host. Every `kubectl` call only reads.
pub fn script(context: Option<&str>, namespaces: &[String]) -> Result<String> {
    let mut kc = "kubectl --request-timeout=20s".to_owned();
    if let Some(c) = context.map(str::trim).filter(|c| !c.is_empty()) {
        if !valid_context(c) {
            return Err(Error::Invalid(format!("not a usable context name: {c}")));
        }
        kc.push_str(" --context ");
        kc.push_str(&quote(c));
    }
    for ns in namespaces {
        if !valid_namespace(ns) {
            return Err(Error::Invalid(format!("not a namespace name: {ns}")));
        }
    }
    let scoped = |what: &str| -> String {
        if namespaces.is_empty() {
            format!("k get {what} -A -o json 2>&1")
        } else {
            let list: Vec<String> = namespaces.iter().map(|n| quote(n)).collect();
            format!(
                "for ns in {}; do k get {what} -n \"$ns\" -o json 2>&1; done",
                list.join(" ")
            )
        }
    };
    let raw_pods = if namespaces.is_empty() {
        "k get --raw /apis/metrics.k8s.io/v1beta1/pods 2>&1".to_owned()
    } else {
        let list: Vec<String> = namespaces.iter().map(|n| quote(n)).collect();
        format!(
            "for ns in {}; do k get --raw \"/apis/metrics.k8s.io/v1beta1/namespaces/$ns/pods\" 2>&1; done",
            list.join(" ")
        )
    };
    let body = [
        format!("k() {{ {kc} \"$@\"; }}"),
        "command -v kubectl >/dev/null 2>&1 || { echo 'kubectl was not found on this host'; exit 127; }".into(),
        format!("echo '{MARK}nodes@@'"),
        "k get nodes -o json 2>&1".into(),
        format!("echo '{MARK}workloads@@'"),
        scoped("pods,deployments,statefulsets,daemonsets,jobs,cronjobs,persistentvolumeclaims"),
        format!("echo '{MARK}events@@'"),
        scoped("events --field-selector type=Warning"),
        format!("echo '{MARK}node-metrics@@'"),
        "k get --raw /apis/metrics.k8s.io/v1beta1/nodes 2>&1".into(),
        format!("echo '{MARK}pod-metrics@@'"),
        raw_pods,
        "exit 0".into(),
    ]
    .join("\n");
    // The login shell may not be POSIX (fish); run the script in sh.
    Ok(format!("sh -c {}", quote(&body)))
}

/// Read [`script`]'s output.
pub fn parse(out: &str) -> Result<Snapshot> {
    let mut snap = Snapshot::default();
    let Some(first) = out.find(MARK) else {
        let msg = out.trim();
        return Err(Error::Invalid(if msg.is_empty() {
            "kubectl printed nothing".into()
        } else {
            explain::with_hint(&msg.lines().take(3).collect::<Vec<_>>().join(" "))
        }));
    };
    for part in out[first..].split(MARK).filter(|p| !p.is_empty()) {
        let Some((head, body)) = part.split_once("@@") else {
            continue;
        };
        let Some(section) = Section::from_name(head) else {
            continue;
        };
        add_section(&mut snap, section, body);
    }
    snap.check()?;
    Ok(snap)
}

fn add_section(snap: &mut Snapshot, section: Section, body: &str) {
    // JSON documents (one per namespace), with kubectl's error lines between them.
    let mut pos = 0;
    while pos < body.len() {
        let rest = &body[pos..];
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        pos += rest.len() - trimmed.len();
        if trimmed.starts_with('{') {
            let mut it = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
            if let Some(Ok(v)) = it.next() {
                snap.add_list(section, &v);
                pos += it.byte_offset();
                continue;
            }
        }
        let line_end = trimmed.find('\n').unwrap_or(trimmed.len());
        snap.failed(section, &trimmed[..line_end]);
        pos += line_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_quotes_and_checks_names() {
        let s = script(Some("admin@k3s"), &["app".into(), "kube-system".into()]).unwrap();
        assert!(s.starts_with("sh -c '"));
        assert!(s.contains("--context '\\''admin@k3s'\\''"));
        assert!(s.contains("-n \"$ns\""));
        assert!(!s.contains("delete") && !s.contains(" apply") && !s.contains(" exec"));
        assert!(script(Some("x; rm -rf /"), &[]).is_err());
        assert!(script(None, &["App".into()]).is_err());
        assert!(script(None, &["$(id)".into()]).is_err());
    }

    #[test]
    fn parses_sections_and_errors() {
        let out = concat!(
            "@@labterm-kube:nodes@@\n",
            "{\"kind\":\"NodeList\",\"items\":[{\"metadata\":{\"name\":\"n1\"}}]}\n",
            "@@labterm-kube:workloads@@\n",
            "{\"kind\":\"List\",\"items\":[{\"kind\":\"Pod\",\"metadata\":{\"name\":\"p\",\"namespace\":\"a\"}}]}\n",
            "Error from server (Forbidden): pods is forbidden: User \"x\" cannot list resource\n",
            "{\"kind\":\"List\",\"items\":[{\"kind\":\"Pod\",\"metadata\":{\"name\":\"q\",\"namespace\":\"b\"}}]}\n",
            "@@labterm-kube:events@@\n",
            "{\"kind\":\"List\",\"items\":[]}\n",
            "@@labterm-kube:node-metrics@@\n",
            "Error from server (NotFound): the server could not find the requested resource\n",
            "@@labterm-kube:pod-metrics@@\n",
            "Error from server (NotFound): the server could not find the requested resource\n",
        );
        let snap = parse(out).unwrap();
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.pods.len(), 2);
        assert!(snap.node_metrics.is_none());
        assert_eq!(snap.failures.len(), 1);
        assert!(snap.failures[0].1.contains("Forbidden"));
    }

    #[test]
    fn nothing_readable_is_one_error() {
        let line = "error: You must be logged in to the server (Unauthorized)\n";
        let out: String = [
            "nodes",
            "workloads",
            "events",
            "node-metrics",
            "pod-metrics",
        ]
        .iter()
        .map(|s| format!("@@labterm-kube:{s}@@\n{line}"))
        .collect();
        let e = parse(&out).unwrap_err().to_string();
        assert!(e.starts_with("You must be logged in"), "{e}");
        assert!(e.contains("Renew the kubeconfig"), "{e}");
    }

    #[test]
    fn missing_kubectl_is_an_error() {
        let e = parse("kubectl was not found on this host\n").unwrap_err();
        assert!(
            e.to_string()
                .starts_with("kubectl was not found on this host. Install")
        );
    }
}
