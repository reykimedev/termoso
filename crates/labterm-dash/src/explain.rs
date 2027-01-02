//! Plain-words hints for the errors kubectl and the API server give.

/// What to do about `raw`, or `None` when the message has to speak for itself.
pub fn hint(raw: &str) -> Option<&'static str> {
    let m = raw.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| m.contains(w));
    Some(if has(&["forbidden", "403 "]) {
        "The sign-in may not list these. Give it the \"view\" ClusterRole, or limit this cluster to the namespaces it may read."
    } else if has(&[
        "unauthorized",
        "provide credentials",
        "must be logged in",
        "token has expired",
        "401 ",
    ]) {
        "The sign-in is wrong or has expired. Renew the kubeconfig on the host, or the token or certificate in the cluster's settings."
    } else if m.contains("x509") && has(&["expired", "not yet valid"]) {
        "A certificate is outside its validity. Check the cluster's certificates and the clock on both sides."
    } else if has(&["x509", "certificate signed by unknown authority"]) {
        "The API server's certificate does not match the CA in the kubeconfig."
    } else if has(&["kubectl was not found", "kubectl: not found"]) {
        "Install kubectl on that host, or pick another host in the cluster's settings."
    } else if has(&["context was not found", "no context exists"])
        || (m.contains("context") && m.contains("does not exist"))
    {
        "Check the context name in the cluster's settings."
    } else if m.contains("connection refused") {
        "The API server is not listening there. Check that the control plane is up and the address and port are right."
    } else if has(&["no such host", "server misbehaving"]) {
        "The API server's name does not resolve from there. Check the address and DNS."
    } else if has(&[
        "i/o timeout",
        "deadline exceeded",
        "no route to host",
        "timeout exceeded",
        "unable to connect",
        "tls handshake timeout",
        "timed out",
    ]) {
        "The API server does not answer. Check that it is up and reachable from there (VPN, firewall)."
    } else if has(&["currently unable to handle", "serviceunavailable", "503 "]) {
        "The API behind this is down (for metrics, usually metrics-server)."
    } else if has(&["too many requests", "429 "]) {
        "The API server is limiting requests. Pause live updates for a while."
    } else {
        return None;
    })
}

/// `raw`'s first line without kubectl's prefix, cut to a readable length.
pub fn short(raw: &str) -> String {
    let line = raw.trim().lines().next().unwrap_or("").trim();
    let line = line.strip_prefix("error: ").unwrap_or(line);
    let line = match line.strip_prefix("Error from server") {
        Some(rest) => match rest.split_once(": ") {
            Some((_, msg)) if !msg.trim().is_empty() => msg,
            _ => line,
        },
        None => line,
    };
    line.trim().chars().take(300).collect()
}

/// The message with its hint: `connection refused. Check that …`.
pub fn with_hint(raw: &str) -> String {
    let s = short(raw);
    match hint(raw) {
        Some(h) if s.is_empty() => h.to_owned(),
        Some(h) => format!("{}. {h}", s.trim_end_matches('.')),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_errors_get_a_hint() {
        for (raw, want) in [
            (
                "Error from server (Forbidden): nodes is forbidden: User \"x\" cannot list",
                "view",
            ),
            (
                "error: You must be logged in to the server (Unauthorized)",
                "expired",
            ),
            (
                "Unable to connect to the server: dial tcp 192.0.2.1:6443: i/o timeout",
                "does not answer",
            ),
            (
                "The connection to the server 192.0.2.1:6443 was refused - connection refused",
                "not listening",
            ),
            (
                "Unable to connect to the server: x509: certificate signed by unknown authority",
                "does not match the CA",
            ),
            (
                "Unable to connect to the server: x509: certificate has expired or is not yet valid",
                "validity",
            ),
            ("error: context \"prod\" does not exist", "context name"),
        ] {
            assert!(hint(raw).is_some_and(|h| h.contains(want)), "{raw}");
        }
        assert_eq!(hint("something else"), None);
    }

    #[test]
    fn prefixes_go_and_the_reason_stays() {
        assert_eq!(
            short("Error from server (Forbidden): nodes is forbidden\nmore"),
            "nodes is forbidden"
        );
        assert_eq!(with_hint("odd failure"), "odd failure");
    }
}
