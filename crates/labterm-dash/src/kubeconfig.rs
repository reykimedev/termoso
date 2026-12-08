//! Importing clusters from a kubeconfig file.
//!
//! Each context becomes a candidate cluster with its API server, its CA (to pin) and the
//! credential Labterm can use today: a bearer token or a client certificate. Exec plugins and the
//! old `auth-provider` are reported, never run: a command from a file must not run unasked.
//! `insecure-skip-tls-verify` is refused (no trust on first use).

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct File {
    clusters: Vec<Named<ClusterCfg>>,
    users: Vec<Named<UserCfg>>,
    contexts: Vec<Named<ContextCfg>>,
    #[serde(rename = "current-context")]
    current_context: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Named<T: Default> {
    name: String,
    #[serde(alias = "cluster", alias = "user", alias = "context")]
    value: T,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClusterCfg {
    server: String,
    #[serde(rename = "certificate-authority-data")]
    ca_data: Option<String>,
    #[serde(rename = "certificate-authority")]
    ca_file: Option<String>,
    #[serde(rename = "insecure-skip-tls-verify")]
    insecure: bool,
    #[serde(rename = "tls-server-name")]
    tls_server_name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UserCfg {
    token: Option<String>,
    #[serde(rename = "client-certificate-data")]
    cert_data: Option<String>,
    #[serde(rename = "client-key-data")]
    key_data: Option<String>,
    #[serde(rename = "client-certificate")]
    cert_file: Option<String>,
    exec: Option<ExecCfg>,
    #[serde(rename = "auth-provider")]
    auth_provider: Option<AuthProvider>,
    username: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ExecCfg {
    command: String,
    args: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AuthProvider {
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ContextCfg {
    cluster: String,
    user: String,
    namespace: Option<String>,
}

/// How a candidate signs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Auth {
    Token {
        token: String,
    },
    ClientCert {
        cert_pem: String,
        key_pem: String,
    },
    /// Not usable yet: why, and what the user can do.
    Unsupported {
        reason: String,
    },
}

/// One context of the file, ready to save as a cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub context: String,
    pub current: bool,
    pub server: String,
    pub tls_server_name: Option<String>,
    /// PEM of the CA to pin; `None` when the file has none (the user pins one later).
    pub ca_pem: Option<String>,
    pub namespace: Option<String>,
    pub auth: Auth,
    /// Things the user should know before importing it.
    pub warnings: Vec<String>,
}

fn pem_from_data(b64: &str, what: &str) -> Result<String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.split_whitespace().collect::<String>())
        .map_err(|_| Error::Invalid(format!("{what} is not base64")))?;
    let text = String::from_utf8(raw).map_err(|_| Error::Invalid(format!("{what} is not PEM")))?;
    if !text.contains("-----BEGIN ") {
        return Err(Error::Invalid(format!("{what} is not PEM")));
    }
    Ok(text)
}

/// Read a kubeconfig. Contexts whose cluster or user is missing are skipped.
pub fn parse(text: &str) -> Result<Vec<Candidate>> {
    let file: File = serde_norway::from_str(text)
        .map_err(|e| Error::Invalid(format!("not a kubeconfig: {e}")))?;
    if file.contexts.is_empty() {
        return Err(Error::Invalid("the kubeconfig has no contexts".into()));
    }
    let mut out = Vec::new();
    for ctx in &file.contexts {
        let Some(cluster) = file.clusters.iter().find(|c| c.name == ctx.value.cluster) else {
            continue;
        };
        let c = &cluster.value;
        let mut warnings = Vec::new();
        let ca_pem = match (&c.ca_data, &c.ca_file) {
            (Some(d), _) => Some(pem_from_data(d, "certificate-authority-data")?),
            (None, Some(f)) => {
                warnings.push(format!(
                    "The CA is in a separate file ({f}); paste it or read it over SSH before connecting."
                ));
                None
            }
            (None, None) => {
                warnings.push("No CA in the file: pin one before connecting.".into());
                None
            }
        };
        if c.insecure {
            warnings.push(
                "The file skips certificate checks; Labterm never does. Pin the cluster's CA."
                    .into(),
            );
        }
        let user = file.users.iter().find(|u| u.name == ctx.value.user);
        let auth = match user.map(|u| &u.value) {
            None => Auth::Unsupported {
                reason: "the context's user is not in the file".into(),
            },
            Some(u) => {
                if let Some(t) = u.token.as_ref().filter(|t| !t.trim().is_empty()) {
                    Auth::Token {
                        token: t.trim().to_owned(),
                    }
                } else if let (Some(cd), Some(kd)) = (&u.cert_data, &u.key_data) {
                    Auth::ClientCert {
                        cert_pem: pem_from_data(cd, "client-certificate-data")?,
                        key_pem: pem_from_data(kd, "client-key-data")?,
                    }
                } else if let Some(e) = &u.exec {
                    let mut cmd = e.command.clone();
                    for a in &e.args {
                        cmd.push(' ');
                        cmd.push_str(a);
                    }
                    Auth::Unsupported {
                        reason: format!(
                            "signs in with a program ({cmd}); desktop support comes later. Use kubectl on an SSH host meanwhile."
                        ),
                    }
                } else if let Some(p) = &u.auth_provider {
                    Auth::Unsupported {
                        reason: format!(
                            "uses the old '{}' auth provider; OIDC sign-in comes later",
                            p.name
                        ),
                    }
                } else if u.cert_file.is_some() {
                    Auth::Unsupported {
                        reason: "the client certificate is in separate files".into(),
                    }
                } else if u.username.is_some() {
                    Auth::Unsupported {
                        reason: "uses a password, which Labterm does not send to clusters".into(),
                    }
                } else {
                    Auth::Unsupported {
                        reason: "the user has no credential Labterm can use".into(),
                    }
                }
            }
        };
        out.push(Candidate {
            context: ctx.name.clone(),
            current: file.current_context.as_deref() == Some(ctx.name.as_str()),
            server: c.server.clone(),
            tls_server_name: c.tls_server_name.clone(),
            ca_pem,
            namespace: ctx.value.namespace.clone().filter(|n| !n.is_empty()),
            auth,
            warnings,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn reads_contexts() {
        let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let cfg = format!(
            r#"
apiVersion: v1
kind: Config
current-context: home
clusters:
- name: k3s
  cluster:
    server: https://192.0.2.10:6443
    certificate-authority-data: {}
- name: eks
  cluster:
    server: https://ABC.gr7.eu-central-1.eks.example.com
    insecure-skip-tls-verify: true
users:
- name: admin
  user:
    token: abc.def
- name: aws
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: aws
      args: [eks, get-token, --cluster-name, prod]
contexts:
- name: home
  context: {{cluster: k3s, user: admin, namespace: app}}
- name: prod
  context: {{cluster: eks, user: aws}}
- name: broken
  context: {{cluster: nowhere, user: admin}}
"#,
            b64(ca)
        );
        let c = parse(&cfg).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c[0].current);
        assert_eq!(c[0].ca_pem.as_deref(), Some(ca));
        assert_eq!(c[0].namespace.as_deref(), Some("app"));
        assert_eq!(
            c[0].auth,
            Auth::Token {
                token: "abc.def".into()
            }
        );
        assert!(
            matches!(&c[1].auth, Auth::Unsupported { reason } if reason.contains("aws eks get-token"))
        );
        assert_eq!(c[1].warnings.len(), 2);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("just: text").is_err());
        assert!(parse("[").is_err());
    }
}
