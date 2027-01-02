//! Kubernetes clusters ([`Cluster`] entities) and their dashboards (docs/DASHBOARDS.md).
//!
//! Lists carry no secret: the editor learns whether a token, key or CA is set, never its value.
//! Reading a cluster only reads ([`labterm_dash`] builds `kubectl get` and API `GET`s only).

use labterm_core::model::{
    CLUSTER_AUTH_CLIENT_CERT, CLUSTER_AUTH_TOKEN, CLUSTER_SOURCE_API, CLUSTER_SOURCE_KUBECTL,
    CLUSTER_TOOL_ALERTMANAGER, CLUSTER_TOOL_GRAFANA, CLUSTER_TOOL_VICTORIALOGS, Cluster,
    ClusterTool, Entity, Group, Host,
};
use labterm_core::store::Store;
use labterm_dash::kubeconfig::{self, Auth, Candidate};
pub use labterm_dash::tools::Tool;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// A cluster as lists show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub source: String,
    pub server: String,
    pub tls_server_name: Option<String>,
    pub auth: String,
    pub has_token: bool,
    pub has_client_cert: bool,
    pub has_ca: bool,
    pub host_id: Option<Uuid>,
    /// Label of [`ClusterCard::host_id`], for "kubectl on …" / "through …".
    pub host_label: Option<String>,
    pub transport_id: Option<Uuid>,
    pub context: Option<String>,
    pub namespaces: Vec<String>,
    pub group_id: Option<Uuid>,
    pub tag_ids: Vec<Uuid>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    pub sort_order: i32,
    /// Alertmanager as `[https://]namespace/service:port[/path]`; empty = found by its usual
    /// Service names, `off` = not used. See [`tool_spec`].
    pub alertmanager: String,
    /// VictoriaLogs, like [`ClusterCard::alertmanager`].
    pub victorialogs: String,
    /// The web link that opens Grafana.
    pub grafana: Option<GrafanaLink>,
}

/// A host's web link that opens Grafana (the in-app browser reaches it like any web link).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrafanaLink {
    /// The web link item that opens Grafana.
    #[serde(default)]
    pub web_link_id: Option<Uuid>,
    /// Before links were items: the host whose web link opens it.
    pub host_id: Option<Uuid>,
    /// `https` or `http`.
    pub scheme: String,
    pub port: u16,
}

/// What the editor sends. Secrets: `None` keeps the stored value, `Some("")` clears it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterForm {
    pub id: Option<Uuid>,
    /// Vault for a new cluster (`None` = the personal vault, else the local one).
    pub vault_id: Option<Uuid>,
    pub label: String,
    pub source: String,
    pub server: String,
    pub tls_server_name: Option<String>,
    pub ca_pem: Option<String>,
    pub auth: String,
    pub token: Option<String>,
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<String>,
    pub host_id: Option<Uuid>,
    pub transport_id: Option<Uuid>,
    pub context: Option<String>,
    pub namespaces: Vec<String>,
    pub group_id: Option<Uuid>,
    pub tag_ids: Vec<Uuid>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    /// Alertmanager as in [`ClusterCard::alertmanager`]; `None` keeps the stored setting.
    pub alertmanager: Option<String>,
    /// VictoriaLogs, like [`ClusterForm::alertmanager`].
    pub victorialogs: Option<String>,
    /// `None` keeps the stored link; a link without a host removes it.
    pub grafana: Option<GrafanaLink>,
}

fn host_label(store: &Store, id: Option<Uuid>) -> Option<String> {
    let h = store.get::<Host>(id?).ok().flatten()?;
    Some(if h.data.label.is_empty() {
        h.data.address
    } else {
        h.data.label
    })
}

/// `group_id` when that group still exists in the cluster's vault. A group deleted elsewhere
/// (an older app, a sync conflict) leaves the cluster at the top level instead of nowhere.
pub(crate) fn live_group(store: &Store, vault_id: Uuid, group_id: Option<Uuid>) -> Option<Uuid> {
    let g = store.get::<Group>(group_id?).ok().flatten()?;
    (g.vault_id == vault_id).then_some(g.id)
}

/// Whether `group_id` is a restricted group (its rows live under the group's own key).
pub(crate) fn group_restricted(store: &Store, group_id: Option<Uuid>) -> Result<bool> {
    let Some(gid) = group_id else {
        return Ok(false);
    };
    Ok(store.row(gid)?.is_some_and(|r| r.collection_id.is_some()))
}

/// Refuse a cluster in a restricted group: its token or key would stay under the vault key,
/// readable by every member, until clusters can move under the group's key.
pub(crate) fn check_group(store: &Store, group_id: Option<Uuid>) -> Result<()> {
    if group_restricted(store, group_id)? {
        return Err(ClientError::invalid(RESTRICTED_GROUP));
    }
    Ok(())
}

/// Why a cluster can't go into a restricted group yet.
pub const RESTRICTED_GROUP: &str =
    "Clusters can't go into a restricted group yet. Pick another group.";

fn card(store: &Store, e: &Entity<Cluster>) -> ClusterCard {
    let d = &e.data;
    let group_id = live_group(store, e.vault_id, d.group_id);
    ClusterCard {
        id: e.id,
        vault_id: e.vault_id,
        label: d.label.clone(),
        source: d.source.clone(),
        server: d.server.clone(),
        tls_server_name: d.tls_server_name.clone(),
        auth: d.auth.clone(),
        has_token: d.token.as_deref().is_some_and(|t| !t.is_empty()),
        has_client_cert: d.client_cert_pem.is_some() && d.client_key_pem.is_some(),
        has_ca: d.ca_pem.as_deref().is_some_and(|c| !c.is_empty()),
        host_id: d.host_id,
        host_label: host_label(store, d.host_id),
        transport_id: d.transport_id,
        context: d.context.clone(),
        namespaces: d.namespaces.clone(),
        group_id,
        tag_ids: d.tag_ids.clone(),
        icon: d.icon.clone(),
        color: d.color.clone(),
        notes: d.notes.clone(),
        sort_order: d.sort_order,
        alertmanager: spec_of(&d.tools, CLUSTER_TOOL_ALERTMANAGER),
        victorialogs: spec_of(&d.tools, CLUSTER_TOOL_VICTORIALOGS),
        grafana: d
            .tools
            .iter()
            .find(|t| t.kind == CLUSTER_TOOL_GRAFANA && !t.off)
            .and_then(|t| {
                if t.web_link_id.is_some() {
                    return Some(GrafanaLink {
                        web_link_id: t.web_link_id,
                        ..GrafanaLink::default()
                    });
                }
                Some(GrafanaLink {
                    web_link_id: None,
                    host_id: Some(t.host_id?),
                    scheme: if t.link_scheme.is_empty() {
                        "https".into()
                    } else {
                        t.link_scheme.clone()
                    },
                    port: t.link_port?,
                })
            }),
    }
}

fn spec_of(tools: &[ClusterTool], kind: &str) -> String {
    match tools.iter().find(|t| t.kind == kind) {
        Some(t) if t.off => "off".into(),
        Some(t) if !t.service.is_empty() => tool_of(t).spec(),
        _ => String::new(),
    }
}

/// Reads a tool setting: empty = look for it by name (`None`), `off`, or
/// `[http(s)://]namespace/service:port[/path]` (see [`labterm_dash::tools::parse_spec`]).
pub fn parse_tool_spec(kind: &str, spec: &str) -> Result<Option<ClusterTool>> {
    use labterm_dash::tools::Spec;
    Ok(
        match labterm_dash::tools::parse_spec(kind, spec)
            .map_err(|e| ClientError::invalid(e.to_string()))?
        {
            Spec::Find => None,
            Spec::Off => Some(ClusterTool {
                kind: kind.into(),
                off: true,
                ..Default::default()
            }),
            Spec::Service(t) => Some(ClusterTool {
                kind: t.kind,
                namespace: t.namespace,
                service: t.service,
                port: t.port,
                scheme: t.scheme,
                path: t.path,
                ..Default::default()
            }),
        },
    )
}

/// Clusters in the unlocked vaults (or one vault), by label.
pub fn list(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<ClusterCard>> {
    let mut all = Vec::new();
    match vault_id {
        Some(v) => all.extend(store.list::<Cluster>(Some(v))?),
        None => {
            for v in store.vaults()? {
                if v.unlocked {
                    all.extend(store.list::<Cluster>(Some(v.id))?);
                }
            }
        }
    }
    all.sort_by(|a, b| {
        a.data.sort_order.cmp(&b.data.sort_order).then_with(|| {
            a.data
                .label
                .to_lowercase()
                .cmp(&b.data.label.to_lowercase())
        })
    });
    Ok(all.iter().map(|e| card(store, e)).collect())
}

pub fn get(store: &Store, id: Uuid) -> Result<ClusterCard> {
    Ok(card(store, &store.require::<Cluster>(id)?))
}

fn home_vault(store: &Store) -> Result<Uuid> {
    match store.personal_vault()? {
        Some(p) if p.unlocked => Ok(p.id),
        _ => Ok(store.local_vault()?.id),
    }
}

fn opt(s: &Option<String>) -> Option<String> {
    s.as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// A CA bundle the app can pin: at least one PEM certificate.
fn check_ca(pem: &str) -> Result<()> {
    let found = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .filter_map(|p| p.ok())
        .filter(|p| p.label == "CERTIFICATE")
        .count();
    if found == 0 {
        return Err(ClientError::invalid(
            "The CA must be one or more PEM certificates (-----BEGIN CERTIFICATE-----).",
        ));
    }
    Ok(())
}

/// Apply a form to stored data and check the result.
fn apply(d: &mut Cluster, f: &ClusterForm) -> Result<()> {
    let label = f.label.trim();
    if !label.is_empty() {
        d.label = label.to_owned();
    }
    d.source = match f.source.trim() {
        "" | CLUSTER_SOURCE_KUBECTL => CLUSTER_SOURCE_KUBECTL.into(),
        CLUSTER_SOURCE_API => CLUSTER_SOURCE_API.into(),
        other => return Err(ClientError::invalid(format!("unknown source: {other}"))),
    };
    d.server = f.server.trim().to_owned();
    d.tls_server_name = opt(&f.tls_server_name);
    if let Some(ca) = &f.ca_pem {
        d.ca_pem = opt(&Some(ca.clone()));
    }
    d.auth = match f.auth.trim() {
        "" | "none" => String::new(),
        CLUSTER_AUTH_TOKEN => CLUSTER_AUTH_TOKEN.into(),
        CLUSTER_AUTH_CLIENT_CERT => CLUSTER_AUTH_CLIENT_CERT.into(),
        other => return Err(ClientError::invalid(format!("unknown sign-in: {other}"))),
    };
    if let Some(t) = &f.token {
        d.token = opt(&Some(t.clone()));
    }
    if let Some(c) = &f.client_cert_pem {
        d.client_cert_pem = opt(&Some(c.clone()));
    }
    if let Some(k) = &f.client_key_pem {
        d.client_key_pem = opt(&Some(k.clone()));
    }
    d.host_id = f.host_id;
    d.transport_id = f.transport_id;
    d.context = opt(&f.context);
    d.namespaces = f
        .namespaces
        .iter()
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .collect();
    d.namespaces.dedup();
    d.group_id = f.group_id;
    d.tag_ids = f.tag_ids.clone();
    d.icon = opt(&f.icon);
    d.color = opt(&f.color);
    d.notes = f.notes.clone();
    for (kind, spec) in [
        (CLUSTER_TOOL_ALERTMANAGER, &f.alertmanager),
        (CLUSTER_TOOL_VICTORIALOGS, &f.victorialogs),
    ] {
        if let Some(spec) = spec {
            let t = parse_tool_spec(kind, spec)?;
            d.tools.retain(|x| x.kind != kind);
            d.tools.extend(t);
        }
    }
    if let Some(g) = &f.grafana {
        d.tools.retain(|x| x.kind != CLUSTER_TOOL_GRAFANA);
        if let Some(id) = g.web_link_id {
            d.tools.push(ClusterTool {
                kind: CLUSTER_TOOL_GRAFANA.into(),
                web_link_id: Some(id),
                ..Default::default()
            });
        } else if let Some(host_id) = g.host_id {
            d.tools.push(ClusterTool {
                kind: CLUSTER_TOOL_GRAFANA.into(),
                host_id: Some(host_id),
                link_scheme: g.scheme.clone(),
                link_port: Some(g.port),
                ..Default::default()
            });
        }
    }
    validate(d)
}

/// The Service a tool entry names, as [`labterm_dash::tools`] reads it.
pub fn tool_of(t: &ClusterTool) -> Tool {
    Tool {
        kind: t.kind.clone(),
        namespace: t.namespace.clone(),
        service: t.service.clone(),
        port: t.port.clone(),
        scheme: t.scheme.clone(),
        path: t.path.clone(),
    }
}

/// The tools a cluster names, and the kinds it leaves to be looked for by name.
pub fn configured_tools(c: &Cluster) -> (Vec<Tool>, Vec<&'static str>) {
    let mut have = Vec::new();
    let mut look = Vec::new();
    for kind in [CLUSTER_TOOL_ALERTMANAGER, CLUSTER_TOOL_VICTORIALOGS] {
        match c.tools.iter().find(|t| t.kind == kind) {
            Some(t) if t.off => {}
            Some(t) if !t.service.is_empty() => have.push(tool_of(t)),
            _ => look.push(kind),
        }
    }
    (have, look)
}

fn validate_tools(tools: &[ClusterTool]) -> Result<()> {
    let mut seen = Vec::new();
    for t in tools {
        if seen.contains(&t.kind.as_str()) {
            return Err(ClientError::invalid(format!("{} is set twice.", t.kind)));
        }
        seen.push(t.kind.as_str());
        match t.kind.as_str() {
            CLUSTER_TOOL_ALERTMANAGER | CLUSTER_TOOL_VICTORIALOGS => {
                if !t.off && !t.service.is_empty() {
                    tool_of(t)
                        .validate()
                        .map_err(|e| ClientError::invalid(e.to_string()))?;
                }
            }
            CLUSTER_TOOL_GRAFANA => {
                if !t.off && (t.host_id.is_none() || t.link_port.is_none()) {
                    return Err(ClientError::invalid(
                        "Pick the host and web link that open Grafana.",
                    ));
                }
            }
            k => return Err(ClientError::invalid(format!("Unknown cluster tool: {k}"))),
        }
    }
    Ok(())
}

fn validate(d: &Cluster) -> Result<()> {
    if d.label.is_empty() {
        return Err(ClientError::invalid("Give the cluster a name."));
    }
    validate_tools(&d.tools)?;
    for ns in &d.namespaces {
        if !labterm_dash::kubectl::valid_namespace(ns) {
            return Err(ClientError::invalid(format!("Not a namespace name: {ns}")));
        }
    }
    if d.source == CLUSTER_SOURCE_KUBECTL {
        if d.host_id.is_none() {
            return Err(ClientError::invalid("Pick the SSH host that runs kubectl."));
        }
        if let Some(c) = &d.context
            && !labterm_dash::kubectl::valid_context(c)
        {
            return Err(ClientError::invalid(format!(
                "Not a usable context name: {c}"
            )));
        }
        return Ok(());
    }
    labterm_dash::api::server(&d.server).map_err(|e| ClientError::invalid(e.to_string()))?;
    if let Some(ca) = &d.ca_pem {
        check_ca(ca)?;
    }
    match d.auth.as_str() {
        CLUSTER_AUTH_TOKEN if d.token.is_none() => Err(ClientError::invalid("Enter the token.")),
        CLUSTER_AUTH_TOKEN
            if d.token.as_deref().is_some_and(|t| {
                t.len() > 16 * 1024 || t.chars().any(|c| c.is_control() || c == ' ')
            }) =>
        {
            Err(ClientError::invalid("That doesn't look like a token."))
        }
        CLUSTER_AUTH_CLIENT_CERT if d.client_cert_pem.is_none() || d.client_key_pem.is_none() => {
            Err(ClientError::invalid(
                "Enter the client certificate and its key.",
            ))
        }
        _ => Ok(()),
    }
}

/// Add or edit a cluster.
pub fn save(store: &Store, form: &ClusterForm) -> Result<ClusterCard> {
    check_group(store, form.group_id)?;
    let id = match form.id {
        Some(id) => {
            let existing = store.require::<Cluster>(id)?;
            let mut d = existing.data.clone();
            apply(&mut d, form)?;
            store.update(id, &d)?;
            id
        }
        None => {
            let mut d = Cluster::default();
            apply(&mut d, form)?;
            let vault = match form.vault_id {
                Some(v) => v,
                None => home_vault(store)?,
            };
            store.insert(vault, &d)?
        }
    };
    get(store, id)
}

pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    store.require::<Cluster>(id)?;
    store.delete(id)?;
    Ok(())
}

/// The contexts of a kubeconfig, for the import dialog.
pub fn import_parse(text: &str) -> Result<Vec<Candidate>> {
    if text.len() > 4 * 1024 * 1024 {
        return Err(ClientError::invalid(
            "That file is too large for a kubeconfig.",
        ));
    }
    kubeconfig::parse(text).map_err(|e| ClientError::invalid(e.to_string()))
}

/// Save the picked contexts as clusters read from the API. Contexts whose sign-in Labterm can't
/// do yet are saved without one, with the reason in their notes.
pub fn import(
    store: &Store,
    vault_id: Option<Uuid>,
    group_id: Option<Uuid>,
    picked: &[Candidate],
) -> Result<Vec<ClusterCard>> {
    let vault = match vault_id {
        Some(v) => v,
        None => home_vault(store)?,
    };
    check_group(store, group_id)?;
    let mut out = Vec::new();
    for c in picked {
        let mut d = Cluster {
            label: c.context.clone(),
            source: CLUSTER_SOURCE_API.into(),
            server: c.server.clone(),
            tls_server_name: c.tls_server_name.clone(),
            ca_pem: c.ca_pem.clone(),
            namespaces: c.namespace.iter().cloned().collect(),
            group_id,
            ..Cluster::default()
        };
        let mut notes: Vec<String> = c.warnings.clone();
        match &c.auth {
            Auth::Token { token } => {
                d.auth = CLUSTER_AUTH_TOKEN.into();
                d.token = Some(token.clone());
            }
            Auth::ClientCert { cert_pem, key_pem } => {
                d.auth = CLUSTER_AUTH_CLIENT_CERT.into();
                d.client_cert_pem = Some(cert_pem.clone());
                d.client_key_pem = Some(key_pem.clone());
            }
            Auth::Unsupported { reason } => notes.push(format!("Sign-in: {reason}")),
        }
        d.notes = notes.join("\n");
        validate(&d)?;
        let id = store.insert(vault, &d)?;
        out.push(get(store, id)?);
    }
    Ok(out)
}

#[cfg(feature = "dashboards")]
pub use labterm_dash::resources::Kind;
#[cfg(feature = "dashboards")]
pub use read::{
    FoundTools, ResourceList, alerts_api, alerts_kubectl, api_target, find_kind, kinds_api,
    kinds_kubectl, list_api, list_kubectl, logs_api, logs_kubectl, object_api, object_kubectl,
    policies_api, policies_kubectl, policy_inputs_api, policy_inputs_kubectl, read_api,
    read_kubectl, tools_api, tools_kubectl,
};

#[cfg(feature = "dashboards")]
mod read {
    use std::sync::Arc;
    use std::time::Duration;

    use labterm_core::model::{CLUSTER_AUTH_CLIENT_CERT, CLUSTER_AUTH_TOKEN, Cluster};
    use labterm_core::ssh::SshClient;
    use labterm_core::transport::{BoxStream, TransportDial};
    use labterm_dash::kube::{Snapshot, render};
    use labterm_dash::resources::{self, Kind};
    use labterm_dash::tools::{self, Tool};
    use labterm_dash::{Dashboard, api, http, kubectl, policies};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::client::TlsStream;
    use tokio_rustls::rustls::{self, RootCertStore, pki_types};

    use crate::error::{ClientError, Result};

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn dash(e: labterm_dash::Error) -> ClientError {
        ClientError::invalid(e.to_string())
    }

    /// Run the read-only kubectl script on `client` (connected to the cluster's host).
    pub async fn read_kubectl(client: &SshClient, c: &Cluster, source: &str) -> Result<Dashboard> {
        let cmd = kubectl::script(c.context.as_deref(), &c.namespaces).map_err(dash)?;
        let out = client
            .exec_limited(&cmd, kubectl::MAX_OUTPUT, Duration::from_secs(60))
            .await?;
        if out.timed_out {
            return Err(ClientError::invalid(
                "kubectl did not answer within 60 seconds",
            ));
        }
        if out.truncated {
            return Err(ClientError::invalid(
                "the cluster is too large to read at once; limit it to some namespaces",
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let snap = kubectl::parse(&text).map_err(dash)?;
        Ok(render(&snap, source, now()))
    }

    /// Host and port to dial for the cluster's API server.
    pub fn api_target(c: &Cluster) -> Result<(String, u16)> {
        let s = api::server(&c.server).map_err(dash)?;
        Ok((s.host, s.port))
    }

    fn tls_config(c: &Cluster) -> Result<rustls::ClientConfig> {
        let ca = c.ca_pem.as_deref().ok_or_else(|| {
            ClientError::invalid(
                "Pin the cluster's CA first (import a kubeconfig, paste it or read it over SSH).",
            )
        })?;
        let mut roots = RootCertStore::empty();
        for p in x509_parser::pem::Pem::iter_from_buffer(ca.as_bytes()).flatten() {
            if p.label == "CERTIFICATE" {
                roots
                    .add(pki_types::CertificateDer::from(p.contents))
                    .map_err(|e| {
                        ClientError::invalid(format!("the pinned CA is not usable: {e}"))
                    })?;
            }
        }
        if roots.is_empty() {
            return Err(ClientError::invalid("the pinned CA holds no certificate"));
        }
        let provider = Arc::new(super::ring_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ClientError::invalid(e.to_string()))?
            .with_root_certificates(roots);
        if c.auth == CLUSTER_AUTH_CLIENT_CERT {
            let (Some(cert), Some(key)) = (&c.client_cert_pem, &c.client_key_pem) else {
                return Err(ClientError::invalid(
                    "the client certificate or key is missing",
                ));
            };
            let chain: Vec<pki_types::CertificateDer<'static>> =
                x509_parser::pem::Pem::iter_from_buffer(cert.as_bytes())
                    .flatten()
                    .filter(|p| p.label == "CERTIFICATE")
                    .map(|p| pki_types::CertificateDer::from(p.contents))
                    .collect();
            let key = x509_parser::pem::Pem::iter_from_buffer(key.as_bytes())
                .flatten()
                .find_map(|p| match p.label.as_str() {
                    "PRIVATE KEY" => Some(pki_types::PrivateKeyDer::Pkcs8(p.contents.into())),
                    "EC PRIVATE KEY" => Some(pki_types::PrivateKeyDer::Sec1(p.contents.into())),
                    "RSA PRIVATE KEY" => Some(pki_types::PrivateKeyDer::Pkcs1(p.contents.into())),
                    _ => None,
                })
                .ok_or_else(|| ClientError::invalid("the client key is not a PEM private key"))?;
            builder.with_client_auth_cert(chain, key).map_err(|e| {
                ClientError::invalid(format!("the client certificate is not usable: {e}"))
            })
        } else {
            Ok(builder.with_no_client_auth())
        }
    }

    async fn connect(
        dial: &dyn TransportDial,
        cfg: &Arc<rustls::ClientConfig>,
        c: &Cluster,
        s: &api::Server,
    ) -> Result<TlsStream<BoxStream>> {
        let name = c.tls_server_name.clone().unwrap_or_else(|| s.host.clone());
        let server_name = pki_types::ServerName::try_from(name)
            .map_err(|_| ClientError::invalid("the API server name is not valid"))?;
        let tcp = tokio::time::timeout(Duration::from_secs(20), dial.dial(&s.host, s.port))
            .await
            .map_err(|_| {
                ClientError::invalid("the API server did not answer within 20 seconds")
            })??;
        let tls = tokio_rustls::TlsConnector::from(cfg.clone());
        tokio::time::timeout(Duration::from_secs(20), tls.connect(server_name, tcp))
            .await
            .map_err(|_| ClientError::invalid("the TLS handshake timed out"))?
            .map_err(|e| {
                ClientError::invalid(format!(
                    "the API server's certificate did not match the pinned CA, or TLS failed: {e}"
                ))
            })
    }

    async fn exchange(
        conn: &mut TlsStream<BoxStream>,
        buf: &mut Vec<u8>,
        req: &[u8],
    ) -> Result<http::Response> {
        conn.write_all(req).await?;
        conn.flush().await?;
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            if let Some((resp, used)) = http::parse(buf, false).map_err(dash)? {
                buf.drain(..used);
                return Ok(resp);
            }
            let n = tokio::time::timeout(Duration::from_secs(60), conn.read(&mut chunk))
                .await
                .map_err(|_| ClientError::invalid("the API server stopped answering"))??;
            if n == 0 {
                return match http::parse(buf, true).map_err(dash)? {
                    Some((resp, _)) => {
                        buf.clear();
                        Ok(resp)
                    }
                    None => Err(ClientError::invalid("the API server closed the connection")),
                };
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// One API server, one kept-alive TLS connection. No credential is sent before the
    /// server's certificate chained to the pinned CA (the TLS handshake checks it first).
    struct Api<'a> {
        dial: &'a dyn TransportDial,
        c: &'a Cluster,
        s: api::Server,
        cfg: Arc<rustls::ClientConfig>,
        bearer: Option<String>,
        conn: Option<TlsStream<BoxStream>>,
        buf: Vec<u8>,
    }

    impl<'a> Api<'a> {
        fn new(dial: &'a dyn TransportDial, c: &'a Cluster) -> Result<Self> {
            Ok(Self {
                dial,
                c,
                s: api::server(&c.server).map_err(dash)?,
                cfg: Arc::new(tls_config(c)?),
                bearer: (c.auth == CLUSTER_AUTH_TOKEN)
                    .then(|| c.token.clone())
                    .flatten(),
                conn: None,
                buf: Vec::new(),
            })
        }

        fn prefix(&self) -> &str {
            &self.s.prefix
        }

        async fn get(&mut self, path: &str, accept: &str) -> Result<http::Response> {
            let req = http::get_accept(&self.s.authority, path, self.bearer.as_deref(), accept);
            if self.conn.is_none() {
                self.conn = Some(connect(self.dial, &self.cfg, self.c, &self.s).await?);
                self.buf.clear();
            }
            let stream = self.conn.as_mut().expect("connected above");
            let resp = match exchange(stream, &mut self.buf, &req).await {
                Ok(r) => r,
                Err(_) => {
                    // A kept-alive connection the server dropped: one fresh try.
                    let mut fresh = connect(self.dial, &self.cfg, self.c, &self.s).await?;
                    self.buf.clear();
                    let resp = exchange(&mut fresh, &mut self.buf, &req).await?;
                    self.conn = Some(fresh);
                    resp
                }
            };
            if resp.close {
                self.conn = None;
            }
            Ok(resp)
        }

        /// `get` that fails on anything but 200.
        async fn get_ok(&mut self, path: &str, accept: &str) -> Result<Vec<u8>> {
            let r = self.get(path, accept).await?;
            if r.status == 200 {
                Ok(r.body)
            } else {
                Err(dash(resources::api_error(r.status, &r.body)))
            }
        }
    }

    /// Read the cluster from its API server through `dial`.
    pub async fn read_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        source: &str,
    ) -> Result<Dashboard> {
        let mut a = Api::new(dial, c)?;
        let mut snap = Snapshot::default();
        for r in api::requests(a.prefix(), &c.namespaces).map_err(dash)? {
            let resp = a.get(&r.path, "application/json").await?;
            api::add(&mut snap, r.section, resp.status, &resp.body).map_err(dash)?;
        }
        snap.check().map_err(dash)?;
        Ok(render(&snap, source, now()))
    }

    /// A list of one kind, and what the user should know about it (cut short, say).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct ResourceList {
        pub table: labterm_dash::Table,
        pub notes: Vec<String>,
    }

    fn kind_of(kinds: &[Kind], id: &str) -> Result<Kind> {
        kinds
            .iter()
            .find(|k| k.id() == id)
            .cloned()
            .ok_or_else(|| ClientError::invalid(format!("the cluster has no kind {id}")))
    }

    /// Every listable kind, from the API's discovery. Groups that fail (an aggregated API
    /// that is down) are left out.
    pub async fn kinds_api(dial: &dyn TransportDial, c: &Cluster) -> Result<Vec<Kind>> {
        let mut a = Api::new(dial, c)?;
        let prefix = a.prefix().to_owned();
        let core = a
            .get_ok(&format!("{prefix}/api/v1"), "application/json")
            .await?;
        let mut kinds = resources::api_resource_list(&core).map_err(dash)?;
        let groups = a
            .get_ok(&format!("{prefix}/apis"), "application/json")
            .await?;
        for gv in resources::api_group_versions(&groups).map_err(dash)? {
            if let Ok(body) = a
                .get_ok(&format!("{prefix}/apis/{gv}"), "application/json")
                .await
                && let Ok(k) = resources::api_resource_list(&body)
            {
                kinds.extend(k);
            }
        }
        Ok(resources::tidy(kinds))
    }

    /// One kind as a table, in the cluster's namespaces (all when it names none).
    pub async fn list_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        kind: &Kind,
    ) -> Result<ResourceList> {
        let mut a = Api::new(dial, c)?;
        let prefix = a.prefix().to_owned();
        let scopes: Vec<Option<&str>> = if kind.namespaced && !c.namespaces.is_empty() {
            c.namespaces.iter().map(|n| Some(n.as_str())).collect()
        } else {
            vec![None]
        };
        let mut bodies = Vec::new();
        for ns in scopes {
            let path = kind.list_path(&prefix, ns).map_err(dash)?;
            bodies.push(a.get_ok(&path, resources::TABLE_ACCEPT).await?);
        }
        let (table, notes) = resources::api_table(kind, &bodies, kind.namespaced).map_err(dash)?;
        Ok(ResourceList { table, notes })
    }

    /// One object as YAML; a Secret's values only when `reveal`.
    pub async fn object_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        kind: &Kind,
        ns: Option<&str>,
        name: &str,
        reveal: bool,
    ) -> Result<String> {
        let mut a = Api::new(dial, c)?;
        let path = kind.object_path(a.prefix(), ns, name).map_err(dash)?;
        let body = a.get_ok(&path, "application/json").await?;
        resources::object_yaml(&body, reveal).map_err(dash)
    }

    async fn run_kubectl(client: &SshClient, cmd: &str) -> Result<String> {
        let out = client
            .exec_limited(cmd, kubectl::MAX_OUTPUT, Duration::from_secs(60))
            .await?;
        if out.timed_out {
            return Err(ClientError::invalid(
                "kubectl did not answer within 60 seconds",
            ));
        }
        if out.truncated {
            return Err(ClientError::invalid(
                "the answer is too large to read at once; limit the cluster to some namespaces",
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Every listable kind, from `kubectl api-resources` on the cluster's host.
    pub async fn kinds_kubectl(client: &SshClient, c: &Cluster) -> Result<Vec<Kind>> {
        let cmd = resources::kubectl_kinds_script(c.context.as_deref()).map_err(dash)?;
        resources::kubectl_kinds(&run_kubectl(client, &cmd).await?).map_err(dash)
    }

    /// One kind as `kubectl get -o wide` shows it.
    pub async fn list_kubectl(
        client: &SshClient,
        c: &Cluster,
        kind: &Kind,
    ) -> Result<ResourceList> {
        let cmd = resources::kubectl_list_script(c.context.as_deref(), kind, &c.namespaces)
            .map_err(dash)?;
        let table =
            resources::kubectl_table(kind, &run_kubectl(client, &cmd).await?).map_err(dash)?;
        Ok(ResourceList {
            table,
            notes: Vec::new(),
        })
    }

    /// One object as YAML; a Secret's values only when `reveal`.
    pub async fn object_kubectl(
        client: &SshClient,
        c: &Cluster,
        kind: &Kind,
        ns: Option<&str>,
        name: &str,
        reveal: bool,
    ) -> Result<String> {
        let cmd =
            resources::kubectl_object_script(c.context.as_deref(), kind, ns, name).map_err(dash)?;
        resources::kubectl_object(&run_kubectl(client, &cmd).await?, reveal).map_err(dash)
    }

    /// Alertmanager and VictoriaLogs as the cluster has them: the ones it names, plus the ones
    /// found by their usual Service names. `notes` says why looking failed.
    #[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct FoundTools {
        pub tools: Vec<Tool>,
        pub notes: Vec<String>,
    }

    fn merge_found(
        mut have: Vec<Tool>,
        look: &[&str],
        found: std::result::Result<Vec<Tool>, String>,
    ) -> FoundTools {
        let mut notes = Vec::new();
        match found {
            Ok(f) => have.extend(f.into_iter().filter(|t| look.contains(&t.kind.as_str()))),
            Err(e) => notes.push(format!(
                "Could not look for Alertmanager and VictoriaLogs: {e}"
            )),
        }
        have.sort_by(|a, b| a.kind.cmp(&b.kind));
        FoundTools { tools: have, notes }
    }

    /// [`FoundTools`] through the API (`/api/v1/services` when something is left to find).
    pub async fn tools_api(dial: &dyn TransportDial, c: &Cluster) -> Result<FoundTools> {
        let (have, look) = super::configured_tools(c);
        if look.is_empty() {
            return Ok(merge_found(have, &look, Ok(Vec::new())));
        }
        let mut a = Api::new(dial, c)?;
        let path = format!("{}/api/v1/services", a.prefix());
        let found = match a.get_ok(&path, "application/json").await {
            Ok(body) => tools::find(&body).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        Ok(merge_found(have, &look, found))
    }

    /// [`FoundTools`] with kubectl on the cluster's host.
    pub async fn tools_kubectl(client: &SshClient, c: &Cluster) -> Result<FoundTools> {
        let (have, look) = super::configured_tools(c);
        if look.is_empty() {
            return Ok(merge_found(have, &look, Ok(Vec::new())));
        }
        let cmd = tools::kubectl_services_script(c.context.as_deref()).map_err(dash)?;
        let found = match run_kubectl(client, &cmd).await {
            Ok(out) => tools::kubectl_raw(&out)
                .and_then(|b| tools::find(b.as_bytes()))
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        Ok(merge_found(have, &look, found))
    }

    async fn proxy_get(
        dial: &dyn TransportDial,
        c: &Cluster,
        tool: &Tool,
        sub: &str,
    ) -> Result<Vec<u8>> {
        let mut a = Api::new(dial, c)?;
        let path = tool.proxy_path(a.prefix(), sub).map_err(dash)?;
        let r = a.get(&path, "application/json").await?;
        if r.status == 200 {
            Ok(r.body)
        } else {
            Err(dash(tools::proxy_error(r.status, &r.body)))
        }
    }

    async fn proxy_kubectl(
        client: &SshClient,
        c: &Cluster,
        tool: &Tool,
        sub: &str,
    ) -> Result<String> {
        let path = tool.proxy_path("", sub).map_err(dash)?;
        let cmd = tools::kubectl_raw_script(c.context.as_deref(), &path).map_err(dash)?;
        let out = run_kubectl(client, &cmd).await?;
        Ok(tools::kubectl_raw(&out).map_err(dash)?.to_owned())
    }

    /// Alertmanager's alerts through the API server's service proxy.
    pub async fn alerts_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        tool: &Tool,
        source: &str,
    ) -> Result<Dashboard> {
        let body = proxy_get(dial, c, tool, tools::ALERTS_PATH).await?;
        tools::alerts(&body, source, now()).map_err(dash)
    }

    /// Alertmanager's alerts with `kubectl get --raw` on the cluster's host.
    pub async fn alerts_kubectl(
        client: &SshClient,
        c: &Cluster,
        tool: &Tool,
        source: &str,
    ) -> Result<Dashboard> {
        let body = proxy_kubectl(client, c, tool, tools::ALERTS_PATH).await?;
        tools::alerts(body.as_bytes(), source, now()).map_err(dash)
    }

    /// A LogsQL query on VictoriaLogs through the API server's service proxy.
    pub async fn logs_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        tool: &Tool,
        query: &str,
        range: &str,
        source: &str,
    ) -> Result<Dashboard> {
        let sub = tools::logs_path(query, range).map_err(dash)?;
        let body = proxy_get(dial, c, tool, &sub).await?;
        tools::logs(&body, source).map_err(dash)
    }

    /// A LogsQL query on VictoriaLogs with `kubectl get --raw` on the cluster's host.
    pub async fn logs_kubectl(
        client: &SshClient,
        c: &Cluster,
        tool: &Tool,
        query: &str,
        range: &str,
        source: &str,
    ) -> Result<Dashboard> {
        let sub = tools::logs_path(query, range).map_err(dash)?;
        let body = proxy_kubectl(client, c, tool, &sub).await?;
        tools::logs(body.as_bytes(), source).map_err(dash)
    }

    /// Network policies, pods, namespaces and Kyverno, read through the API. Render with
    /// [`policies::render`]; [`labterm_dash::reach::explore`] answers "what can this reach"
    /// from the same read.
    pub async fn policy_inputs_api(
        dial: &dyn TransportDial,
        c: &Cluster,
    ) -> Result<policies::Inputs> {
        let mut a = Api::new(dial, c)?;
        let mut inputs = policies::Inputs::default();
        for r in policies::requests(a.prefix(), &c.namespaces).map_err(dash)? {
            let resp = a.get(&r.path, "application/json").await?;
            inputs.add(r.part, resp.status, &resp.body).map_err(dash)?;
        }
        Ok(inputs)
    }

    /// Like [`policy_inputs_api`], read with kubectl on the cluster's host.
    pub async fn policy_inputs_kubectl(
        client: &SshClient,
        c: &Cluster,
    ) -> Result<policies::Inputs> {
        let cmd = policies::kubectl_script(c.context.as_deref(), &c.namespaces).map_err(dash)?;
        policies::kubectl_parse(&run_kubectl(client, &cmd).await?).map_err(dash)
    }

    /// Network policies and Kyverno, read through the API.
    pub async fn policies_api(
        dial: &dyn TransportDial,
        c: &Cluster,
        source: &str,
    ) -> Result<Dashboard> {
        Ok(policies::render(&policy_inputs_api(dial, c).await?, source))
    }

    /// Network policies and Kyverno, read with kubectl on the cluster's host.
    pub async fn policies_kubectl(
        client: &SshClient,
        c: &Cluster,
        source: &str,
    ) -> Result<Dashboard> {
        Ok(policies::render(
            &policy_inputs_kubectl(client, c).await?,
            source,
        ))
    }

    /// The kind with this id among `kinds` (from [`kinds_api`] / [`kinds_kubectl`]).
    pub fn find_kind(kinds: &[Kind], id: &str) -> Result<Kind> {
        kind_of(kinds, id)
    }
}

// rustls 0.23.48 deprecates the ring provider because ring has no post-quantum key
// exchange. The workspace keeps ring on purpose (no C toolchain for Android and wasm),
// so the allow lives in one place per file until we move to a PQ-capable provider.
#[cfg(feature = "dashboards")]
#[allow(deprecated)]
fn ring_provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).unwrap()
    }

    #[test]
    fn kubectl_cluster_needs_a_host() {
        let s = store();
        let f = ClusterForm {
            label: "home".into(),
            source: "kubectl".into(),
            ..Default::default()
        };
        assert!(save(&s, &f).is_err());
        let host = s
            .insert(
                s.local_vault().unwrap().id,
                &Host {
                    label: "k3s-1".into(),
                    address: "192.0.2.10".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let c = save(
            &s,
            &ClusterForm {
                host_id: Some(host),
                namespaces: vec!["app".into(), " ".into()],
                ..f
            },
        )
        .unwrap();
        assert_eq!(c.host_label.as_deref(), Some("k3s-1"));
        assert_eq!(c.namespaces, vec!["app".to_owned()]);
        assert_eq!(list(&s, None).unwrap().len(), 1);
        delete(&s, c.id).unwrap();
        assert!(list(&s, None).unwrap().is_empty());
    }

    #[test]
    fn tool_settings_round_trip() {
        let s = store();
        let host = s
            .insert(
                s.local_vault().unwrap().id,
                &Host {
                    label: "k3s-1".into(),
                    address: "192.0.2.10".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let f = ClusterForm {
            label: "home".into(),
            source: "kubectl".into(),
            host_id: Some(host),
            alertmanager: Some("https://monitoring/kps-alertmanager:http-web/am/".into()),
            victorialogs: Some("off".into()),
            grafana: Some(GrafanaLink {
                web_link_id: None,
                host_id: Some(host),
                scheme: "https".into(),
                port: 3000,
            }),
            ..Default::default()
        };
        let c = save(&s, &f).unwrap();
        assert_eq!(
            c.alertmanager,
            "https://monitoring/kps-alertmanager:http-web/am"
        );
        assert_eq!(c.victorialogs, "off");
        assert_eq!(c.grafana.as_ref().unwrap().port, 3000);
        let stored = s.require::<Cluster>(c.id).unwrap().data;
        let (have, look) = configured_tools(&stored);
        assert_eq!(have.len(), 1);
        assert!(look.is_empty());
        // `None` keeps; an empty setting goes back to looking by name; no host drops Grafana.
        let c = save(
            &s,
            &ClusterForm {
                id: Some(c.id),
                alertmanager: None,
                victorialogs: Some(String::new()),
                grafana: Some(GrafanaLink::default()),
                ..f.clone()
            },
        )
        .unwrap();
        assert_eq!(
            c.alertmanager,
            "https://monitoring/kps-alertmanager:http-web/am"
        );
        assert_eq!(c.victorialogs, "");
        assert!(c.grafana.is_none());
        for bad in [
            "monitoring",
            "monitoring/am",
            "Mon/am:9093",
            "m/am:9093/../x",
            "m/am:a b",
        ] {
            assert!(parse_tool_spec("alertmanager", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn api_cluster_keeps_secrets_out_of_cards() {
        let s = store();
        let f = ClusterForm {
            label: "prod".into(),
            source: "api".into(),
            server: "https://k8s.example.com:6443".into(),
            auth: "token".into(),
            token: Some("abc.def".into()),
            ..Default::default()
        };
        let c = save(&s, &f).unwrap();
        assert!(c.has_token && !c.has_ca);
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("abc.def"));
        // Editing without a token keeps it.
        let c2 = save(
            &s,
            &ClusterForm {
                id: Some(c.id),
                token: None,
                label: "prod-2".into(),
                ..f.clone()
            },
        )
        .unwrap();
        assert!(c2.has_token);
        assert_eq!(
            s.require::<Cluster>(c.id).unwrap().data.token.as_deref(),
            Some("abc.def")
        );
        assert!(
            save(
                &s,
                &ClusterForm {
                    server: "http://k8s.example.com".into(),
                    ..f.clone()
                }
            )
            .is_err()
        );
        assert!(
            save(
                &s,
                &ClusterForm {
                    ca_pem: Some("not a cert".into()),
                    ..f
                }
            )
            .is_err()
        );
    }

    #[test]
    fn import_saves_contexts() {
        let s = store();
        let picked = vec![Candidate {
            context: "aws".into(),
            current: false,
            server: "https://abc.eks.example.com".into(),
            tls_server_name: None,
            ca_pem: None,
            namespace: Some("app".into()),
            auth: Auth::Unsupported {
                reason: "signs in with a program".into(),
            },
            warnings: vec![],
        }];
        let got = import(&s, None, None, &picked).unwrap();
        assert_eq!(got[0].source, "api");
        assert_eq!(got[0].auth, "");
        assert!(got[0].notes.contains("signs in with a program"));
    }
}
