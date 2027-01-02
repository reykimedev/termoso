//! Kubernetes clusters and their read-only dashboards on Android and iOS
//! (docs/DASHBOARDS.md). The same readers as desktop
//! (`labterm_client::clusters`); the app only draws the [`DashboardItem`].
//!
//! Lists never carry a secret: the editor learns whether a token, key or CA
//! is set, never its value. Kubeconfig import re-reads the file here, so its
//! credentials never pass through the app's UI code.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use labterm_client::clusters::{self, ClusterCard, ClusterForm, FoundTools, Kind, Tool};
use labterm_client::webproxy::{DirectDial, SshDial};
use labterm_core::model::{CLUSTER_SOURCE_API, Cluster, ResolvedHost};
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;
use labterm_dash::model::{Dashboard, State, Table};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::error::{MobileError, Result};
use crate::settings::MobileSettings;

/// A cluster as lists and the editor show it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClusterItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    /// `kubectl` (on an SSH host) or `api`.
    pub source: String,
    pub server: String,
    pub tls_server_name: Option<String>,
    /// `token` or `client_cert`; empty when none is set.
    pub auth: String,
    pub has_token: bool,
    pub has_client_cert: bool,
    pub has_ca: bool,
    /// The SSH host that runs kubectl, or that the API is reached through.
    pub host_id: Option<String>,
    pub host_label: Option<String>,
    /// VPN network the API server is reached through.
    pub transport_id: Option<String>,
    pub context: Option<String>,
    pub namespaces: Vec<String>,
    pub group_id: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    /// `[https://]namespace/service:port[/path]`; empty = found by name, `off` = not used.
    pub alertmanager: String,
    /// Like [`ClusterItem::alertmanager`].
    pub victorialogs: String,
    /// The web link item that opens Grafana.
    pub grafana_web_link_id: Option<String>,
    /// Before links were items: the host whose web link opens Grafana, and that link's
    /// scheme and port (0 = none).
    pub grafana_host_id: Option<String>,
    pub grafana_scheme: String,
    pub grafana_port: u16,
}

impl From<ClusterCard> for ClusterItem {
    fn from(c: ClusterCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            label: c.label,
            source: c.source,
            server: c.server,
            tls_server_name: c.tls_server_name,
            auth: c.auth,
            has_token: c.has_token,
            has_client_cert: c.has_client_cert,
            has_ca: c.has_ca,
            host_id: c.host_id.map(|u| u.to_string()),
            host_label: c.host_label,
            transport_id: c.transport_id.map(|u| u.to_string()),
            context: c.context,
            namespaces: c.namespaces,
            group_id: c.group_id.map(|u| u.to_string()),
            icon: c.icon,
            color: c.color,
            notes: c.notes,
            alertmanager: c.alertmanager,
            victorialogs: c.victorialogs,
            grafana_web_link_id: c
                .grafana
                .as_ref()
                .and_then(|g| g.web_link_id)
                .map(|u| u.to_string()),
            grafana_host_id: c
                .grafana
                .as_ref()
                .and_then(|g| g.host_id)
                .map(|u| u.to_string()),
            grafana_scheme: c
                .grafana
                .as_ref()
                .map(|g| g.scheme.clone())
                .unwrap_or_default(),
            grafana_port: c.grafana.as_ref().map(|g| g.port).unwrap_or(0),
        }
    }
}

/// What the editor saves. Secrets: `None` keeps the stored value, `""`
/// clears it. Tags stay as they are.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClusterDraft {
    /// `None` creates a cluster.
    pub id: Option<String>,
    /// Vault for a new cluster (`None` = the personal vault).
    pub vault_id: Option<String>,
    pub label: String,
    pub source: String,
    pub server: String,
    pub tls_server_name: Option<String>,
    pub ca_pem: Option<String>,
    pub auth: String,
    pub token: Option<String>,
    pub client_cert_pem: Option<String>,
    pub client_key_pem: Option<String>,
    pub host_id: Option<String>,
    pub transport_id: Option<String>,
    pub context: Option<String>,
    pub namespaces: Vec<String>,
    pub group_id: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    /// Like [`ClusterItem::alertmanager`]; `None` keeps the stored setting.
    pub alertmanager: Option<String>,
    /// Like [`ClusterItem::victorialogs`]; `None` keeps the stored setting.
    pub victorialogs: Option<String>,
    /// The web link item that opens Grafana; with no host either, Grafana is removed.
    pub grafana_web_link_id: Option<String>,
    /// Grafana's host web link (before links were items); `None` host removes it.
    pub grafana_host_id: Option<String>,
    pub grafana_scheme: String,
    pub grafana_port: u16,
}

fn opt_id(s: &Option<String>) -> Result<Option<Uuid>> {
    crate::dto::parse_opt_id(s)
}

/// A kubeconfig context as the import list shows it (no credentials).
#[derive(Debug, Clone, uniffi::Record)]
pub struct KubeContextItem {
    pub context: String,
    /// The file's `current-context`.
    pub current: bool,
    pub server: String,
    pub namespace: Option<String>,
    /// `token`, `client_cert` or `unsupported`.
    pub auth: String,
    /// Why the sign-in can't be imported (exec plugins, auth providers).
    pub unsupported_reason: Option<String>,
    pub has_ca: bool,
    pub warnings: Vec<String>,
}

/// How a dashboard part is doing, worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DashState {
    Ok,
    Unknown,
    Warning,
    Failing,
}

impl From<State> for DashState {
    fn from(s: State) -> Self {
        match s {
            State::Ok => Self::Ok,
            State::Unknown => Self::Unknown,
            State::Warning => Self::Warning,
            State::Failing => Self::Failing,
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashCardItem {
    pub id: String,
    pub label: String,
    pub value: String,
    pub detail: Option<String>,
    pub state: DashState,
    /// Table this card counts; a tap opens it.
    pub table: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashColumnItem {
    pub id: String,
    pub label: String,
    /// Right-aligned, sorted by number.
    pub numeric: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashCellItem {
    /// Already formatted.
    pub text: String,
    /// Draw as a coloured chip when set.
    pub state: Option<DashState>,
    /// Sort key for numeric columns.
    pub sort: Option<f64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashDetailItem {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashRowItem {
    pub id: String,
    pub state: DashState,
    pub cells: Vec<DashCellItem>,
    /// Shown when the row is opened.
    pub details: Vec<DashDetailItem>,
    /// Object this row leads to (`Pod/app/web-1`). When `related` names it too, the row is only
    /// about it (a problem, an event).
    pub object: Option<String>,
    /// Objects this row belongs to.
    pub related: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashTableItem {
    pub id: String,
    pub title: String,
    pub columns: Vec<DashColumnItem>,
    pub rows: Vec<DashRowItem>,
    /// Column id a picker filters on (`namespace`).
    pub filter: Option<String>,
    /// Columns worth grouping by; empty = only `filter`.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DashboardItem {
    /// `kubectl on cp-1`, `API through jump`.
    pub source: String,
    pub state: DashState,
    pub cards: Vec<DashCardItem>,
    pub tables: Vec<DashTableItem>,
    /// Parts that could not be read and why: what is shown is incomplete.
    pub warnings: Vec<String>,
    /// Hints that need no action (no metrics-server).
    pub notes: Vec<String>,
    /// Unix milliseconds of this read.
    pub read_at: i64,
}

impl From<Table> for DashTableItem {
    fn from(t: Table) -> Self {
        Self {
            id: t.id,
            title: t.title,
            columns: t
                .columns
                .into_iter()
                .map(|c| DashColumnItem {
                    id: c.id,
                    label: c.label,
                    numeric: c.numeric,
                })
                .collect(),
            rows: t
                .rows
                .into_iter()
                .map(|r| DashRowItem {
                    id: r.id,
                    state: r.state.into(),
                    cells: r
                        .cells
                        .into_iter()
                        .map(|c| DashCellItem {
                            text: c.text,
                            state: c.state.map(Into::into),
                            sort: c.sort,
                        })
                        .collect(),
                    details: r
                        .details
                        .into_iter()
                        .map(|d| DashDetailItem {
                            label: d.label,
                            value: d.value,
                        })
                        .collect(),
                    object: r.object,
                    related: r.related,
                })
                .collect(),
            filter: t.filter,
            groups: t.groups,
        }
    }
}

/// One Kubernetes resource kind (built-in or CRD), for the resources browser.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KubeKindItem {
    /// API group, empty for the core group.
    pub group: String,
    pub version: String,
    /// `Deployment`.
    pub kind: String,
    /// Plural resource name, `deployments`.
    pub name: String,
    pub namespaced: bool,
    pub short_names: Vec<String>,
}

impl From<Kind> for KubeKindItem {
    fn from(k: Kind) -> Self {
        Self {
            group: k.group,
            version: k.version,
            kind: k.kind,
            name: k.name,
            namespaced: k.namespaced,
            short_names: k.short_names,
        }
    }
}

impl From<KubeKindItem> for Kind {
    fn from(k: KubeKindItem) -> Self {
        Self {
            group: k.group,
            version: k.version,
            kind: k.kind,
            name: k.name,
            namespaced: k.namespaced,
            short_names: k.short_names,
        }
    }
}

/// The kind of an object the overview links to (`Pod`, `Deployment`), for
/// [`ClusterView::object_yaml`]. `None` for kinds only the resources browser knows.
#[uniffi::export]
pub fn kube_builtin_kind(kind: String) -> Option<KubeKindItem> {
    labterm_dash::resources::builtin_kind(&kind).map(Into::into)
}

/// A Service that serves Alertmanager or VictoriaLogs.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClusterToolItem {
    /// `alertmanager` or `victorialogs`.
    pub kind: String,
    pub namespace: String,
    pub service: String,
    pub port: String,
    pub scheme: String,
    pub path: String,
}

impl From<Tool> for ClusterToolItem {
    fn from(t: Tool) -> Self {
        Self {
            kind: t.kind,
            namespace: t.namespace,
            service: t.service,
            port: t.port,
            scheme: t.scheme,
            path: t.path,
        }
    }
}

impl From<ClusterToolItem> for Tool {
    fn from(t: ClusterToolItem) -> Self {
        Self {
            kind: t.kind,
            namespace: t.namespace,
            service: t.service,
            port: t.port,
            scheme: t.scheme,
            path: t.path,
        }
    }
}

/// The cluster's Alertmanager and VictoriaLogs (named on it, or found by name).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClusterToolsItem {
    pub tools: Vec<ClusterToolItem>,
    /// Why looking for them failed.
    pub notes: Vec<String>,
}

/// One kind's objects. Row ids are `namespace/name`, or `name` for cluster-wide kinds.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ResourceListItem {
    pub table: DashTableItem,
    /// "Showing the first 2000 only."
    pub notes: Vec<String>,
}

impl From<Dashboard> for DashboardItem {
    fn from(d: Dashboard) -> Self {
        Self {
            source: d.source,
            state: d.state.into(),
            cards: d
                .cards
                .into_iter()
                .map(|c| DashCardItem {
                    id: c.id,
                    label: c.label,
                    value: c.value,
                    detail: c.detail,
                    state: c.state.into(),
                    table: c.table,
                })
                .collect(),
            tables: d.tables.into_iter().map(Into::into).collect(),
            warnings: d.warnings,
            notes: d.notes,
            read_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0),
        }
    }
}

// ── store ──

pub(crate) fn list(store: &Store, vault_id: &Option<String>) -> Result<Vec<ClusterItem>> {
    Ok(clusters::list(store, opt_id(vault_id)?)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn get(store: &Store, id: Uuid) -> Result<ClusterItem> {
    Ok(clusters::get(store, id)?.into())
}

pub(crate) fn save(store: &Store, d: ClusterDraft) -> Result<ClusterItem> {
    // Tags are not edited on mobile yet: keep what the cluster has.
    let tag_ids = match opt_id(&d.id)? {
        Some(id) => clusters::get(store, id)?.tag_ids,
        None => Vec::new(),
    };
    let form = ClusterForm {
        id: opt_id(&d.id)?,
        vault_id: opt_id(&d.vault_id)?,
        label: d.label,
        source: d.source,
        server: d.server,
        tls_server_name: d.tls_server_name,
        ca_pem: d.ca_pem,
        auth: d.auth,
        token: d.token,
        client_cert_pem: d.client_cert_pem,
        client_key_pem: d.client_key_pem,
        host_id: opt_id(&d.host_id)?,
        transport_id: opt_id(&d.transport_id)?,
        context: d.context,
        namespaces: d.namespaces,
        group_id: opt_id(&d.group_id)?,
        tag_ids,
        icon: d.icon,
        color: d.color,
        notes: d.notes,
        alertmanager: d.alertmanager,
        victorialogs: d.victorialogs,
        grafana: Some(clusters::GrafanaLink {
            web_link_id: opt_id(&d.grafana_web_link_id)?,
            host_id: opt_id(&d.grafana_host_id)?.filter(|_| d.grafana_port > 0),
            scheme: if d.grafana_scheme.is_empty() {
                "https".into()
            } else {
                d.grafana_scheme
            },
            port: d.grafana_port,
        }),
    };
    Ok(clusters::save(store, &form)?.into())
}

pub(crate) fn delete(store: &Store, id: Uuid) -> Result<()> {
    Ok(clusters::delete(store, id)?)
}

pub(crate) fn import_parse(text: &str) -> Result<Vec<KubeContextItem>> {
    use labterm_dash::kubeconfig::Auth;
    Ok(clusters::import_parse(text)?
        .into_iter()
        .map(|c| {
            let (auth, unsupported_reason) = match &c.auth {
                Auth::Token { .. } => ("token", None),
                Auth::ClientCert { .. } => ("client_cert", None),
                Auth::Unsupported { reason } => ("unsupported", Some(reason.clone())),
            };
            KubeContextItem {
                context: c.context,
                current: c.current,
                server: c.server,
                namespace: c.namespace,
                auth: auth.into(),
                unsupported_reason,
                has_ca: c.ca_pem.is_some(),
                warnings: c.warnings,
            }
        })
        .collect())
}

pub(crate) fn import(
    store: &Store,
    vault_id: &Option<String>,
    group_id: &Option<String>,
    text: &str,
    contexts: &[String],
) -> Result<Vec<ClusterItem>> {
    let picked: Vec<_> = clusters::import_parse(text)?
        .into_iter()
        .filter(|c| contexts.contains(&c.context))
        .collect();
    if picked.is_empty() {
        return Err(MobileError::invalid("Pick at least one context."));
    }
    Ok(
        clusters::import(store, opt_id(vault_id)?, opt_id(group_id)?, &picked)?
            .into_iter()
            .map(Into::into)
            .collect(),
    )
}

// ── reading ──

/// Callbacks into the app, from Rust worker threads.
#[uniffi::export(with_foreign)]
pub trait ClusterViewListener: Send + Sync {
    /// The SSH host is connecting (`detail` is ready to show).
    fn on_connecting(&self, detail: String);
    /// Answer with [`ClusterView::answer`] using the same `prompt_id`.
    fn on_prompt(&self, prompt_id: u64, request: PromptRequest);
}

struct ViewUi {
    listener: Arc<dyn ClusterViewListener>,
}

impl ConnectUi for ViewUi {
    fn phase(&self, stage: ConnectStage, hop: Option<String>) {
        self.listener
            .on_connecting(stage_label(&stage, hop.as_deref()));
    }

    fn prompt(&self, prompt_id: u64, request: PromptRequest) {
        self.listener.on_prompt(prompt_id, request);
    }
}

type Ssh = (Arc<SshClient>, Vec<Arc<SshClient>>);

/// Where the policy explorer starts.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PolicySourceItem {
    Pod {
        namespace: String,
        name: String,
    },
    Namespace {
        namespace: String,
    },
    /// kubectl `-l` syntax; `namespace: None` = all namespaces.
    Selector {
        namespace: Option<String>,
        selector: String,
    },
}

/// The policy explorer's source picker options.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PolicySourcesItem {
    pub namespaces: Vec<String>,
    /// `namespace/name`
    pub pods: Vec<String>,
    /// `key=value`, most used first.
    pub labels: Vec<String>,
}

/// One open dashboard: keeps the SSH connection to the cluster's host
/// between reads, so polling does not log in every time. Drop-safe.
#[derive(uniffi::Object)]
pub struct ClusterView {
    store: Arc<Store>,
    settings: MobileSettings,
    conn: Arc<Connector>,
    cluster_id: Uuid,
    ssh: tokio::sync::Mutex<Option<Ssh>>,
    stopped: CancellationToken,
    /// Serialises reads: a slow one is not overtaken by the next poll.
    reading: Mutex<()>,
    runtime: tokio::runtime::Handle,
    /// The Policies view's last read and its source label, for the policy explorer.
    policies: Mutex<Option<(Arc<labterm_dash::policies::Inputs>, String)>>,
}

/// What one call on the open cluster reads.
enum Op {
    Dashboard,
    Kinds,
    List(Kind),
    Object {
        kind: Kind,
        namespace: Option<String>,
        name: String,
        reveal: bool,
    },
    Tools,
    Policies,
    Alerts(Tool),
    Logs {
        tool: Tool,
        query: String,
        range: String,
    },
}

enum Out {
    Dashboard(Dashboard),
    Policies(labterm_dash::policies::Inputs, String),
    Kinds(Vec<Kind>),
    List(clusters::ResourceList),
    Yaml(String),
    Tools(FoundTools),
}

pub(crate) struct ClusterLaunch {
    pub store: Arc<Store>,
    pub secrets: Arc<SecretCache>,
    pub settings: MobileSettings,
    pub cluster_id: Uuid,
    pub listener: Arc<dyn ClusterViewListener>,
    pub account: Option<Arc<crate::account::AccountRuntime>>,
}

impl ClusterView {
    pub(crate) fn launch(runtime: tokio::runtime::Handle, l: ClusterLaunch) -> Arc<Self> {
        let conn = Arc::new(
            Connector::new(
                l.store.clone(),
                l.secrets,
                Arc::new(ViewUi {
                    listener: l.listener,
                }),
            )
            .with_account(l.account),
        );
        Arc::new(Self {
            store: l.store,
            settings: l.settings,
            conn,
            cluster_id: l.cluster_id,
            ssh: tokio::sync::Mutex::new(None),
            stopped: CancellationToken::new(),
            reading: Mutex::new(()),
            policies: Mutex::new(None),
            runtime,
        })
    }

    async fn ssh_to(&self, host: &ResolvedHost) -> Result<Ssh> {
        if host.protocol() != "ssh" {
            return Err(MobileError::invalid(
                "The cluster's host has no SSH section.",
            ));
        }
        let target = SshTarget {
            host: host.host.data.address.clone(),
            port: host.port(),
            username: host.username().unwrap_or_default(),
        };
        connect_resolved(&self.conn, &self.settings, target, Some(host)).await
    }

    async fn read_once(&self, op: Op) -> Result<Out> {
        let cluster = self.store.require::<Cluster>(self.cluster_id)?;
        let c = cluster.data;
        let via = match c.host_id {
            Some(h) => Some(
                self.store
                    .resolve_host_to_connect(h, Some(cluster.vault_id))?,
            ),
            None => None,
        };
        let mut ssh = self.ssh.lock().await;
        if let Some(v) = &via
            && ssh.is_none()
        {
            *ssh = Some(self.ssh_to(v).await?);
        }
        let name = |v: &ResolvedHost| {
            if v.host.data.label.is_empty() {
                v.host.data.address.clone()
            } else {
                v.host.data.label.clone()
            }
        };
        let read = async {
            if c.source == CLUSTER_SOURCE_API {
                let (api_host, _) = clusters::api_target(&c)?;
                let (dial, label): (Arc<dyn TransportDial>, String) = match (&*ssh, &via) {
                    (Some((client, _)), Some(v)) => (
                        Arc::new(SshDial::through(client.clone(), &name(v), &api_host)),
                        format!("API through {}", name(v)),
                    ),
                    _ => match c.transport_id {
                        Some(t) => {
                            let dial = labterm_client::vpn::transport_dialer(&self.store, t)
                                .ok_or_else(|| {
                                    MobileError::invalid(
                                        "The cluster's VPN network isn't available here.",
                                    )
                                })?;
                            let label = format!("API via {}", dial.label());
                            (dial, label)
                        }
                        None => (
                            Arc::new(DirectDial {
                                pin: None,
                                // The API server is dialed by its URL; both families race.
                                ip_version: Default::default(),
                            }),
                            "API, direct".into(),
                        ),
                    },
                };
                let d = dial.as_ref();
                Ok::<_, MobileError>(match op {
                    Op::Dashboard => Out::Dashboard(clusters::read_api(d, &c, &label).await?),
                    Op::Kinds => Out::Kinds(clusters::kinds_api(d, &c).await?),
                    Op::List(k) => Out::List(clusters::list_api(d, &c, &k).await?),
                    Op::Object {
                        kind,
                        namespace,
                        name,
                        reveal,
                    } => Out::Yaml(
                        clusters::object_api(d, &c, &kind, namespace.as_deref(), &name, reveal)
                            .await?,
                    ),
                    Op::Tools => Out::Tools(clusters::tools_api(d, &c).await?),
                    Op::Policies => Out::Policies(clusters::policy_inputs_api(d, &c).await?, label),
                    Op::Alerts(t) => {
                        let label = format!("{}, {label}", t.label());
                        Out::Dashboard(clusters::alerts_api(d, &c, &t, &label).await?)
                    }
                    Op::Logs { tool, query, range } => {
                        let label = format!("{}, {label}", tool.label());
                        Out::Dashboard(
                            clusters::logs_api(d, &c, &tool, &query, &range, &label).await?,
                        )
                    }
                })
            } else {
                let (Some((client, _)), Some(v)) = (&*ssh, &via) else {
                    return Err(MobileError::invalid("Pick the SSH host that runs kubectl."));
                };
                let label = format!("kubectl on {}", name(v));
                Ok(match op {
                    Op::Dashboard => {
                        Out::Dashboard(clusters::read_kubectl(client, &c, &label).await?)
                    }
                    Op::Kinds => Out::Kinds(clusters::kinds_kubectl(client, &c).await?),
                    Op::List(k) => Out::List(clusters::list_kubectl(client, &c, &k).await?),
                    Op::Object {
                        kind,
                        namespace,
                        name,
                        reveal,
                    } => Out::Yaml(
                        clusters::object_kubectl(
                            client,
                            &c,
                            &kind,
                            namespace.as_deref(),
                            &name,
                            reveal,
                        )
                        .await?,
                    ),
                    Op::Tools => Out::Tools(clusters::tools_kubectl(client, &c).await?),
                    Op::Policies => {
                        Out::Policies(clusters::policy_inputs_kubectl(client, &c).await?, label)
                    }
                    Op::Alerts(t) => {
                        let label = format!("{} via kubectl on {}", t.label(), name(v));
                        Out::Dashboard(clusters::alerts_kubectl(client, &c, &t, &label).await?)
                    }
                    Op::Logs { tool, query, range } => {
                        let label = format!("{} via kubectl on {}", tool.label(), name(v));
                        Out::Dashboard(
                            clusters::logs_kubectl(client, &c, &tool, &query, &range, &label)
                                .await?,
                        )
                    }
                })
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(90), read)
            .await
            .map_err(|_| MobileError::invalid("The cluster did not answer within 90 seconds."))?;
        if result.is_err() && ssh.as_ref().is_some_and(|(c, _)| c.is_closed()) {
            // The connection went away: the next read connects again.
            if let Some((client, _)) = ssh.take() {
                let _ = client.disconnect().await;
            }
        }
        result
    }
}

impl ClusterView {
    fn last_policies(&self) -> Result<(Arc<labterm_dash::policies::Inputs>, String)> {
        self.policies
            .lock()
            .expect("policies poisoned")
            .clone()
            .ok_or_else(|| MobileError::invalid("open the Policies view first"))
    }

    fn call(&self, op: Op) -> Result<Out> {
        let _one = self.reading.lock().expect("reading poisoned");
        if self.stopped.is_cancelled() {
            return Err(MobileError::Cancelled);
        }
        self.runtime.block_on(async {
            tokio::select! {
                r = self.read_once(op) => r.map_err(|e| self.conn.map_error(e)),
                _ = self.stopped.cancelled() => Err(MobileError::Cancelled),
            }
        })
    }
}

fn unexpected() -> MobileError {
    MobileError::invalid("unexpected answer from the cluster reader")
}

#[uniffi::export]
impl ClusterView {
    /// Read the cluster once (connecting its SSH host the first time, with
    /// the usual prompts). Blocks up to about 90 seconds: call off the main
    /// thread, and only while the dashboard is on screen.
    pub fn read(&self) -> Result<DashboardItem> {
        match self.call(Op::Dashboard)? {
            Out::Dashboard(d) => Ok(d.into()),
            _ => Err(unexpected()),
        }
    }

    /// Every kind the cluster can list, CRDs included. Blocks like [`Self::read`].
    pub fn kinds(&self) -> Result<Vec<KubeKindItem>> {
        match self.call(Op::Kinds)? {
            Out::Kinds(k) => Ok(k.into_iter().map(Into::into).collect()),
            _ => Err(unexpected()),
        }
    }

    /// One kind's objects with kubectl's columns. Blocks like [`Self::read`].
    pub fn list_objects(&self, kind: KubeKindItem) -> Result<ResourceListItem> {
        match self.call(Op::List(kind.into()))? {
            Out::List(l) => Ok(ResourceListItem {
                table: l.table.into(),
                notes: l.notes,
            }),
            _ => Err(unexpected()),
        }
    }

    /// One object as YAML. A Secret's values read "(hidden)" unless `reveal`.
    /// Blocks like [`Self::read`].
    pub fn object_yaml(
        &self,
        kind: KubeKindItem,
        namespace: Option<String>,
        name: String,
        reveal: bool,
    ) -> Result<String> {
        match self.call(Op::Object {
            kind: kind.into(),
            namespace,
            name,
            reveal,
        })? {
            Out::Yaml(y) => Ok(y),
            _ => Err(unexpected()),
        }
    }

    /// Alertmanager and VictoriaLogs of the cluster. Blocks like [`Self::read`].
    pub fn tools(&self) -> Result<ClusterToolsItem> {
        match self.call(Op::Tools)? {
            Out::Tools(t) => Ok(ClusterToolsItem {
                tools: t.tools.into_iter().map(Into::into).collect(),
                notes: t.notes,
            }),
            _ => Err(unexpected()),
        }
    }

    /// Network policies (what each pod may reach) and Kyverno policies and reports, as a
    /// dashboard. Blocks like [`Self::read`].
    pub fn policies(&self) -> Result<DashboardItem> {
        match self.call(Op::Policies)? {
            Out::Policies(inputs, label) => {
                let d = labterm_dash::policies::render(&inputs, &label);
                *self.policies.lock().expect("policies poisoned") = Some((Arc::new(inputs), label));
                Ok(d.into())
            }
            _ => Err(unexpected()),
        }
    }

    /// Namespaces, pods and labels for the policy explorer's source picker, from the last
    /// [`Self::policies`] read. Does not block on the network.
    pub fn policy_sources(&self) -> Result<PolicySourcesItem> {
        let (inputs, _) = self.last_policies()?;
        let o = labterm_dash::reach::source_options(&inputs);
        Ok(PolicySourcesItem {
            namespaces: o.namespaces,
            pods: o.pods,
            labels: o.labels,
        })
    }

    /// What a source may reach (`outgoing`) or what may reach it, from the last
    /// [`Self::policies`] read. Does not block on the network.
    pub fn policy_reach(&self, source: PolicySourceItem, outgoing: bool) -> Result<DashboardItem> {
        use labterm_dash::reach::{Direction, Source, explore};
        let (inputs, label) = self.last_policies()?;
        let source = match source {
            PolicySourceItem::Pod { namespace, name } => Source::Pod { namespace, name },
            PolicySourceItem::Namespace { namespace } => Source::Namespace { namespace },
            PolicySourceItem::Selector {
                namespace,
                selector,
            } => Source::Selector {
                namespace,
                selector,
            },
        };
        let direction = if outgoing {
            Direction::Outgoing
        } else {
            Direction::Incoming
        };
        explore(&inputs, &source, direction, &label)
            .map(Into::into)
            .map_err(|e| MobileError::invalid(e.to_string()))
    }

    /// Alertmanager's alerts as a dashboard. Blocks like [`Self::read`].
    pub fn alerts(&self, tool: ClusterToolItem) -> Result<DashboardItem> {
        match self.call(Op::Alerts(tool.into()))? {
            Out::Dashboard(d) => Ok(d.into()),
            _ => Err(unexpected()),
        }
    }

    /// A LogsQL query on VictoriaLogs over the last `range` (`5m`, `15m`, `1h`, `6h`, `24h`,
    /// `7d`), newest lines first. Blocks like [`Self::read`].
    pub fn logs(
        &self,
        tool: ClusterToolItem,
        query: String,
        range: String,
    ) -> Result<DashboardItem> {
        match self.call(Op::Logs {
            tool: tool.into(),
            query,
            range,
        })? {
            Out::Dashboard(d) => Ok(d.into()),
            _ => Err(unexpected()),
        }
    }

    /// Reply to a prompt raised through the listener.
    pub fn answer(&self, prompt_id: u64, answer: PromptAnswer) -> bool {
        self.conn.answer(prompt_id, answer)
    }

    /// Close the SSH connection. (Not `close`: UniFFI objects already have it.)
    pub fn stop(&self) {
        self.conn.cancel_prompts();
        self.stopped.cancel();
        if let Ok(mut ssh) = self.ssh.try_lock()
            && let Some((client, _)) = ssh.take()
        {
            self.runtime.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
    }
}

impl Drop for ClusterView {
    fn drop(&mut self) {
        self.stop();
        // A read in flight held the lock: close what it left behind.
        if let Some((client, _)) = self.ssh.get_mut().take() {
            self.runtime.spawn(async move {
                let _ = client.disconnect().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KUBECONFIG: &str = r#"
apiVersion: v1
kind: Config
current-context: home
clusters:
- name: home
  cluster:
    server: https://192.0.2.10:6443
contexts:
- name: home
  context: {cluster: home, user: admin, namespace: apps}
users:
- name: admin
  user: {token: s3cret-token}
"#;

    #[test]
    fn import_list_carries_no_credentials() {
        let list = import_parse(KUBECONFIG).unwrap();
        assert_eq!(list.len(), 1);
        let c = &list[0];
        assert_eq!(c.context, "home");
        assert!(c.current);
        assert_eq!(c.auth, "token");
        assert!(!c.has_ca);
        assert!(!format!("{c:?}").contains("s3cret"));
    }

    #[test]
    fn dashboard_converts_states_and_cells() {
        use labterm_dash::model::{Card, Cell, Column, Detail, Row, Table};
        let d = Dashboard {
            source: "kubectl on cp-1".into(),
            state: State::Warning,
            cards: vec![Card {
                id: "nodes".into(),
                label: "Nodes ready".into(),
                value: "1/2".into(),
                detail: None,
                state: State::Warning,
                table: Some("pods".into()),
            }],
            tables: vec![Table {
                id: "pods".into(),
                title: "Pods".into(),
                columns: vec![Column {
                    id: "name".into(),
                    label: "Name".into(),
                    numeric: false,
                }],
                rows: vec![Row {
                    id: "app/web".into(),
                    state: State::Failing,
                    cells: vec![Cell::state("web", State::Failing)],
                    details: vec![Detail::new("IP", "10.42.0.1")],
                    object: Some("Pod/app/web".into()),
                    related: vec!["Namespace/app".into()],
                }],
                filter: Some("namespace".into()),
                groups: vec!["name".into()],
            }],
            warnings: vec!["Could not read events".into()],
            notes: vec![],
        };
        let item = DashboardItem::from(d);
        assert_eq!(item.state, DashState::Warning);
        assert_eq!(
            item.tables[0].rows[0].cells[0].state,
            Some(DashState::Failing)
        );
        assert_eq!(item.tables[0].rows[0].details[0].value, "10.42.0.1");
        assert_eq!(item.tables[0].rows[0].related, ["Namespace/app"]);
        assert_eq!(item.warnings.len(), 1);
        assert!(item.read_at > 0);
    }
}
