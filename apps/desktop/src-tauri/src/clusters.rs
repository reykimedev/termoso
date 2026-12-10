//! Kubernetes clusters and their dashboard tabs (`labterm_client::clusters`, docs/DASHBOARDS.md).
//!
//! A dashboard tab keeps one quiet SSH connection while it is open (to the host that runs
//! kubectl, or the host the API is tunnelled through), so a refresh is one exec or a few HTTPS
//! requests, never a new SSH login. The frontend refreshes only while the tab is on screen.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use labterm_client::clusters::{
    self, ClusterCard, ClusterForm, FoundTools, Kind, ResourceList, Tool,
};
use labterm_client::webproxy::{DirectDial, SshDial};
use labterm_core::model::{CLUSTER_SOURCE_API, Cluster, Host};
use labterm_core::transport::TransportDial;
use labterm_dash::kubeconfig::Candidate;
use labterm_dash::{Dashboard, policies, reach};
use tauri::{AppHandle, Manager, Runtime, State};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Open dashboard tabs, by pane.
#[derive(Default)]
pub struct Dashboards {
    tabs: Mutex<HashMap<Uuid, Live>>,
}

struct Live {
    cluster_id: Uuid,
    conn: Option<HostConnection>,
    /// The Policies view's last read and its source label: the policy explorer works on it
    /// without reading again.
    policies: Option<(Arc<policies::Inputs>, String)>,
}

#[tauri::command]
pub fn clusters_list(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<ClusterCard>> {
    clusters::list(&*state.store()?, vault_id)
}

#[tauri::command]
pub fn cluster_save(state: State<'_, AppState>, form: ClusterForm) -> Result<ClusterCard> {
    clusters::save(&*state.store()?, &form)
}

#[tauri::command]
pub fn cluster_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    clusters::delete(&*state.store()?, id)
}

#[tauri::command]
pub fn cluster_import_parse(text: String) -> Result<Vec<Candidate>> {
    clusters::import_parse(&text)
}

#[tauri::command]
pub fn cluster_import(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
    group_id: Option<Uuid>,
    picked: Vec<Candidate>,
) -> Result<Vec<ClusterCard>> {
    clusters::import(&*state.store()?, vault_id, group_id, &picked)
}

fn host_name(h: &Host) -> String {
    if h.label.is_empty() {
        h.address.clone()
    } else {
        h.label.clone()
    }
}

/// What a dashboard tab asks of its cluster.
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
    Policies(policies::Inputs, String),
    Kinds(Vec<Kind>),
    List(ResourceList),
    Yaml(String),
    Tools(FoundTools),
}

/// Run `op` for the dashboard tab `pane_id`, connecting its SSH host the first time.
async fn run(
    app: &AppHandle,
    dashboards: &Dashboards,
    pane_id: Uuid,
    cluster_id: Uuid,
    op: Op,
) -> Result<Out> {
    let store = app.state::<AppState>().store()?;
    let cluster = store.require::<Cluster>(cluster_id)?;
    let c = cluster.data.clone();
    let via = match c.host_id {
        Some(h) => Some(store.require::<Host>(h)?),
        None => None,
    };
    let mut tabs = dashboards.tabs.lock().await;
    let live = tabs.entry(pane_id).or_insert(Live {
        cluster_id,
        conn: None,
        policies: None,
    });
    if live.cluster_id != cluster_id {
        live.policies = None;
        if let Some(c) = live.conn.take() {
            c.close().await;
        }
        live.cluster_id = cluster_id;
    }
    if let Some(v) = &via
        && live.conn.is_none()
    {
        live.conn = Some(sessions::connect_host(app, pane_id, v.id, Some(v.vault_id)).await?);
    }
    let read = async {
        if c.source == CLUSTER_SOURCE_API {
            let (api_host, _) = clusters::api_target(&c)?;
            let (dial, label): (Arc<dyn TransportDial>, String) = match (&live.conn, &via) {
                (Some(conn), Some(v)) => {
                    let name = host_name(&v.data);
                    (
                        Arc::new(SshDial::through(conn.client.clone(), &name, &api_host)),
                        format!("API through {name}"),
                    )
                }
                _ => match c.transport_id {
                    Some(t) => {
                        let dial =
                            labterm_client::vpn::transport_dialer(&store, t).ok_or_else(|| {
                                DesktopError::invalid(
                                    "the cluster's VPN network isn't available here",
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
                        "API, direct".to_owned(),
                    ),
                },
            };
            let d = dial.as_ref();
            Ok::<_, DesktopError>(match op {
                Op::Dashboard => Out::Dashboard(clusters::read_api(d, &c, &label).await?),
                Op::Kinds => Out::Kinds(clusters::kinds_api(d, &c).await?),
                Op::List(k) => Out::List(clusters::list_api(d, &c, &k).await?),
                Op::Object {
                    kind,
                    namespace,
                    name,
                    reveal,
                } => Out::Yaml(
                    clusters::object_api(d, &c, &kind, namespace.as_deref(), &name, reveal).await?,
                ),
                Op::Tools => Out::Tools(clusters::tools_api(d, &c).await?),
                Op::Policies => Out::Policies(clusters::policy_inputs_api(d, &c).await?, label),
                Op::Alerts(t) => {
                    let label = format!("{}, {label}", t.label());
                    Out::Dashboard(clusters::alerts_api(d, &c, &t, &label).await?)
                }
                Op::Logs { tool, query, range } => {
                    let label = format!("{}, {label}", tool.label());
                    Out::Dashboard(clusters::logs_api(d, &c, &tool, &query, &range, &label).await?)
                }
            })
        } else {
            let (Some(conn), Some(v)) = (&live.conn, &via) else {
                return Err(DesktopError::invalid(
                    "Pick the SSH host that runs kubectl.",
                ));
            };
            let client = &conn.client;
            Ok(match op {
                Op::Dashboard => {
                    let label = format!("kubectl on {}", host_name(&v.data));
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
                    let label = format!("kubectl on {}", host_name(&v.data));
                    Out::Policies(clusters::policy_inputs_kubectl(client, &c).await?, label)
                }
                Op::Alerts(t) => {
                    let label = format!("{} via kubectl on {}", t.label(), host_name(&v.data));
                    Out::Dashboard(clusters::alerts_kubectl(client, &c, &t, &label).await?)
                }
                Op::Logs { tool, query, range } => {
                    let label = format!("{} via kubectl on {}", tool.label(), host_name(&v.data));
                    Out::Dashboard(
                        clusters::logs_kubectl(client, &c, &tool, &query, &range, &label).await?,
                    )
                }
            })
        }
    };
    let result = tokio::time::timeout(Duration::from_secs(90), read)
        .await
        .map_err(|_| DesktopError::invalid("the cluster did not answer within 90 seconds"))?;
    if result.is_err()
        && let Some(conn) = &live.conn
        && conn.client.is_closed()
    {
        // The SSH connection went away: the next refresh connects again.
        if let Some(conn) = live.conn.take() {
            conn.close().await;
        }
    }
    let result = result?;
    if let Out::Policies(inputs, label) = &result {
        live.policies = Some((Arc::new(inputs.clone()), label.clone()));
    }
    Ok(result)
}

/// Which object [`cluster_object`] reads.
#[derive(serde::Deserialize)]
pub struct ObjectRef {
    kind: Kind,
    namespace: Option<String>,
    name: String,
    reveal: bool,
}

fn unexpected() -> DesktopError {
    DesktopError::invalid("unexpected answer")
}

/// Read a cluster for the dashboard tab `pane_id`.
#[tauri::command]
pub async fn cluster_read(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
) -> Result<Dashboard> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::Dashboard).await? {
        Out::Dashboard(d) => Ok(d),
        _ => Err(unexpected()),
    }
}

/// Every kind the cluster lists (CRDs included), for the resources browser.
#[tauri::command]
pub async fn cluster_kinds(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
) -> Result<Vec<Kind>> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::Kinds).await? {
        Out::Kinds(k) => Ok(k),
        _ => Err(unexpected()),
    }
}

/// One kind as a table, with `kubectl get`'s columns.
#[tauri::command]
pub async fn cluster_list(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
    kind: Kind,
) -> Result<ResourceList> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::List(kind)).await? {
        Out::List(l) => Ok(l),
        _ => Err(unexpected()),
    }
}

/// One object as YAML. Secret values only when `reveal` (the user pressed Show).
#[tauri::command]
pub async fn cluster_object(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
    object: ObjectRef,
) -> Result<String> {
    let op = Op::Object {
        kind: object.kind,
        namespace: object.namespace,
        name: object.name,
        reveal: object.reveal,
    };
    match run(&app, &dashboards, pane_id, cluster_id, op).await? {
        Out::Yaml(y) => Ok(y),
        _ => Err(unexpected()),
    }
}

/// Alertmanager and VictoriaLogs of the tab's cluster: named on it, or found by Service name.
#[tauri::command]
pub async fn cluster_tools(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
) -> Result<FoundTools> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::Tools).await? {
        Out::Tools(t) => Ok(t),
        _ => Err(unexpected()),
    }
}

/// Network policies and Kyverno, as a dashboard.
#[tauri::command]
pub async fn cluster_policies(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
) -> Result<Dashboard> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::Policies).await? {
        Out::Policies(inputs, label) => Ok(policies::render(&inputs, &label)),
        _ => Err(unexpected()),
    }
}

/// The Policies view's last read, for the policy explorer.
async fn last_policies(
    dashboards: &Dashboards,
    pane_id: Uuid,
) -> Result<(Arc<policies::Inputs>, String)> {
    dashboards
        .tabs
        .lock()
        .await
        .get(&pane_id)
        .and_then(|l| l.policies.clone())
        .ok_or_else(|| DesktopError::invalid("open the Policies view first"))
}

/// Namespaces, pods and labels to pick a policy explorer source from.
#[tauri::command]
pub async fn cluster_policy_sources(
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
) -> Result<reach::SourceOptions> {
    let (inputs, _) = last_policies(&dashboards, pane_id).await?;
    Ok(reach::source_options(&inputs))
}

/// What `source` may reach (or what may reach it), from the Policies view's last read.
#[tauri::command]
pub async fn cluster_policy_reach(
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    source: reach::Source,
    direction: reach::Direction,
) -> Result<Dashboard> {
    let (inputs, label) = last_policies(&dashboards, pane_id).await?;
    reach::explore(&inputs, &source, direction, &label)
        .map_err(|e| DesktopError::invalid(e.to_string()))
}

/// Alertmanager's alerts, as a dashboard.
#[tauri::command]
pub async fn cluster_alerts(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
    tool: Tool,
) -> Result<Dashboard> {
    match run(&app, &dashboards, pane_id, cluster_id, Op::Alerts(tool)).await? {
        Out::Dashboard(d) => Ok(d),
        _ => Err(unexpected()),
    }
}

/// Which query [`cluster_logs`] runs.
#[derive(serde::Deserialize)]
pub struct LogQuery {
    tool: Tool,
    query: String,
    range: String,
}

/// A LogsQL query on VictoriaLogs, as a dashboard with one table.
#[tauri::command]
pub async fn cluster_logs(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
    query: LogQuery,
) -> Result<Dashboard> {
    let op = Op::Logs {
        tool: query.tool,
        query: query.query,
        range: query.range,
    };
    match run(&app, &dashboards, pane_id, cluster_id, op).await? {
        Out::Dashboard(d) => Ok(d),
        _ => Err(unexpected()),
    }
}

/// The dashboard tab closed.
#[tauri::command]
pub async fn cluster_close(dashboards: State<'_, Dashboards>, pane_id: Uuid) -> Result<()> {
    let live = dashboards.tabs.lock().await.remove(&pane_id);
    if let Some(conn) = live.and_then(|l| l.conn) {
        conn.close().await;
    }
    Ok(())
}

/// Where kubeadm, k3s and RKE2 keep the cluster CA on a control-plane node.
const CA_PATHS: &[&str] = &[
    "/etc/kubernetes/pki/ca.crt",
    "/var/lib/rancher/k3s/server/tls/server-ca.crt",
    "/var/lib/rancher/rke2/server/tls/server-ca.crt",
];

/// Read the cluster CA from a control-plane node over SSH, whose host key Labterm already
/// trusts: the pin comes from a verified connection, never from the API server itself.
#[tauri::command]
pub async fn cluster_read_ca(app: AppHandle, host_id: Uuid) -> Result<String> {
    let session = Uuid::new_v4();
    let conn = sessions::connect_host(&app, session, host_id, None).await?;
    let mut found = None;
    for path in CA_PATHS {
        let out = conn
            .client
            .exec_limited(&format!("cat {path}"), 64 * 1024, Duration::from_secs(10))
            .await;
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if out.exit_code == Some(0) && text.contains("-----BEGIN CERTIFICATE-----") {
                found = Some(text);
                break;
            }
        }
    }
    conn.close().await;
    found.ok_or_else(|| {
        DesktopError::invalid(
            "No readable cluster CA on this host (tried kubeadm, k3s and RKE2 paths). They are often readable only by root: copy the file and paste it instead.",
        )
    })
}

/// Close every dashboard connection (vault locked, signed out).
pub async fn close_all<R: Runtime>(app: &AppHandle<R>) {
    let Some(d) = app.try_state::<Dashboards>() else {
        return;
    };
    let all: Vec<Live> = d.tabs.lock().await.drain().map(|(_, l)| l).collect();
    for l in all {
        if let Some(c) = l.conn {
            c.close().await;
        }
    }
}
