//! Kubernetes clusters and their dashboard tabs (`labterm_client::clusters`, docs/DASHBOARDS.md).
//!
//! A dashboard tab keeps one quiet SSH connection while it is open (to the host that runs
//! kubectl, or the host the API is tunnelled through), so a refresh is one exec or a few HTTPS
//! requests, never a new SSH login. The frontend refreshes only while the tab is on screen.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use labterm_client::clusters::{self, ClusterCard, ClusterForm};
use labterm_client::webproxy::{DirectDial, SshDial};
use labterm_core::model::{CLUSTER_SOURCE_API, Cluster, Host};
use labterm_core::transport::TransportDial;
use labterm_dash::Dashboard;
use labterm_dash::kubeconfig::Candidate;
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

/// Read a cluster for the dashboard tab `pane_id`.
#[tauri::command]
pub async fn cluster_read(
    app: AppHandle,
    dashboards: State<'_, Dashboards>,
    pane_id: Uuid,
    cluster_id: Uuid,
) -> Result<Dashboard> {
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
    });
    if live.cluster_id != cluster_id {
        if let Some(c) = live.conn.take() {
            c.close().await;
        }
        live.cluster_id = cluster_id;
    }
    if let Some(v) = &via
        && live.conn.is_none()
    {
        live.conn = Some(sessions::connect_host(&app, pane_id, v.id, Some(v.vault_id)).await?);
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
                    None => (Arc::new(DirectDial { pin: None }), "API, direct".to_owned()),
                },
            };
            Ok::<_, DesktopError>(clusters::read_api(dial.as_ref(), &c, &label).await?)
        } else {
            let (Some(conn), Some(v)) = (&live.conn, &via) else {
                return Err(DesktopError::invalid(
                    "Pick the SSH host that runs kubectl.",
                ));
            };
            let label = format!("kubectl on {}", host_name(&v.data));
            Ok(clusters::read_kubectl(&conn.client, &c, &label).await?)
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
    result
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
