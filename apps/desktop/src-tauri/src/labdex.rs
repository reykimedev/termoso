//! Labdex sources and their Lab tabs (`labterm_client::labdex`, docs/DASHBOARDS.md).
//!
//! A Lab tab reads a Labdex inventory read-only: hosts, whether they're up, and drift. When
//! Labdex is reached through a saved SSH host, the tab keeps that one connection while it is
//! open, like a cluster dashboard. The frontend refreshes only while the tab is on screen.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use labterm_client::labdex::{self, LabdexCard, LabdexForm};
use labterm_client::webproxy::{DirectDial, SshDial};
use labterm_core::model::{Host, LabdexSource};
use labterm_core::transport::TransportDial;
use labterm_dash::Dashboard;
use tauri::{AppHandle, Manager, Runtime, State};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Open Lab tabs, by pane.
#[derive(Default)]
pub struct LabTabs {
    tabs: Mutex<HashMap<Uuid, Live>>,
}

struct Live {
    source_id: Uuid,
    conn: Option<HostConnection>,
}

#[tauri::command]
pub fn labdex_list(state: State<'_, AppState>, vault_id: Option<Uuid>) -> Result<Vec<LabdexCard>> {
    labdex::list(&*state.store()?, vault_id)
}

#[tauri::command]
pub fn labdex_save(state: State<'_, AppState>, form: LabdexForm) -> Result<LabdexCard> {
    labdex::save(&*state.store()?, &form)
}

#[tauri::command]
pub fn labdex_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    labdex::delete(&*state.store()?, id)
}

fn host_name(h: &Host) -> String {
    if h.label.is_empty() {
        h.address.clone()
    } else {
        h.label.clone()
    }
}

/// Read the Labdex source `source_id` for the Lab tab `pane_id`, connecting its SSH host the
/// first time.
#[tauri::command]
pub async fn labdex_read(
    app: AppHandle,
    tabs: State<'_, LabTabs>,
    pane_id: Uuid,
    source_id: Uuid,
) -> Result<Dashboard> {
    let store = app.state::<AppState>().store()?;
    let s = store.require::<LabdexSource>(source_id)?.data.clone();
    let via = match s.host_id {
        Some(h) => Some(store.require::<Host>(h)?),
        None => None,
    };
    let mut tabs = tabs.tabs.lock().await;
    let live = tabs.entry(pane_id).or_insert(Live {
        source_id,
        conn: None,
    });
    if live.source_id != source_id {
        if let Some(c) = live.conn.take() {
            c.close().await;
        }
        live.source_id = source_id;
    }
    if let Some(v) = &via
        && live.conn.is_none()
    {
        live.conn = Some(sessions::connect_host(&app, pane_id, v.id, Some(v.vault_id)).await?);
    }
    let read = async {
        let (host, _) = labdex::target(&s)?;
        let (dial, label): (Arc<dyn TransportDial>, String) = match (&live.conn, &via) {
            (Some(conn), Some(v)) => {
                let name = host_name(&v.data);
                (
                    Arc::new(SshDial::through(conn.client.clone(), &name, &host)),
                    format!("{} through {name}", s.label),
                )
            }
            _ => match s.transport_id {
                Some(t) => {
                    let dial =
                        labterm_client::vpn::transport_dialer(&store, t).ok_or_else(|| {
                            DesktopError::invalid(
                                "the Labdex source's VPN network isn't available here",
                            )
                        })?;
                    let label = format!("{} via {}", s.label, dial.label());
                    (dial, label)
                }
                None => (
                    Arc::new(DirectDial {
                        pin: None,
                        // Labdex is dialed by its URL; both families race.
                        ip_version: Default::default(),
                    }),
                    s.label.clone(),
                ),
            },
        };
        labdex::read(dial.as_ref(), &s, &label).await
    };
    let result = tokio::time::timeout(Duration::from_secs(60), read)
        .await
        .map_err(|_| DesktopError::invalid("Labdex did not answer within 60 seconds"))?;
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

/// The Lab tab closed.
#[tauri::command]
pub async fn labdex_close(tabs: State<'_, LabTabs>, pane_id: Uuid) -> Result<()> {
    let live = tabs.tabs.lock().await.remove(&pane_id);
    if let Some(conn) = live.and_then(|l| l.conn) {
        conn.close().await;
    }
    Ok(())
}

/// Close every Lab tab connection (vault locked, signed out).
pub async fn close_all<R: Runtime>(app: &AppHandle<R>) {
    let Some(t) = app.try_state::<LabTabs>() else {
        return;
    };
    let all: Vec<Live> = t.tabs.lock().await.drain().map(|(_, l)| l).collect();
    for l in all {
        if let Some(c) = l.conn {
            c.close().await;
        }
    }
}
