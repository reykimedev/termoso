//! A host's Docker dashboard tab (`labterm_client::docker`, docs/DASHBOARDS.md).
//!
//! Like a cluster tab, it keeps one quiet SSH connection to the host while it is open, so a
//! refresh is a few HTTP requests over SSH streams to the engine's socket (or one exec for
//! the CLI), never a new login. The frontend refreshes only while the tab is on screen.

use std::collections::HashMap;

use labterm_core::model::Host;
use labterm_dash::Dashboard;
use tauri::{AppHandle, Manager, State};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Open Docker tabs, by pane.
#[derive(Default)]
pub struct DockerTabs {
    tabs: Mutex<HashMap<Uuid, (Uuid, HostConnection)>>,
}

/// Read the host's Docker engine for the tab `pane_id`, connecting the host the first time.
#[tauri::command]
pub async fn docker_read(
    app: AppHandle,
    tabs: State<'_, DockerTabs>,
    pane_id: Uuid,
    host_id: Uuid,
) -> Result<Dashboard> {
    let host = app.state::<AppState>().store()?.require::<Host>(host_id)?;
    let d = host
        .data
        .docker
        .clone()
        .ok_or_else(|| DesktopError::invalid("this host has no Docker section"))?;
    let name = if host.data.label.is_empty() {
        host.data.address.clone()
    } else {
        host.data.label.clone()
    };
    let mut tabs = tabs.tabs.lock().await;
    if tabs.get(&pane_id).is_some_and(|(h, _)| *h != host_id)
        && let Some((_, c)) = tabs.remove(&pane_id)
    {
        c.close().await;
    }
    if let std::collections::hash_map::Entry::Vacant(e) = tabs.entry(pane_id) {
        let conn = sessions::connect_host(&app, pane_id, host_id, Some(host.vault_id)).await?;
        e.insert((host_id, conn));
    }
    let (_, conn) = tabs.get(&pane_id).expect("inserted above");
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(90),
        labterm_client::docker::read(&conn.client, &d, &name),
    )
    .await
    .map_err(|_| DesktopError::invalid("Docker did not answer within 90 seconds"))?;
    if result.is_err() && conn.client.is_closed() {
        // The SSH connection went away: the next refresh connects again.
        if let Some((_, c)) = tabs.remove(&pane_id) {
            c.close().await;
        }
    }
    result
}

/// The tab closed: drop its SSH connection.
#[tauri::command]
pub async fn docker_close(tabs: State<'_, DockerTabs>, pane_id: Uuid) -> Result<()> {
    if let Some((_, c)) = tabs.tabs.lock().await.remove(&pane_id) {
        c.close().await;
    }
    Ok(())
}
