//! Projects and their Claude Code sessions (`labterm_client::projects`, docs/CLAUDE_CODE.md).
//!
//! The Claude Code panel lists the sessions in each project with one read-only exec on the
//! project's host. It keeps one quiet SSH connection per host while the panel is open, so a
//! refresh never logs in again; the panel closes them when it goes away. Starting or
//! attaching a session is a normal terminal tab that the frontend types the command into.

use std::collections::HashMap;
use std::time::Duration;

use labterm_agent::claude_code::Session;
use labterm_client::projects::{self, ProjectCard, ProjectForm, ProjectSessions};
use labterm_core::model::Project;
use tauri::{AppHandle, Manager, Runtime, State};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Open SSH connections of the Claude Code panel, by host.
#[derive(Default)]
pub struct ProjectHosts {
    conns: Mutex<HashMap<Uuid, HostConnection>>,
}

#[tauri::command]
pub fn projects_list(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<ProjectCard>> {
    projects::list(&*state.store()?, vault_id)
}

#[tauri::command]
pub fn project_save(state: State<'_, AppState>, form: ProjectForm) -> Result<ProjectCard> {
    projects::save(&*state.store()?, &form)
}

#[tauri::command]
pub fn project_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    projects::delete(&*state.store()?, id)
}

/// The Claude Code sessions working in a project's folder, read on its host.
#[tauri::command]
pub async fn project_sessions(
    app: AppHandle,
    hosts: State<'_, ProjectHosts>,
    project_id: Uuid,
) -> Result<ProjectSessions> {
    let store = app.state::<AppState>().store()?;
    let project = store.require::<Project>(project_id)?;
    let host_id = project.data.host_id;
    let mut conns = hosts.conns.lock().await;
    if let std::collections::hash_map::Entry::Vacant(slot) = conns.entry(host_id) {
        // Prompts (host key, password) show as dialogs: no pane carries this id.
        let conn =
            sessions::connect_host(&app, Uuid::new_v4(), host_id, Some(project.vault_id)).await?;
        slot.insert(conn);
    }
    let Some(conn) = conns.get(&host_id) else {
        return Err(DesktopError::invalid("the host is not connected"));
    };
    let read = tokio::time::timeout(Duration::from_secs(60), projects::read_host(&conn.client))
        .await
        .map_err(|_| DesktopError::invalid("the host did not answer within 60 seconds"))
        .and_then(|r| r);
    match read {
        Ok(st) => Ok(ProjectSessions::from_state(
            project_id,
            &project.data.path,
            &st,
        )),
        Err(e) => {
            // A dropped connection is opened again on the next refresh.
            if conn.client.is_closed()
                && let Some(c) = conns.remove(&host_id)
            {
                c.close().await;
            }
            Err(e)
        }
    }
}

/// What to type into a new terminal on the project's host to start a session.
#[tauri::command]
pub fn project_start_command(state: State<'_, AppState>, project_id: Uuid) -> Result<String> {
    let nonce = (Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
    projects::start_command(&*state.store()?, project_id, nonce)
}

/// What to type to open a listed session.
#[tauri::command]
pub fn project_attach_command(session: Session) -> Result<String> {
    projects::attach_command(&session)
}

/// The panel closed: drop its connections.
#[tauri::command]
pub async fn projects_close(hosts: State<'_, ProjectHosts>) -> Result<()> {
    let all: Vec<_> = hosts.conns.lock().await.drain().map(|(_, c)| c).collect();
    for c in all {
        c.close().await;
    }
    Ok(())
}

/// Close every panel connection (vault locked, signed out).
pub async fn close_all<R: Runtime>(app: &AppHandle<R>) {
    let Some(h) = app.try_state::<ProjectHosts>() else {
        return;
    };
    let all: Vec<_> = h.conns.lock().await.drain().map(|(_, c)| c).collect();
    for c in all {
        c.close().await;
    }
}
