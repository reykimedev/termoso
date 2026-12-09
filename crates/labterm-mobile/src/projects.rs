//! Claude Code projects on Android and iOS (docs/CLAUDE_CODE.md). The same
//! model as desktop (`labterm_client::projects`): a project is a folder on a
//! host; its Claude Code sessions are read with one read-only exec on the
//! host, and the app opens them by typing the command from
//! [`project_start_command`] or [`claude_session_attach_command`] into a
//! normal terminal session.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use labterm_agent::claude_code::{Session, SessionKind};
use labterm_client::projects::{self, ProjectCard, ProjectForm, ProjectSessions};
use labterm_core::model::Project;
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::dto::parse_id;
use crate::error::{MobileError, Result};
use crate::settings::MobileSettings;

/// A project as lists and the editor show it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProjectItem {
    pub id: String,
    pub vault_id: String,
    /// The stored label, or the folder's last part.
    pub label: String,
    pub host_id: String,
    /// `None` when the host is gone.
    pub host_label: Option<String>,
    /// Absolute, or `~/…`.
    pub path: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
}

impl From<ProjectCard> for ProjectItem {
    fn from(c: ProjectCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            label: c.label,
            host_id: c.host_id.to_string(),
            host_label: c.host_label,
            path: c.path,
            icon: c.icon,
            color: c.color,
            notes: c.notes,
        }
    }
}

/// What the editor sends; `id == None` adds a project to its host's vault.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProjectDraft {
    pub id: Option<String>,
    pub label: String,
    pub host_id: String,
    pub path: String,
    pub notes: String,
}

/// One Claude Code session on a host (`labterm_agent::claude_code::Session`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClaudeSessionItem {
    /// tmux session name, background session id, or `pid:<n>`.
    pub id: String,
    /// `tmux`, `background` or `other` (cannot be opened from Labterm).
    pub kind: String,
    /// Labterm started it.
    pub ours: bool,
    pub cwd: String,
    /// Unix milliseconds.
    pub started_ms: Option<i64>,
    pub attached: u32,
    pub name: Option<String>,
    /// Claude Code still runs in it.
    pub claude: bool,
    pub state: Option<String>,
    pub status: Option<String>,
    pub waiting_for: Option<String>,
    /// It waits for the user (a question or an approval).
    pub needs_you: bool,
}

fn kind_str(k: SessionKind) -> &'static str {
    match k {
        SessionKind::Tmux => "tmux",
        SessionKind::Background => "background",
        SessionKind::Other => "other",
    }
}

impl From<Session> for ClaudeSessionItem {
    fn from(s: Session) -> Self {
        let needs_you = s.needs_you();
        Self {
            id: s.id,
            kind: kind_str(s.kind).into(),
            ours: s.ours,
            cwd: s.cwd,
            started_ms: s.started_ms,
            attached: s.attached,
            name: s.name,
            claude: s.claude,
            state: s.state,
            status: s.status,
            waiting_for: s.waiting_for,
            needs_you,
        }
    }
}

impl TryFrom<ClaudeSessionItem> for Session {
    type Error = MobileError;
    fn try_from(s: ClaudeSessionItem) -> Result<Self> {
        let kind = match s.kind.as_str() {
            "tmux" => SessionKind::Tmux,
            "background" => SessionKind::Background,
            "other" => SessionKind::Other,
            k => return Err(MobileError::invalid(format!("Unknown session kind {k}."))),
        };
        Ok(Session {
            id: s.id,
            kind,
            ours: s.ours,
            cwd: s.cwd,
            started_ms: s.started_ms,
            attached: s.attached,
            name: s.name,
            claude: s.claude,
            state: s.state,
            status: s.status,
            waiting_for: s.waiting_for,
        })
    }
}

/// A project's sessions, and what its host has installed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProjectSessionsItem {
    pub project_id: String,
    /// `None` = tmux is missing: sessions cannot be started.
    pub tmux: Option<String>,
    /// `None` = Claude Code is missing (or not on the PATH).
    pub claude: Option<String>,
    pub sessions: Vec<ClaudeSessionItem>,
}

impl From<ProjectSessions> for ProjectSessionsItem {
    fn from(p: ProjectSessions) -> Self {
        Self {
            project_id: p.project_id.to_string(),
            tmux: p.tmux,
            claude: p.claude,
            sessions: p.sessions.into_iter().map(Into::into).collect(),
        }
    }
}

pub(crate) fn list(store: &Store, vault_id: &Option<String>) -> Result<Vec<ProjectItem>> {
    Ok(projects::list(store, crate::dto::parse_opt_id(vault_id)?)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn save(store: &Store, d: ProjectDraft) -> Result<ProjectItem> {
    let form = ProjectForm {
        id: crate::dto::parse_opt_id(&d.id)?,
        label: d.label,
        host_id: Some(parse_id(&d.host_id)?),
        path: d.path,
        notes: d.notes,
        ..Default::default()
    };
    Ok(projects::save(store, &form)?.into())
}

pub(crate) fn delete(store: &Store, id: &str) -> Result<()> {
    Ok(projects::delete(store, parse_id(id)?)?)
}

pub(crate) fn start_command(store: &Store, id: &str) -> Result<String> {
    let nonce = (Uuid::new_v4().as_u128() & 0xffff_ffff) as u32;
    Ok(projects::start_command(store, parse_id(id)?, nonce)?)
}

/// What to type to open a listed session; an error for one Labterm cannot open.
#[uniffi::export]
pub fn claude_session_attach_command(session: ClaudeSessionItem) -> Result<String> {
    Ok(projects::attach_command(&session.try_into()?)?)
}

// ── reading ──

/// Callbacks into the app, from Rust worker threads.
#[uniffi::export(with_foreign)]
pub trait ProjectsViewListener: Send + Sync {
    /// A host is connecting (`detail` is ready to show).
    fn on_connecting(&self, detail: String);
    /// Answer with [`ProjectsView::answer`] using the same `prompt_id`.
    fn on_prompt(&self, prompt_id: u64, request: PromptRequest);
}

struct ViewUi {
    listener: Arc<dyn ProjectsViewListener>,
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

/// The open Projects screen: keeps one SSH connection per host between
/// refreshes, so polling does not log in every time. Drop-safe.
#[derive(uniffi::Object)]
pub struct ProjectsView {
    store: Arc<Store>,
    settings: MobileSettings,
    conn: Arc<Connector>,
    hosts: tokio::sync::Mutex<HashMap<Uuid, Ssh>>,
    stopped: CancellationToken,
    /// Serialises reads: a slow one is not overtaken by the next poll.
    reading: Mutex<()>,
    runtime: tokio::runtime::Handle,
}

pub(crate) struct ProjectsLaunch {
    pub store: Arc<Store>,
    pub secrets: Arc<SecretCache>,
    pub settings: MobileSettings,
    pub listener: Arc<dyn ProjectsViewListener>,
    pub account: Option<Arc<crate::account::AccountRuntime>>,
}

impl ProjectsView {
    pub(crate) fn launch(runtime: tokio::runtime::Handle, l: ProjectsLaunch) -> Arc<Self> {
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
            hosts: tokio::sync::Mutex::new(HashMap::new()),
            stopped: CancellationToken::new(),
            reading: Mutex::new(()),
            runtime,
        })
    }

    async fn read_once(&self, project_id: Uuid) -> Result<ProjectSessions> {
        let project = self.store.require::<Project>(project_id)?;
        let host_id = project.data.host_id;
        let mut hosts = self.hosts.lock().await;
        if let std::collections::hash_map::Entry::Vacant(slot) = hosts.entry(host_id) {
            let host = self
                .store
                .resolve_host_to_connect(host_id, Some(project.vault_id))?;
            if host.protocol() != "ssh" {
                return Err(MobileError::invalid(
                    "The project's host has no SSH section.",
                ));
            }
            let target = SshTarget {
                host: host.host.data.address.clone(),
                port: host.port(),
                username: host.username().unwrap_or_default(),
            };
            let ssh = connect_resolved(&self.conn, &self.settings, target, Some(&host)).await?;
            slot.insert(ssh);
        }
        let Some((client, _)) = hosts.get(&host_id) else {
            return Err(MobileError::invalid("The host is not connected."));
        };
        let read = tokio::time::timeout(Duration::from_secs(60), projects::read_host(client))
            .await
            .map_err(|_| MobileError::invalid("The host did not answer within 60 seconds."))
            .and_then(|r| r.map_err(MobileError::from));
        match read {
            Ok(st) => Ok(ProjectSessions::from_state(
                project_id,
                &project.data.path,
                &st,
            )),
            Err(e) => {
                // The connection went away: the next refresh connects again.
                if client.is_closed()
                    && let Some((c, _)) = hosts.remove(&host_id)
                {
                    let _ = c.disconnect().await;
                }
                Err(e)
            }
        }
    }
}

#[uniffi::export]
impl ProjectsView {
    /// The Claude Code sessions in a project, read on its host (connecting it
    /// the first time, with the usual prompts). Blocks up to about a minute:
    /// call off the main thread, and only while the screen is shown.
    pub fn sessions(&self, project_id: String) -> Result<ProjectSessionsItem> {
        let id = parse_id(&project_id)?;
        let _one = self.reading.lock().expect("reading poisoned");
        if self.stopped.is_cancelled() {
            return Err(MobileError::Cancelled);
        }
        self.runtime.block_on(async {
            tokio::select! {
                r = self.read_once(id) => r.map(Into::into).map_err(|e| self.conn.map_error(e)),
                _ = self.stopped.cancelled() => Err(MobileError::Cancelled),
            }
        })
    }

    /// Reply to a prompt raised through the listener.
    pub fn answer(&self, prompt_id: u64, answer: PromptAnswer) -> bool {
        self.conn.answer(prompt_id, answer)
    }

    /// Close the SSH connections. (Not `close`: UniFFI objects already have it.)
    pub fn stop(&self) {
        self.conn.cancel_prompts();
        self.stopped.cancel();
        if let Ok(mut hosts) = self.hosts.try_lock() {
            let all: Vec<_> = hosts.drain().map(|(_, (c, _))| c).collect();
            self.runtime.spawn(async move {
                for c in all {
                    let _ = c.disconnect().await;
                }
            });
        }
    }
}

impl Drop for ProjectsView {
    fn drop(&mut self) {
        self.stop();
        // A read in flight held the lock: close what it left behind.
        let all: Vec<_> = self.hosts.get_mut().drain().map(|(_, (c, _))| c).collect();
        if !all.is_empty() {
            self.runtime.spawn(async move {
                for c in all {
                    let _ = c.disconnect().await;
                }
            });
        }
    }
}
