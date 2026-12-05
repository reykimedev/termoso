//! The Agent tab: a Claude agent that works on one host through the
//! session's SSH connection (issue #323, step 1).
//!
//! The model loop lives in `labterm-agent` without any I/O; this module
//! does the I/O. It calls the Claude Messages API with the member's own API
//! key (an `ai_key` item in their personal vault), and carries out allowed
//! tool calls over SFTP and exec channels on the existing connection.
//! Nothing is installed on the host. Commands the model writes always wait
//! for the user's answer, except for exact repeats they allowed for this
//! tab, and the built-in denylist refuses the worst outright.
//!
//! One task per open Agent tab. The webview talks to it through
//! `ai_agent_*` commands and listens on [`EVENT`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use labterm_agent::format::{self, DirEntry, ExecOutput};
use labterm_agent::{
    Agent, Answer, Assembler, Config, Decision, Delta, Host, Pending, Place, Plan, State,
    ToolResult, Turn, Usage,
};
use labterm_core::model::Host as HostItem;
use labterm_core::sftp::{EntryKind, OpenMode, Sftp};
use labterm_core::ssh::SshClient;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{DesktopError, Result};
use crate::state::AppState;

/// Everything the page needs to follow an agent.
pub const EVENT: &str = "ai-agent://event";

/// How long a model call may take before we give up on it.
const MODEL_TIMEOUT: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartForm {
    /// Terminal session whose SSH connection the agent works through.
    pub session_id: Uuid,
    /// Folder to work in; `~` or `~/...` allowed. The login's home when empty.
    #[serde(default)]
    pub folder: Option<String>,
    /// API key item; the default key when unset.
    #[serde(default)]
    pub key_id: Option<Uuid>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    pub agent_id: Uuid,
    pub folder: String,
    pub model: String,
    pub effort: String,
    pub host: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Models {
    pub default_model: &'static str,
    pub models: Vec<ModelOption>,
    pub efforts: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelOption {
    pub id: &'static str,
    pub label: &'static str,
}

/// One line of the event stream.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    agent_id: Uuid,
    #[serde(flatten)]
    event: Event,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Event {
    /// `idle`, `model` or `tools`.
    State {
        state: State,
    },
    /// Streamed text or thinking of the response.
    Delta {
        delta: Delta,
    },
    /// A tool call of the response, with the gate's decision.
    Call {
        call: Box<Pending>,
    },
    /// A call started running on the host.
    Running {
        id: String,
    },
    /// A call has its result (also for denied calls).
    Result {
        id: String,
        result: ToolResult,
    },
    /// The response is complete.
    Done {
        stop_reason: Option<String>,
        usage: Usage,
    },
    /// The model declined; the response was dropped.
    Refused {
        category: Option<String>,
    },
    Error {
        message: String,
    },
}

enum Cmd {
    Prompt(String),
    Answer { id: String, answer: Answer },
}

struct Live {
    tx: mpsc::UnboundedSender<Cmd>,
    /// Cancelled by Stop; replaced by the task once the stop is handled.
    cancel: Arc<Mutex<CancellationToken>>,
    task: tokio::task::JoinHandle<()>,
}

/// Open agents, by id.
#[derive(Default)]
pub struct AiAgents {
    live: Mutex<HashMap<Uuid, Live>>,
}

impl AiAgents {
    fn with<T>(&self, id: Uuid, f: impl FnOnce(&Live) -> T) -> Result<T> {
        let live = self.live.lock().expect("agents poisoned");
        let l = live
            .get(&id)
            .ok_or_else(|| DesktopError::not_found(format!("agent {id}")))?;
        Ok(f(l))
    }

    /// Drop every agent (vault lock, sign-out).
    pub fn close_all(&self) {
        for (_, l) in self.live.lock().expect("agents poisoned").drain() {
            l.cancel.lock().expect("cancel poisoned").cancel();
            l.task.abort();
        }
    }
}

pub fn models() -> Models {
    Models {
        default_model: labterm_agent::session::DEFAULT_MODEL,
        models: labterm_agent::session::MODELS
            .iter()
            .map(|(id, label)| ModelOption { id, label })
            .collect(),
        efforts: labterm_agent::session::EFFORTS.to_vec(),
    }
}

/// Open an agent on a session's connection.
pub async fn start<R: Runtime>(app: &AppHandle<R>, form: StartForm) -> Result<Started> {
    let state = app.state::<AppState>();
    let info = state.sessions.info(form.session_id)?;
    if info.protocol != "ssh" {
        return Err(DesktopError::invalid("the Agent needs an SSH session"));
    }
    let client = state.sessions.client(form.session_id)?;
    let store = state.store()?;
    let key = labterm_client::aikeys::secret(&store, form.key_id)?;
    let api_key = Zeroizing::new(key.data.api_key.clone());

    let sftp = Sftp::open(&client).await?;
    let home = sftp.home().to_string();
    let typed = form.folder.as_deref().map(str::trim).unwrap_or_default();
    let folder = if typed.is_empty() {
        home.clone()
    } else {
        labterm_agent::tools::folder(&home, typed)
    };
    let folder = sftp
        .canonicalize(&folder)
        .await
        .map_err(|_| DesktopError::invalid(format!("folder {folder} not found")))?;
    let entry = sftp.stat(&folder).await?;
    if entry.kind != EntryKind::Dir {
        return Err(DesktopError::invalid(format!("{folder} is not a folder")));
    }

    let os = info
        .host_id
        .and_then(|id| store.require::<HostItem>(id).ok())
        .and_then(|h| h.data.os_name);
    let user = info.target.split_once('@').map(|(u, _)| u.to_string());
    let model = form
        .model
        .or_else(|| key.data.model.clone())
        .unwrap_or_else(|| labterm_agent::session::DEFAULT_MODEL.to_string());
    let effort = form.effort.unwrap_or_else(|| "medium".to_string());
    let config = Config {
        model,
        effort,
        host: Host {
            label: info.title.clone(),
            user,
            os,
            shell: info.shell.clone(),
        },
        place: Place {
            folder: folder.clone(),
            home,
        },
        fallbacks: true,
    };
    let agent = Agent::new(config.clone()).map_err(DesktopError::invalid)?;

    let id = Uuid::new_v4();
    let (tx, rx) = mpsc::unbounded_channel();
    let cancel = Arc::new(Mutex::new(CancellationToken::new()));
    let worker = Worker {
        id,
        app: app.clone(),
        agent,
        client,
        sftp,
        api_key,
        http: http_client()?,
        cancel: cancel.clone(),
    };
    let task = tokio::spawn(worker.run(rx));
    state
        .ai_agents
        .live
        .lock()
        .expect("agents poisoned")
        .insert(id, Live { tx, cancel, task });
    Ok(Started {
        agent_id: id,
        folder,
        model: config.model,
        effort: config.effort,
        host: info.title,
    })
}

pub fn prompt(agents: &AiAgents, id: Uuid, text: String) -> Result<()> {
    agents.with(id, |l| l.tx.send(Cmd::Prompt(text)).is_ok())?;
    Ok(())
}

pub fn answer(agents: &AiAgents, id: Uuid, call_id: String, answer: Answer) -> Result<()> {
    agents.with(id, |l| {
        l.tx.send(Cmd::Answer {
            id: call_id,
            answer,
        })
        .is_ok()
    })?;
    Ok(())
}

/// Stop what runs now: the model call or the tool calls of this turn.
pub fn stop(agents: &AiAgents, id: Uuid) -> Result<()> {
    agents.with(id, |l| l.cancel.lock().expect("cancel poisoned").cancel())
}

pub fn close(agents: &AiAgents, id: Uuid) {
    if let Some(l) = agents.live.lock().expect("agents poisoned").remove(&id) {
        l.cancel.lock().expect("cancel poisoned").cancel();
        l.task.abort();
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .user_agent(concat!("Labterm/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| DesktopError::new("network", e.to_string()))
}

struct Worker<R: Runtime> {
    id: Uuid,
    app: AppHandle<R>,
    agent: Agent,
    client: Arc<SshClient>,
    sftp: Sftp,
    api_key: Zeroizing<String>,
    http: reqwest::Client,
    cancel: Arc<Mutex<CancellationToken>>,
}

/// Why a model call ended without a message.
enum CallError {
    Stopped,
    Failed(String),
}

impl<R: Runtime> Worker<R> {
    fn emit(&self, event: Event) {
        let _ = self.app.emit(
            EVENT,
            Envelope {
                agent_id: self.id,
                event,
            },
        );
    }

    fn token(&self) -> CancellationToken {
        self.cancel.lock().expect("cancel poisoned").clone()
    }

    /// A stop was handled: later work gets a fresh token.
    fn reset_token(&self) {
        let mut c = self.cancel.lock().expect("cancel poisoned");
        if c.is_cancelled() {
            *c = CancellationToken::new();
        }
    }

    fn stopped(&mut self) {
        self.agent.stop();
        self.reset_token();
        self.emit(Event::State {
            state: self.agent.state(),
        });
    }

    async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Cmd>) {
        loop {
            match self.agent.state() {
                State::Model => {
                    self.model_turn().await;
                    continue;
                }
                State::Tools => {
                    if self.run_allowed().await {
                        continue;
                    }
                }
                State::Idle => {}
            }
            // Wait for the user; a Stop while waiting on approvals ends the turn.
            let token = self.token();
            let cmd = tokio::select! {
                cmd = rx.recv() => cmd,
                () = token.cancelled() => {
                    self.stopped();
                    continue;
                }
            };
            match cmd {
                None => break,
                Some(Cmd::Prompt(text)) => {
                    self.reset_token();
                    if let Err(message) = self.agent.user(&text) {
                        self.emit(Event::Error { message });
                    }
                }
                Some(Cmd::Answer { id, answer }) => match self.agent.answer(&id, answer) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        self.emit(Event::Result {
                            id,
                            result: ToolResult {
                                content: "Denied.".into(),
                                is_error: true,
                            },
                        });
                    }
                    Err(message) => self.emit(Event::Error { message }),
                },
            }
        }
    }

    async fn model_turn(&mut self) {
        self.emit(Event::State {
            state: State::Model,
        });
        match self.call_model().await {
            Ok(msg) => match self.agent.finish(msg) {
                Ok(Turn::Done { stop_reason }) => self.emit(Event::Done {
                    stop_reason,
                    usage: self.agent.usage(),
                }),
                Ok(Turn::Refused { category }) => self.emit(Event::Refused { category }),
                Ok(Turn::Tools { calls }) => {
                    for call in calls {
                        let result = call.result.clone();
                        let id = call.id.clone();
                        self.emit(Event::Call {
                            call: Box::new(call),
                        });
                        if let Some(result) = result {
                            self.emit(Event::Result { id, result });
                        }
                    }
                }
                Err(message) => {
                    self.agent.abort_model();
                    self.emit(Event::Error { message });
                }
            },
            Err(CallError::Stopped) => {
                self.agent.abort_model();
                self.reset_token();
            }
            Err(CallError::Failed(message)) => {
                self.agent.abort_model();
                self.emit(Event::Error { message });
            }
        }
        self.emit(Event::State {
            state: self.agent.state(),
        });
    }

    async fn call_model(&self) -> std::result::Result<labterm_agent::Message, CallError> {
        let req = self.agent.request().map_err(CallError::Failed)?;
        let token = self.token();
        let work = async {
            let mut builder = self
                .http
                .post(req.url)
                .header("x-api-key", self.api_key.as_str())
                .body(req.body);
            for (k, v) in &req.headers {
                builder = builder.header(*k, v);
            }
            let resp = builder.send().await.map_err(net_error)?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(labterm_agent::stream::http_error(status.as_u16(), &body).to_string());
            }
            let mut asm = Assembler::new();
            let mut body = resp.bytes_stream();
            while let Some(chunk) = body.next().await {
                let chunk = chunk.map_err(net_error)?;
                for delta in asm.push(&chunk).map_err(|e| e.to_string())? {
                    self.emit(Event::Delta { delta });
                }
                if asm.is_done() {
                    break;
                }
            }
            asm.finish().map_err(|e| e.to_string())
        };
        tokio::select! {
            () = token.cancelled() => Err(CallError::Stopped),
            r = tokio::time::timeout(MODEL_TIMEOUT, work) => match r {
                Ok(Ok(msg)) => Ok(msg),
                Ok(Err(e)) => Err(CallError::Failed(e)),
                Err(_) => Err(CallError::Failed("the model call timed out".into())),
            },
        }
    }

    /// Carry out allowed calls that have no result yet. False when none was due.
    async fn run_allowed(&mut self) -> bool {
        let due: Vec<(String, Option<Plan>)> = self
            .agent
            .pending()
            .iter()
            .filter(|p| p.decision == Decision::Allow && p.result.is_none())
            .map(|p| (p.id.clone(), p.plan.clone()))
            .collect();
        if due.is_empty() {
            return false;
        }
        let token = self.token();
        for (id, plan) in due {
            self.emit(Event::Running { id: id.clone() });
            let result = match plan {
                None => ToolResult {
                    content: "Nothing to run.".into(),
                    is_error: true,
                },
                Some(plan) => {
                    tokio::select! {
                        () = token.cancelled() => {
                            self.stopped();
                            return true;
                        }
                        r = self.carry_out(&plan) => r,
                    }
                }
            };
            self.emit(Event::Result {
                id: id.clone(),
                result: result.clone(),
            });
            if let Err(message) = self.agent.complete(&id, result.content, result.is_error) {
                self.emit(Event::Error { message });
            }
        }
        true
    }

    async fn carry_out(&self, plan: &Plan) -> ToolResult {
        let fail = |e: String| ToolResult {
            content: e,
            is_error: true,
        };
        match plan {
            Plan::List { path } => match self.sftp.list(path).await {
                Ok(entries) => ToolResult {
                    content: format::listing(
                        path,
                        entries
                            .into_iter()
                            .map(|e| DirEntry {
                                name: e.name,
                                kind: match e.kind {
                                    EntryKind::Dir => "dir",
                                    EntryKind::File => "file",
                                    EntryKind::Symlink => "link",
                                    EntryKind::Other => "other",
                                }
                                .into(),
                                size: e.size,
                            })
                            .collect(),
                    ),
                    is_error: false,
                },
                Err(e) => fail(format!("Cannot list {path}: {e}")),
            },
            Plan::Read { path, offset, len } => {
                let read = async {
                    let file = self.sftp.open_file(path, OpenMode::Read).await?;
                    let total = file.size().await.ok();
                    let data = file.read_at(*offset, *len as usize).await?;
                    let _ = file.close().await;
                    Ok::<_, labterm_core::CoreError>((data, total))
                };
                match read.await {
                    Ok((data, total)) => ToolResult {
                        content: format::file(path, *offset, &data, total),
                        is_error: false,
                    },
                    Err(e) => fail(format!("Cannot read {path}: {e}")),
                }
            }
            Plan::Exec {
                command,
                timeout_secs,
                max_output,
            } => {
                let timeout = Duration::from_secs(u64::from(*timeout_secs));
                match self
                    .client
                    .exec_limited(command, *max_output, timeout)
                    .await
                {
                    Ok(out) => {
                        let out = ExecOutput {
                            exit_code: out.exit_code.map(i64::from),
                            signal: out.signal,
                            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                            truncated: out.truncated,
                            timed_out: out.timed_out,
                        };
                        ToolResult {
                            content: out.render(),
                            is_error: out.failed(),
                        }
                    }
                    Err(e) => fail(format!("Could not run the command: {e}")),
                }
            }
        }
    }
}

/// Network errors without the request (the URL is fixed, the key is a header).
fn net_error(e: reqwest::Error) -> String {
    if e.is_timeout() {
        "the Claude API did not answer in time".into()
    } else if e.is_connect() {
        "cannot reach the Claude API".into()
    } else {
        format!("connection to the Claude API failed: {}", e.without_url())
    }
}
