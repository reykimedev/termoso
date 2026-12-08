//! The Agent tab in the browser (issue #323): `labterm-agent`'s model loop for the page, and its
//! tool plans carried out on the SFTP session's SSH connection. The page does the HTTPS call to
//! the Claude API with the member's own key and feeds the streamed body in here.

use futures::future::{Either, select};
use js_sys::{Function, Promise};
use labterm_agent::format::{self, DirEntry, ExecOutput};
use labterm_agent::{Agent, Answer, Assembler, Config, Plan, ToolResult};
use russh::{ChannelMsg, Sig, client};
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;

use crate::Handler;
use crate::sftp::kind;
use crate::to_js;

fn js_err(e: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

fn out<T: serde::Serialize + ?Sized>(v: &T) -> Result<JsValue, JsValue> {
    to_js(v).map_err(js_err)
}

/// One Agent conversation. Every method is synchronous; the page does the I/O.
#[wasm_bindgen]
pub struct AgentSession {
    agent: Agent,
    asm: Option<Assembler>,
}

#[wasm_bindgen]
impl AgentSession {
    /// `config`: `labterm_agent::Config` as JSON (model, effort, host, place).
    #[wasm_bindgen(constructor)]
    pub fn new(config: JsValue) -> Result<AgentSession, JsValue> {
        let config: Config = serde_wasm_bindgen::from_value(config).map_err(js_err)?;
        Ok(Self {
            agent: Agent::new(config).map_err(js_err)?,
            asm: None,
        })
    }

    pub fn user(&mut self, text: &str) -> Result<(), JsValue> {
        self.agent.user(text).map_err(js_err)
    }

    /// The model call that is due: `{ url, headers: [[name, value]], body }`, without the key.
    pub fn request(&mut self) -> Result<JsValue, JsValue> {
        let req = self.agent.request().map_err(js_err)?;
        self.asm = Some(Assembler::new());
        out(&req)
    }

    /// Feed a chunk of the streamed body; returns the deltas to show.
    pub fn push(&mut self, chunk: &[u8]) -> Result<JsValue, JsValue> {
        let asm = self
            .asm
            .as_mut()
            .ok_or_else(|| js_err("no model call is running"))?;
        let deltas = asm.push(chunk).map_err(js_err)?;
        out(&deltas)
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.asm.as_ref().is_some_and(Assembler::is_done)
    }

    /// The response is complete: returns the turn (`done`, `refused` or `tools` with calls).
    pub fn finish(&mut self) -> Result<JsValue, JsValue> {
        let asm = self
            .asm
            .take()
            .ok_or_else(|| js_err("no model call is running"))?;
        let msg = asm.finish().map_err(js_err)?;
        let turn = self.agent.finish(msg).map_err(js_err)?;
        out(&turn)
    }

    #[wasm_bindgen(js_name = abortModel)]
    pub fn abort_model(&mut self) {
        self.asm = None;
        self.agent.abort_model();
    }

    /// The user's answer on an approval card (`once`, `session`, `deny`): the plan to run, or null.
    pub fn answer(&mut self, id: &str, answer: JsValue) -> Result<JsValue, JsValue> {
        let answer: Answer = serde_wasm_bindgen::from_value(answer).map_err(js_err)?;
        let plan = self.agent.answer(id, answer).map_err(js_err)?;
        out(&plan)
    }

    pub fn complete(&mut self, id: &str, content: String, is_error: bool) -> Result<(), JsValue> {
        self.agent.complete(id, content, is_error).map_err(js_err)
    }

    pub fn stop(&mut self) {
        self.asm = None;
        self.agent.stop();
    }

    /// `idle`, `model` or `tools`.
    pub fn state(&self) -> Result<JsValue, JsValue> {
        out(&self.agent.state())
    }

    pub fn pending(&self) -> Result<JsValue, JsValue> {
        out(self.agent.pending())
    }

    pub fn usage(&self) -> Result<JsValue, JsValue> {
        out(&self.agent.usage())
    }

    /// The message for a failed HTTP call to the API.
    #[wasm_bindgen(js_name = httpError)]
    pub fn http_error(status: u16, body: &str) -> String {
        labterm_agent::stream::http_error(status, body).to_string()
    }

    /// `{ defaultModel, models: [{ id, label }], efforts }`.
    pub fn models() -> Result<JsValue, JsValue> {
        use labterm_agent::session::{DEFAULT_MODEL, EFFORTS, MODELS};
        let models: Vec<_> = MODELS
            .iter()
            .map(|(id, label)| serde_json::json!({"id": id, "label": label}))
            .collect();
        out(&serde_json::json!({
            "defaultModel": DEFAULT_MODEL,
            "models": models,
            "efforts": EFFORTS,
        }))
    }

    /// The folder the user typed, made absolute (`~` is `home`).
    #[wasm_bindgen(js_name = resolveFolder)]
    pub fn resolve_folder(home: &str, typed: &str) -> String {
        labterm_agent::tools::folder(home, typed)
    }
}

fn fail(e: String) -> ToolResult {
    ToolResult {
        content: e,
        is_error: true,
    }
}

pub(crate) async fn carry_out(
    sftp: &SftpSession,
    handle: &client::Handle<Handler>,
    plan: Plan,
) -> ToolResult {
    match plan {
        Plan::List { path } => match sftp.read_dir(path.clone()).await {
            Ok(dir) => ToolResult {
                content: format::listing(
                    &path,
                    dir.map(|e| {
                        let m = e.metadata();
                        let k = match kind(m.file_type()) {
                            "symlink" => "link",
                            k => k,
                        };
                        DirEntry {
                            name: e.file_name(),
                            kind: k.into(),
                            size: m.size,
                        }
                    })
                    .collect(),
                ),
                is_error: false,
            },
            Err(e) => fail(format!("Cannot list {path}: {e}")),
        },
        Plan::Read { path, offset, len } => {
            let read = async {
                let total = sftp.metadata(path.clone()).await?.size;
                let mut f = sftp.open(path.clone()).await?;
                f.seek(std::io::SeekFrom::Start(offset)).await?;
                let mut data = Vec::new();
                (&mut f).take(len).read_to_end(&mut data).await?;
                Ok::<_, Box<dyn std::error::Error>>((data, total))
            };
            match read.await {
                Ok((data, total)) => ToolResult {
                    content: format::file(&path, offset, &data, total),
                    is_error: false,
                },
                Err(e) => fail(format!("Cannot read {path}: {e}")),
            }
        }
        Plan::Exec {
            command,
            timeout_secs,
            max_output,
        } => match exec(handle, &command, max_output, timeout_secs).await {
            Ok(out) => ToolResult {
                content: out.render(),
                is_error: out.failed(),
            },
            Err(e) => fail(format!("Could not run the command: {e}")),
        },
    }
}

/// Runs `command` without a PTY, keeping at most `max` bytes of each stream, stopped after
/// `timeout_secs`. Same as the desktop's `SshClient::exec_limited`.
pub(crate) async fn exec(
    handle: &client::Handle<Handler>,
    command: &str,
    max: usize,
    timeout_secs: u32,
) -> Result<ExecOutput, russh::Error> {
    let mut ch = handle.channel_open_session().await?;
    ch.exec(true, command).await?;
    ch.eof().await?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut o = ExecOutput::default();
    let keep = |buf: &mut Vec<u8>, data: &[u8], cut: &mut bool| {
        let room = max.saturating_sub(buf.len());
        if data.len() > room {
            *cut = true;
        }
        buf.extend_from_slice(&data[..data.len().min(room)]);
    };
    let timed_out = {
        let collect = async {
            while let Some(msg) = ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => keep(&mut stdout, &data, &mut o.truncated),
                    ChannelMsg::ExtendedData { data, .. } => {
                        keep(&mut stderr, &data, &mut o.truncated)
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        o.exit_code = Some(i64::from(exit_status))
                    }
                    ChannelMsg::ExitSignal { signal_name, .. } => {
                        o.signal = Some(format!("{signal_name:?}"))
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        };
        let timer = sleep(timeout_secs.saturating_mul(1000));
        matches!(
            select(Box::pin(collect), Box::pin(timer)).await,
            Either::Right(_)
        )
    };
    if timed_out {
        o.timed_out = true;
        let _ = ch.signal(Sig::TERM).await;
        let _ = ch.close().await;
    }
    o.stdout = String::from_utf8_lossy(&stdout).into_owned();
    o.stderr = String::from_utf8_lossy(&stderr).into_owned();
    Ok(o)
}

/// `setTimeout` as a future (no tokio timer in the browser).
async fn sleep(ms: u32) {
    let p = Promise::new(&mut |resolve, _| {
        let g = js_sys::global();
        if let Ok(f) = js_sys::Reflect::get(&g, &"setTimeout".into())
            && let Ok(f) = f.dyn_into::<Function>()
        {
            let _ = f.call2(&g, &resolve, &JsValue::from(ms));
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}
