//! SFTP over the same relay and the same checks as the shell: the host key must match a pin
//! before anything is sent, then the `sftp` subsystem runs on its own SSH connection.
//!
//! Names in a listing come from the server and are not trusted: one that is not a plain file
//! name (empty, `.`, `..`, or with a `/`, `\` or NUL in it) is left out, so it can never become
//! part of a path on this side.

use std::rc::Rc;

use js_sys::{Function, Promise, Uint8Array};
use russh::client;
use russh_sftp::client::SftpSession;
use russh_sftp::client::fs::Metadata;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

use crate::{Established, Handler, Options, establish, to_js, transport};
use labterm_agent::Plan;

/// Chunks handed to the page while downloading.
const CHUNK: usize = 256 * 1024;

#[derive(Serialize)]
pub struct Entry {
    name: String,
    path: String,
    kind: &'static str,
    size: Option<u64>,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    user: Option<String>,
    group: Option<String>,
    mtime: Option<u32>,
    atime: Option<u32>,
    link_target: Option<String>,
    target_kind: Option<&'static str>,
}

pub(crate) fn kind(t: FileType) -> &'static str {
    match t {
        FileType::Dir => "dir",
        FileType::File => "file",
        FileType::Symlink => "symlink",
        FileType::Other => "other",
    }
}

/// A plain file name, safe to join onto a path on either side.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}

/// `dir` + `name` with one `/` between them.
pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn entry(name: String, path: String, m: &Metadata) -> Entry {
    Entry {
        name,
        path,
        kind: kind(m.file_type()),
        size: m.size,
        // Permission bits only; the type is in `kind`.
        mode: m.permissions.map(|p| p & 0o7777),
        uid: m.uid,
        gid: m.gid,
        user: m.user.clone(),
        group: m.group.clone(),
        mtime: m.mtime,
        atime: m.atime,
        link_target: None,
        target_kind: None,
    }
}

fn err(e: impl std::fmt::Display) -> JsValue {
    let e = js_sys::Error::new(&e.to_string());
    let _ = js_sys::Reflect::set(&e, &"kind".into(), &"sftp".into());
    e.into()
}

struct Inner {
    sftp: SftpSession,
    // Keeps the SSH connection open for as long as the SFTP session lives; the Agent also runs
    // commands on it.
    handle: client::Handle<Handler>,
    // Jump hosts under it; dropped after it.
    _jumps: Vec<client::Handle<Handler>>,
}

/// An open SFTP session. Every method returns a promise.
#[wasm_bindgen]
pub struct Sftp {
    inner: Rc<Inner>,
}

fn run<F, T>(inner: &Rc<Inner>, f: impl FnOnce(Rc<Inner>) -> F) -> Promise
where
    F: std::future::Future<Output = Result<T, JsValue>> + 'static,
    T: Serialize,
{
    let fut = f(inner.clone());
    future_to_promise(async move {
        let v = fut.await?;
        to_js(&v).map_err(err)
    })
}

#[wasm_bindgen]
impl Sftp {
    /// The directory the server starts in (usually the user's home).
    pub fn home(&self) -> Promise {
        run(&self.inner, |i| async move {
            i.sftp.canonicalize(".").await.map_err(err)
        })
    }

    /// The entries of `path`, links resolved one level for their target's kind.
    pub fn list(&self, path: String) -> Promise {
        run(&self.inner, |i| async move {
            let dir = i.sftp.canonicalize(path).await.map_err(err)?;
            let mut out = Vec::new();
            for e in i.sftp.read_dir(dir.clone()).await.map_err(err)? {
                let name = e.file_name();
                if !safe_name(&name) {
                    continue;
                }
                let path = join(&dir, &name);
                let mut item = entry(name, path.clone(), &e.metadata());
                if item.kind == "symlink" {
                    item.link_target = i.sftp.read_link(path.clone()).await.ok();
                    item.target_kind = i
                        .sftp
                        .metadata(path)
                        .await
                        .ok()
                        .map(|m| kind(m.file_type()));
                }
                out.push(item);
            }
            Ok((dir, out))
        })
    }

    pub fn stat(&self, path: String) -> Promise {
        run(&self.inner, |i| async move {
            let m = i.sftp.symlink_metadata(path.clone()).await.map_err(err)?;
            let name = path.rsplit('/').next().unwrap_or_default().to_string();
            Ok(entry(name, path, &m))
        })
    }

    pub fn mkdir(&self, path: String) -> Promise {
        run(&self.inner, |i| async move {
            i.sftp.create_dir(path).await.map_err(err)
        })
    }

    pub fn rename(&self, from: String, to: String) -> Promise {
        run(&self.inner, |i| async move {
            i.sftp.rename(from, to).await.map_err(err)
        })
    }

    #[wasm_bindgen(js_name = removeFile)]
    pub fn remove_file(&self, path: String) -> Promise {
        run(&self.inner, |i| async move {
            i.sftp.remove_file(path).await.map_err(err)
        })
    }

    #[wasm_bindgen(js_name = removeDir)]
    pub fn remove_dir(&self, path: String) -> Promise {
        run(&self.inner, |i| async move {
            i.sftp.remove_dir(path).await.map_err(err)
        })
    }

    pub fn chmod(&self, path: String, mode: u32) -> Promise {
        run(&self.inner, |i| async move {
            let attrs = FileAttributes {
                permissions: Some(mode & 0o7777),
                ..FileAttributes::empty()
            };
            i.sftp.set_metadata(path, attrs).await.map_err(err)
        })
    }

    /// Reads `path` and hands it to `on_chunk(Uint8Array)` piece by piece; resolves with the size.
    pub fn download(&self, path: String, on_chunk: Function) -> Promise {
        run(&self.inner, |i| async move {
            let mut f = i.sftp.open(path).await.map_err(err)?;
            let mut buf = vec![0u8; CHUNK];
            let mut total: u64 = 0;
            loop {
                let n = f.read(&mut buf).await.map_err(err)?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                let chunk = Uint8Array::from(&buf[..n]);
                on_chunk.call1(&JsValue::NULL, &chunk)?;
            }
            Ok(total)
        })
    }

    /// Writes one piece of an upload: the first (`append` false) creates or truncates `path`.
    pub fn upload(&self, path: String, data: Vec<u8>, append: bool) -> Promise {
        run(&self.inner, |i| async move {
            let flags = if append {
                OpenFlags::WRITE | OpenFlags::APPEND
            } else {
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
            };
            let mut f = i.sftp.open_with_flags(path, flags).await.map_err(err)?;
            f.write_all(&data).await.map_err(err)?;
            f.shutdown().await.map_err(err)?;
            Ok(data.len())
        })
    }

    /// Wake-on-LAN through this connection's host: sends the magic packet for `mac` from there
    /// (`wakeonlan`, else Python), since a browser can't send UDP. The values are checked and the
    /// command built here, as on the desktop (`labterm_core::wol::remote_command`).
    #[wasm_bindgen(js_name = wakeOnLan)]
    pub fn wake_on_lan(
        &self,
        mac: String,
        broadcast: Option<String>,
        port: Option<u16>,
    ) -> Promise {
        run(&self.inner, |i| async move {
            let broadcast =
                crate::wol_command::parse_broadcast(broadcast.as_deref()).map_err(err)?;
            let command = crate::wol_command::remote_command(&mac, broadcast, port).map_err(err)?;
            let out = crate::agent::exec(&i.handle, &command, 4096, 30)
                .await
                .map_err(err)?;
            if out.timed_out {
                return Err(err("Sending the Wake-on-LAN packet timed out."));
            }
            if out.exit_code.is_some_and(|c| c != 0) {
                return Err(err(format!(
                    "Sending the Wake-on-LAN packet failed: {}",
                    out.stderr.trim()
                )));
            }
            Ok(true)
        })
    }

    /// Carry out one Agent tool plan (`labterm_agent::Plan` as JSON) on this connection.
    /// Resolves with `{ content, is_error }` for the model; failures are results, not rejections.
    #[wasm_bindgen(js_name = agentRun)]
    pub fn agent_run(&self, plan: JsValue) -> Promise {
        let plan: Result<Plan, _> = serde_wasm_bindgen::from_value(plan);
        run(&self.inner, |i| async move {
            let plan = plan.map_err(err)?;
            Ok(crate::agent::carry_out(&i.sftp, &i.handle, plan).await)
        })
    }

    /// What the host runs of tmux and Claude Code, and its Claude Code sessions, with the
    /// read-only list script (`labterm_agent::claude_code`, docs/CLAUDE_CODE.md).
    #[wasm_bindgen(js_name = claudeCodeList)]
    pub fn claude_code_list(&self) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_agent::claude_code as cc;
            let out = crate::agent::exec(
                &i.handle,
                &cc::list_script(),
                cc::MAX_OUTPUT,
                cc::LIST_TIMEOUT_SECS as u32,
            )
            .await
            .map_err(err)?;
            if out.timed_out {
                return Err(err(format!(
                    "The host did not list its sessions within {} seconds.",
                    cc::LIST_TIMEOUT_SECS
                )));
            }
            Ok(cc::parse_list(&out.stdout))
        })
    }

    /// Read a Kubernetes cluster with the read-only kubectl script (labterm_dash::kubectl) on
    /// this connection's host. `now` is the browser's clock in milliseconds, for ages.
    #[wasm_bindgen(js_name = kubeRead)]
    pub fn kube_read(
        &self,
        context: Option<String>,
        namespaces: Vec<String>,
        source: String,
        now: f64,
    ) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::{kube, kubectl};
            let cmd = kubectl::script(context.as_deref(), &namespaces).map_err(err)?;
            let out = crate::agent::exec(&i.handle, &cmd, kubectl::MAX_OUTPUT, 60)
                .await
                .map_err(err)?;
            if out.timed_out {
                return Err(err("kubectl did not answer within 60 seconds"));
            }
            if out.truncated {
                return Err(err(
                    "the cluster is too large to read at once; limit it to some namespaces",
                ));
            }
            let snap = kubectl::parse(&out.stdout).map_err(err)?;
            Ok(kube::render(&snap, &source, (now / 1000.0) as i64))
        })
    }

    /// Every kind the cluster lists (`kubectl api-resources`), for the resources browser.
    #[wasm_bindgen(js_name = kubeKinds)]
    pub fn kube_kinds(&self, context: Option<String>) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::resources;
            let cmd = resources::kubectl_kinds_script(context.as_deref()).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            resources::kubectl_kinds(&out).map_err(err)
        })
    }

    /// One kind (a `labterm_dash::resources::Kind`) as `kubectl get -o wide` shows it, as
    /// `{ table, notes }`.
    #[wasm_bindgen(js_name = kubeList)]
    pub fn kube_list(
        &self,
        context: Option<String>,
        namespaces: Vec<String>,
        kind: JsValue,
    ) -> Promise {
        let kind: Result<labterm_dash::resources::Kind, _> = serde_wasm_bindgen::from_value(kind);
        run(&self.inner, |i| async move {
            use labterm_dash::resources;
            let kind = kind.map_err(err)?;
            let cmd = resources::kubectl_list_script(context.as_deref(), &kind, &namespaces)
                .map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            let table = resources::kubectl_table(&kind, &out).map_err(err)?;
            Ok(KubeList {
                table,
                notes: Vec::new(),
            })
        })
    }

    /// One object as YAML; a Secret's values only when `reveal`.
    #[wasm_bindgen(js_name = kubeGet)]
    pub fn kube_get(
        &self,
        context: Option<String>,
        kind: JsValue,
        namespace: Option<String>,
        name: String,
        reveal: bool,
    ) -> Promise {
        let kind: Result<labterm_dash::resources::Kind, _> = serde_wasm_bindgen::from_value(kind);
        run(&self.inner, |i| async move {
            use labterm_dash::resources;
            let kind = kind.map_err(err)?;
            let cmd = resources::kubectl_object_script(
                context.as_deref(),
                &kind,
                namespace.as_deref(),
                &name,
            )
            .map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            resources::kubectl_object(&out, reveal).map_err(err)
        })
    }

    /// Alertmanager and VictoriaLogs Services among `kubectl get services -A`, for the kinds
    /// in `look` (`labterm_dash::tools::find`).
    #[wasm_bindgen(js_name = kubeTools)]
    pub fn kube_tools(&self, context: Option<String>, look: Vec<String>) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::tools;
            let cmd = tools::kubectl_services_script(context.as_deref()).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            let body = tools::kubectl_raw(&out).map_err(err)?;
            let found = tools::find(body.as_bytes()).map_err(err)?;
            Ok(found
                .into_iter()
                .filter(|t| look.contains(&t.kind))
                .collect::<Vec<_>>())
        })
    }

    /// The host's Docker engine as a dashboard (its Docker section): the Engine API over SSH
    /// streams to the socket, or the `docker` CLI when `source` is `cli`. `now` is ms.
    #[wasm_bindgen(js_name = dockerRead)]
    #[allow(clippy::too_many_arguments)]
    pub fn docker_read(
        &self,
        source: String,
        socket: Option<String>,
        sudo: bool,
        project: Option<String>,
        host: String,
        now: f64,
    ) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::docker;
            let now = (now / 1000.0) as i64;
            let project = project.filter(|p| !p.is_empty());
            if source == "cli" {
                let cmd = docker::cli_script(sudo, project.as_deref()).map_err(err)?;
                let out = crate::agent::exec(&i.handle, &cmd, docker::MAX_OUTPUT, 60)
                    .await
                    .map_err(err)?;
                if out.timed_out {
                    return Err(err("docker did not answer within 60 seconds"));
                }
                let inputs = docker::cli_parse(&out.stdout, project.as_deref()).map_err(err)?;
                return Ok(docker::render(
                    &inputs,
                    &format!("docker CLI on {host}"),
                    now,
                ));
            }
            let socket = socket
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| docker::DEFAULT_SOCKET.to_owned());
            if !docker::valid_socket(&socket) {
                return Err(err(format!("not a socket path: {socket}")));
            }
            let mut inputs = docker::Inputs::for_project(project.as_deref());
            for r in docker::api_requests(project.as_deref()).map_err(err)? {
                let ch = docker_send(&i.handle, &socket, &r.path).await?;
                let resp = docker_answer(ch).await?;
                inputs.add(r.part, resp.status, &resp.body).map_err(err)?;
            }
            for batch in inputs.running_ids().chunks(20) {
                let mut open = Vec::new();
                for id in batch {
                    let path = docker::stats_path(id).map_err(err)?;
                    if let Ok(ch) = docker_send(&i.handle, &socket, &path).await {
                        open.push((id.clone(), ch));
                    }
                }
                for (id, ch) in open {
                    if let Ok(r) = docker_answer(ch).await {
                        inputs.add_stats(&id, r.status, &r.body);
                    }
                }
            }
            Ok(docker::render(
                &inputs,
                &format!("Docker API on {host}"),
                now,
            ))
        })
    }

    /// What the Policies view reads (kubectl on the host), unparsed: hand it to
    /// [`policy_render`], [`policy_sources`] and [`policy_reach`], which parse it on demand so
    /// the explorer needs no second read.
    #[wasm_bindgen(js_name = kubePolicyRead)]
    pub fn kube_policy_read(&self, context: Option<String>, namespaces: Vec<String>) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::policies;
            let cmd = policies::kubectl_script(context.as_deref(), &namespaces).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            // Parse once here so a bad answer fails the read, not the explorer later.
            policies::kubectl_parse(&out).map_err(err)?;
            Ok(out)
        })
    }

    /// Network policies and Kyverno (kubectl on the host), as a dashboard.
    #[wasm_bindgen(js_name = kubePolicies)]
    pub fn kube_policies(
        &self,
        context: Option<String>,
        namespaces: Vec<String>,
        source: String,
    ) -> Promise {
        run(&self.inner, |i| async move {
            use labterm_dash::policies;
            let cmd = policies::kubectl_script(context.as_deref(), &namespaces).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            let inputs = policies::kubectl_parse(&out).map_err(err)?;
            Ok(policies::render(&inputs, &source))
        })
    }

    /// Alertmanager's alerts through the service proxy (`kubectl get --raw`), as a dashboard.
    #[wasm_bindgen(js_name = kubeAlerts)]
    pub fn kube_alerts(
        &self,
        context: Option<String>,
        tool: JsValue,
        source: String,
        now: f64,
    ) -> Promise {
        let tool: Result<labterm_dash::tools::Tool, _> = serde_wasm_bindgen::from_value(tool);
        run(&self.inner, |i| async move {
            use labterm_dash::tools;
            let tool = tool.map_err(err)?;
            let path = tool.proxy_path("", tools::ALERTS_PATH).map_err(err)?;
            let cmd = tools::kubectl_raw_script(context.as_deref(), &path).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            let body = tools::kubectl_raw(&out).map_err(err)?;
            tools::alerts(body.as_bytes(), &source, (now / 1000.0) as i64).map_err(err)
        })
    }

    /// A LogsQL query on VictoriaLogs through the service proxy, as a dashboard.
    #[wasm_bindgen(js_name = kubeLogs)]
    pub fn kube_logs(
        &self,
        context: Option<String>,
        tool: JsValue,
        query: String,
        range: String,
        source: String,
    ) -> Promise {
        let tool: Result<labterm_dash::tools::Tool, _> = serde_wasm_bindgen::from_value(tool);
        run(&self.inner, |i| async move {
            use labterm_dash::tools;
            let tool = tool.map_err(err)?;
            let sub = tools::logs_path(&query, &range).map_err(err)?;
            let path = tool.proxy_path("", &sub).map_err(err)?;
            let cmd = tools::kubectl_raw_script(context.as_deref(), &path).map_err(err)?;
            let out = kube_exec(&i.handle, &cmd).await?;
            let body = tools::kubectl_raw(&out).map_err(err)?;
            tools::logs(body.as_bytes(), &source).map_err(err)
        })
    }

    pub fn close(&self) -> Promise {
        run(
            &self.inner,
            |i| async move { i.sftp.close().await.map_err(err) },
        )
    }
}

/// One page of a kind, like the desktop's `ResourceList`.
#[derive(Serialize)]
struct KubeList {
    table: labterm_dash::model::Table,
    notes: Vec<String>,
}

/// Opens an SSH stream to the Docker socket and sends one `GET`.
async fn docker_send(
    handle: &client::Handle<Handler>,
    socket: &str,
    path: &str,
) -> Result<russh::Channel<client::Msg>, JsValue> {
    let ch = handle
        .channel_open_direct_streamlocal(socket)
        .await
        .map_err(|e| {
            err(format!(
                "could not open the Docker socket {socket} over SSH ({e}); is the user in the docker group?"
            ))
        })?;
    let req = labterm_dash::http::get("docker", path, None);
    ch.data(&req[..]).await.map_err(err)?;
    Ok(ch)
}

/// Reads one HTTP answer from a [`docker_send`] stream.
async fn docker_answer(
    mut ch: russh::Channel<client::Msg>,
) -> Result<labterm_dash::http::Response, JsValue> {
    use labterm_dash::http;
    let mut buf = Vec::new();
    loop {
        if let Some((resp, _)) = http::parse(&buf, false).map_err(err)? {
            let _ = ch.close().await;
            return Ok(resp);
        }
        match ch.wait().await {
            Some(russh::ChannelMsg::Data { data }) => {
                if buf.len() + data.len() > http::MAX_RESPONSE {
                    return Err(err("the Docker answer is too large"));
                }
                buf.extend_from_slice(&data);
            }
            Some(russh::ChannelMsg::Eof | russh::ChannelMsg::Close) | None => {
                return http::parse(&buf, true)
                    .map_err(err)?
                    .map(|(r, _)| r)
                    .ok_or_else(|| err("the Docker engine closed the stream"));
            }
            Some(_) => {}
        }
    }
}

/// Runs one read-only kubectl script with the dashboard's limits.
async fn kube_exec(handle: &client::Handle<Handler>, cmd: &str) -> Result<String, JsValue> {
    let out = crate::agent::exec(handle, cmd, labterm_dash::kubectl::MAX_OUTPUT, 60)
        .await
        .map_err(err)?;
    if out.timed_out {
        return Err(err("kubectl did not answer within 60 seconds"));
    }
    if out.truncated {
        return Err(err(
            "the answer is too large to read at once; limit the cluster to some namespaces",
        ));
    }
    Ok(out.stdout)
}

/// Opens an SFTP session: the same options as `connect` (relay URL, host, pins, auth).
#[wasm_bindgen(js_name = connectSftp)]
pub async fn connect_sftp(
    options: JsValue,
    on_event: Function,
    prompt: Option<Function>,
) -> Result<Sftp, JsValue> {
    let o: Options =
        serde_wasm_bindgen::from_value(options).map_err(|e| transport(format!("options: {e}")))?;
    let Established { handle, jumps } = establish(&o, &on_event, prompt.as_ref()).await?;
    let ch = handle.channel_open_session().await.map_err(transport)?;
    ch.request_subsystem(true, "sftp")
        .await
        .map_err(transport)?;
    let sftp = SftpSession::new(ch.into_stream())
        .await
        .map_err(|e| transport(format!("sftp: {e}")))?;
    Ok(Sftp {
        inner: Rc::new(Inner {
            sftp,
            handle,
            _jumps: jumps,
        }),
    })
}

/// Reads a cluster tool setting (`labterm_dash::tools::parse_spec`): `null` = look for it by
/// name, `{ off: true }`, or `{ off: false, tool }` with the Service.
#[wasm_bindgen(js_name = clusterToolSpec)]
pub fn cluster_tool_spec(kind: &str, spec: &str) -> Result<JsValue, JsValue> {
    use labterm_dash::tools::{Spec, parse_spec};
    #[derive(Serialize)]
    struct Parsed {
        off: bool,
        tool: Option<labterm_dash::tools::Tool>,
    }
    let parsed = match parse_spec(kind, spec).map_err(err)? {
        Spec::Find => return Ok(JsValue::NULL),
        Spec::Off => Parsed {
            off: true,
            tool: None,
        },
        Spec::Service(t) => Parsed {
            off: false,
            tool: Some(t),
        },
    };
    to_js(&parsed).map_err(err)
}

/// The Policies view from a [`Sftp::kube_policy_read`] answer.
#[wasm_bindgen(js_name = policyRender)]
pub fn policy_render(raw: &str, source: &str) -> Result<JsValue, JsValue> {
    use labterm_dash::policies;
    let inputs = policies::kubectl_parse(raw).map_err(err)?;
    to_js(&policies::render(&inputs, source)).map_err(err)
}

/// The policy explorer's source picker options from a [`Sftp::kube_policy_read`] answer.
#[wasm_bindgen(js_name = policySources)]
pub fn policy_sources(raw: &str) -> Result<JsValue, JsValue> {
    let inputs = labterm_dash::policies::kubectl_parse(raw).map_err(err)?;
    to_js(&labterm_dash::reach::source_options(&inputs)).map_err(err)
}

/// What `source` may reach, or what may reach it (`direction`: `outgoing` / `incoming`).
#[wasm_bindgen(js_name = policyReach)]
pub fn policy_reach(
    raw: &str,
    source: JsValue,
    direction: JsValue,
    label: &str,
) -> Result<JsValue, JsValue> {
    use labterm_dash::reach;
    let source: reach::Source = serde_wasm_bindgen::from_value(source).map_err(err)?;
    let direction: reach::Direction = serde_wasm_bindgen::from_value(direction).map_err(err)?;
    let inputs = labterm_dash::policies::kubectl_parse(raw).map_err(err)?;
    to_js(&reach::explore(&inputs, &source, direction, label).map_err(err)?).map_err(err)
}

/// The contexts of a kubeconfig (labterm_dash::kubeconfig), for the import dialog. Nothing in
/// the file runs.
#[wasm_bindgen(js_name = kubeconfigParse)]
pub fn kubeconfig_parse(text: &str) -> Result<JsValue, JsValue> {
    if text.len() > 4 * 1024 * 1024 {
        return Err(err("That file is too large for a kubeconfig."));
    }
    let found = labterm_dash::kubeconfig::parse(text).map_err(err)?;
    to_js(&found).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_the_server_stay_names() {
        for bad in ["", ".", "..", "../x", "a/b", "..\\x", "a\0b"] {
            assert!(!safe_name(bad), "{bad:?}");
        }
        for good in ["file.txt", "..hidden", "a b", "ü.txt"] {
            assert!(safe_name(good), "{good:?}");
        }
        assert_eq!(join("/home/u", "x"), "/home/u/x");
        assert_eq!(join("/", "x"), "/x");
    }
}

/// The Claude Code sessions of `state` (from `claudeCodeList`) working in `path`.
#[wasm_bindgen(js_name = claudeCodeInProject)]
pub fn claude_code_in_project(state: JsValue, path: &str) -> Result<JsValue, JsValue> {
    let st: labterm_agent::claude_code::HostState =
        serde_wasm_bindgen::from_value(state).map_err(err)?;
    to_js(&st.in_project(path)).map_err(err)
}

/// Checks a project folder (absolute or `~/…`); throws the reason when it is not one.
#[wasm_bindgen(js_name = claudeCodeCheckPath)]
pub fn claude_code_check_path(path: &str) -> Result<(), JsValue> {
    labterm_agent::claude_code::check_path(path).map_err(err)
}

/// What to type into a new terminal to start Claude Code in `path`, in a tmux session named
/// from `label` and the random `nonce`.
#[wasm_bindgen(js_name = claudeCodeStart)]
pub fn claude_code_start(path: &str, label: &str, nonce: u32) -> Result<String, JsValue> {
    use labterm_agent::claude_code as cc;
    cc::start_command(path, &cc::session_name(label, nonce)).map_err(err)
}

/// What to type to open a listed session; throws for one Labterm cannot open.
#[wasm_bindgen(js_name = claudeCodeAttach)]
pub fn claude_code_attach(session: JsValue) -> Result<String, JsValue> {
    use labterm_agent::claude_code as cc;
    let s: cc::Session = serde_wasm_bindgen::from_value(session).map_err(err)?;
    cc::attach_command(&s)
        .ok_or_else(|| err("This session runs in a terminal Labterm cannot open."))
}
