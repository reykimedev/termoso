//! Docker dashboards: containers and Compose stacks of one engine, read-only.
//!
//! Two sources fill the same [`Inputs`]: the Engine API (the caller sends [`api_requests`]
//! through an SSH stream to the engine's socket, then [`stats_path`] for each running
//! container) and the `docker` CLI over SSH ([`cli_script`] / [`cli_parse`]). Compose stacks
//! come from the `com.docker.compose.*` labels, so no Compose CLI is needed.
//!
//! Nothing here builds a request that changes the engine.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::quantity::{fmt_bytes, fmt_percent};
use crate::time::fmt_age;
use crate::{Error, Result};

/// The socket when the section names none.
pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";
/// Running containers whose stats are read per refresh; the rest show no CPU or memory.
pub const MAX_STATS: usize = 60;
/// Largest CLI output accepted.
pub const MAX_OUTPUT: usize = 32 * 1024 * 1024;

const PROJECT: &str = "com.docker.compose.project";
const SERVICE: &str = "com.docker.compose.service";
const CONFIG_FILES: &str = "com.docker.compose.project.config_files";
const WORKING_DIR: &str = "com.docker.compose.project.working_dir";

/// A Compose project name as Compose allows it (lowercase letters, digits, `-`, `_`).
pub fn valid_project(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A socket path: absolute, no `..`, nothing a shell or an SSH request would choke on.
pub fn valid_socket(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 256
        && !p.split('/').any(|s| s == "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-@".contains(&b))
}

/// One list the dashboard reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    Info,
    Containers,
    Disk,
}

/// One `GET` to the engine and what its answer is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub part: Part,
    pub path: String,
}

/// The reads for one refresh; with `project`, only that Compose project's containers.
pub fn api_requests(project: Option<&str>) -> Result<Vec<Request>> {
    let mut containers = "/containers/json?all=1".to_owned();
    if let Some(p) = project.filter(|p| !p.is_empty()) {
        if !valid_project(p) {
            return Err(Error::Invalid(format!("not a Compose project name: {p}")));
        }
        // filters={"label":["com.docker.compose.project=<p>"]}, URL-encoded.
        containers.push_str(&format!(
            "&filters=%7B%22label%22%3A%5B%22{}%3D{p}%22%5D%7D",
            PROJECT
        ));
    }
    Ok(vec![
        Request {
            part: Part::Info,
            path: "/info".into(),
        },
        Request {
            part: Part::Containers,
            path: containers,
        },
        Request {
            part: Part::Disk,
            path: "/system/df".into(),
        },
    ])
}

/// One container's stats, one sample (`stream=false` waits for the second reading, so CPU
/// can be worked out).
pub fn stats_path(id: &str) -> Result<String> {
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid(format!("not a container id: {id}")));
    }
    Ok(format!("/containers/{id}/stats?stream=false"))
}

#[derive(Debug, Clone, Default)]
struct Container {
    id: String,
    name: String,
    image: String,
    state: String,
    status: String,
    labels: BTreeMap<String, String>,
    ports: String,
    created: Option<i64>,
    cpu: Option<f64>,
    mem: Option<f64>,
    mem_limit: Option<f64>,
    net: Option<(f64, f64)>,
}

impl Container {
    fn health(&self) -> &'static str {
        let s = &self.status;
        if s.contains("(unhealthy)") {
            "unhealthy"
        } else if s.contains("(healthy)") {
            "healthy"
        } else if s.contains("(health: starting)") {
            "starting"
        } else {
            ""
        }
    }

    fn exit_code(&self) -> Option<i64> {
        let rest = self.status.strip_prefix("Exited (")?;
        rest.split(')').next()?.trim().parse().ok()
    }

    fn row_state(&self) -> State {
        match (self.state.as_str(), self.health()) {
            (_, "unhealthy") => State::Failing,
            ("running", "starting") => State::Warning,
            ("running", _) => State::Ok,
            ("restarting", _) => State::Warning,
            ("dead", _) => State::Failing,
            ("exited", _) if self.exit_code().is_some_and(|c| c != 0) => State::Warning,
            _ => State::Unknown,
        }
    }

    fn project(&self) -> &str {
        self.labels.get(PROJECT).map(String::as_str).unwrap_or("")
    }

    fn service(&self) -> &str {
        self.labels.get(SERVICE).map(String::as_str).unwrap_or("")
    }
}

/// What was read, before it is drawn.
#[derive(Debug, Default, Clone)]
pub struct Inputs {
    info: Option<Value>,
    containers: Vec<Container>,
    /// Bytes on disk: images, containers' writable layers, volumes, build cache.
    disk: Option<f64>,
    images: Option<u64>,
    notes: Vec<String>,
    project: Option<String>,
}

impl Inputs {
    /// Only show this Compose project (the CLI can't filter by label in `docker stats`).
    pub fn for_project(project: Option<&str>) -> Inputs {
        Inputs {
            project: project.filter(|p| !p.is_empty()).map(str::to_owned),
            ..Inputs::default()
        }
    }

    /// Take one API answer. 403 / 401 from the socket proxy stops the read; other failures
    /// of the info and disk reads become notes.
    pub fn add(&mut self, part: Part, status: u16, body: &[u8]) -> Result<()> {
        if status != 200 {
            let msg = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_else(|| format!("HTTP {status}"));
            return match part {
                Part::Containers => Err(Error::Invalid(format!("Docker said: {msg}"))),
                Part::Info => {
                    self.notes
                        .push(format!("Could not read the engine info: {msg}"));
                    Ok(())
                }
                Part::Disk => {
                    self.notes.push(format!("Could not read disk use: {msg}"));
                    Ok(())
                }
            };
        }
        let v: Value = serde_json::from_slice(body)
            .map_err(|e| Error::Parse(format!("Docker answer: {e}")))?;
        match part {
            Part::Info => self.info = Some(v),
            Part::Containers => {
                for c in v.as_array().map(Vec::as_slice).unwrap_or(&[]) {
                    self.containers.push(api_container(c));
                }
            }
            Part::Disk => {
                let sum = |key: &str, f: &dyn Fn(&Value) -> Option<f64>| -> f64 {
                    v.get(key)
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(f).sum())
                        .unwrap_or(0.0)
                };
                let layers = v.get("LayersSize").and_then(Value::as_f64).unwrap_or(0.0);
                let rw = sum("Containers", &|c| c.get("SizeRw").and_then(Value::as_f64));
                let vols = sum("Volumes", &|x| {
                    x.get("UsageData")
                        .and_then(|u| u.get("Size"))
                        .and_then(Value::as_f64)
                        .filter(|s| *s > 0.0)
                });
                let cache = sum("BuildCache", &|x| x.get("Size").and_then(Value::as_f64));
                self.disk = Some(layers + rw + vols + cache);
                self.images = v
                    .get("Images")
                    .and_then(Value::as_array)
                    .map(|a| a.len() as u64);
            }
        }
        Ok(())
    }

    /// Ids of the running containers to read stats for, at most [`MAX_STATS`].
    pub fn running_ids(&self) -> Vec<String> {
        self.containers
            .iter()
            .filter(|c| c.state == "running")
            .take(MAX_STATS)
            .map(|c| c.id.clone())
            .collect()
    }

    /// Take one container's `/stats` answer; a failure only leaves its cells empty.
    pub fn add_stats(&mut self, id: &str, status: u16, body: &[u8]) {
        if status != 200 {
            return;
        }
        let Ok(v) = serde_json::from_slice::<Value>(body) else {
            return;
        };
        let Some(c) = self.containers.iter_mut().find(|c| c.id == id) else {
            return;
        };
        let f = |path: &[&str]| -> Option<f64> {
            let mut cur = &v;
            for p in path {
                cur = cur.get(*p)?;
            }
            cur.as_f64()
        };
        if let (Some(t), Some(pt), Some(s), Some(ps)) = (
            f(&["cpu_stats", "cpu_usage", "total_usage"]),
            f(&["precpu_stats", "cpu_usage", "total_usage"]),
            f(&["cpu_stats", "system_cpu_usage"]),
            f(&["precpu_stats", "system_cpu_usage"]),
        ) {
            let cpus = f(&["cpu_stats", "online_cpus"]).unwrap_or(1.0);
            if s > ps {
                c.cpu = Some(((t - pt).max(0.0) / (s - ps)) * cpus * 100.0);
            }
        }
        if let Some(used) = f(&["memory_stats", "usage"]) {
            // What `docker stats` shows: usage minus the page cache that can be dropped.
            let cache = f(&["memory_stats", "stats", "inactive_file"])
                .or_else(|| f(&["memory_stats", "stats", "total_inactive_file"]))
                .unwrap_or(0.0);
            c.mem = Some((used - cache).max(0.0));
            c.mem_limit = f(&["memory_stats", "limit"]);
        }
        if let Some(nets) = v.get("networks").and_then(Value::as_object) {
            let (mut rx, mut tx) = (0.0, 0.0);
            for n in nets.values() {
                rx += n.get("rx_bytes").and_then(Value::as_f64).unwrap_or(0.0);
                tx += n.get("tx_bytes").and_then(Value::as_f64).unwrap_or(0.0);
            }
            c.net = Some((rx, tx));
        }
    }

    /// Note that stats were skipped for some containers.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }
}

fn api_container(c: &Value) -> Container {
    let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let name = c
        .get("Names")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();
    let labels = c
        .get("Labels")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    let mut ports: Vec<String> = c
        .get("Ports")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| {
                    let private = p.get("PrivatePort").and_then(Value::as_u64).unwrap_or(0);
                    let proto = p.get("Type").and_then(Value::as_str).unwrap_or("tcp");
                    match p.get("PublicPort").and_then(Value::as_u64) {
                        Some(public) => {
                            let ip = p.get("IP").and_then(Value::as_str).unwrap_or("");
                            let ip = if ip.contains(':') {
                                format!("[{ip}]")
                            } else {
                                ip.to_owned()
                            };
                            format!("{ip}:{public}->{private}/{proto}")
                        }
                        None => format!("{private}/{proto}"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    ports.sort();
    ports.dedup();
    Container {
        id: s("Id"),
        name,
        image: s("Image"),
        state: s("State"),
        status: s("Status"),
        labels,
        ports: ports.join(", "),
        created: c.get("Created").and_then(Value::as_i64),
        ..Container::default()
    }
}

// ── CLI ──

const MARK: &str = "@@labterm-docker:";

/// Single-quote for `sh`.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The read-only `docker` commands for one refresh.
pub fn cli_script(sudo: bool, project: Option<&str>) -> Result<String> {
    let filter = match project.filter(|p| !p.is_empty()) {
        Some(p) if !valid_project(p) => {
            return Err(Error::Invalid(format!("not a Compose project name: {p}")));
        }
        Some(p) => format!(" --filter {}", quote(&format!("label={PROJECT}={p}"))),
        None => String::new(),
    };
    let d = if sudo { "sudo -n docker" } else { "docker" };
    let body = [
        "command -v docker >/dev/null 2>&1 || { echo 'docker was not found on this host'; exit 127; }".to_owned(),
        format!("d() {{ {d} \"$@\"; }}"),
        format!("echo '{MARK}info@@'"),
        "d info --format '{{json .}}' 2>&1".into(),
        format!("echo '{MARK}ps@@'"),
        format!("d ps -a --no-trunc{filter} --format '{{{{json .}}}}' 2>&1"),
        format!("echo '{MARK}stats@@'"),
        "d stats --no-stream --no-trunc --format '{{json .}}' 2>&1".into(),
        format!("echo '{MARK}df@@'"),
        "d system df --format '{{json .}}' 2>&1".into(),
        "exit 0".into(),
    ]
    .join("\n");
    Ok(format!("sh -c {}", quote(&body)))
}

fn cli_error(line: &str) -> Option<Error> {
    let l = line.trim();
    (l.contains("permission denied while trying to connect")
        || l.starts_with("Cannot connect to the Docker daemon")
        || l.contains("was not found on this host")
        || l.starts_with("sudo:"))
    .then(|| Error::Invalid(l.to_owned()))
}

/// Read [`cli_script`]'s output.
pub fn cli_parse(out: &str, project: Option<&str>) -> Result<Inputs> {
    let Some(first) = out.find(MARK) else {
        let msg = out.trim();
        return Err(Error::Invalid(if msg.is_empty() {
            "docker printed nothing".into()
        } else {
            msg.lines().take(3).collect::<Vec<_>>().join(" ")
        }));
    };
    let mut inputs = Inputs::for_project(project);
    let mut stats: Vec<Value> = Vec::new();
    for chunk in out[first..].split(MARK).filter(|p| !p.is_empty()) {
        let Some((head, body)) = chunk.split_once("@@") else {
            continue;
        };
        for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let parsed = line
                .starts_with('{')
                .then(|| serde_json::from_str::<Value>(line).ok())
                .flatten();
            let Some(v) = parsed else {
                if head == "ps" {
                    // No container list = no dashboard.
                    return Err(cli_error(line).unwrap_or_else(|| Error::Invalid(line.to_owned())));
                }
                if head == "info"
                    && let Some(e) = cli_error(line)
                {
                    return Err(e);
                }
                inputs.notes.push(format!("docker {head}: {line}"));
                continue;
            };
            match head {
                "info" => inputs.info = Some(v),
                "ps" => inputs.containers.push(cli_container(&v)),
                "stats" => stats.push(v),
                "df" => {
                    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
                    if let Some(b) = size(s("Size")) {
                        *inputs.disk.get_or_insert(0.0) += b;
                    }
                    if s("Type") == "Images" {
                        inputs.images = s("TotalCount").parse().ok();
                    }
                }
                _ => {}
            }
        }
    }
    for st in stats {
        let s = |k: &str| st.get(k).and_then(Value::as_str).unwrap_or("");
        let id = s("ID");
        let Some(c) = inputs
            .containers
            .iter_mut()
            .find(|c| !id.is_empty() && (c.id == id || c.id.starts_with(id)))
        else {
            continue;
        };
        c.cpu = s("CPUPerc").trim_end_matches('%').parse().ok();
        if let Some((used, limit)) = s("MemUsage").split_once(" / ") {
            c.mem = size(used);
            c.mem_limit = size(limit);
        }
        if let Some((rx, tx)) = s("NetIO").split_once(" / ") {
            c.net = size(rx).zip(size(tx));
        }
    }
    Ok(inputs)
}

fn cli_container(v: &Value) -> Container {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    // `docker ps` joins labels with commas; a value with a comma is cut, which the compose
    // labels we read never have.
    let labels = s("Labels")
        .split(',')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Container {
        id: s("ID"),
        name: s("Names"),
        image: s("Image"),
        state: s("State"),
        status: s("Status"),
        labels,
        ports: s("Ports"),
        ..Container::default()
    }
}

/// Docker's sizes: `0B`, `1.5kB`, `20.5MiB`, `1.94GiB`, `1.2GB`.
fn size(s: &str) -> Option<f64> {
    let s = s.trim();
    const UNITS: &[(&str, f64)] = &[
        ("KiB", 1024.0),
        ("MiB", 1024.0 * 1024.0),
        ("GiB", 1024.0 * 1024.0 * 1024.0),
        ("TiB", 1024.0 * 1024.0 * 1024.0 * 1024.0),
        ("kB", 1e3),
        ("KB", 1e3),
        ("MB", 1e6),
        ("GB", 1e9),
        ("TB", 1e12),
        ("B", 1.0),
    ];
    for (u, mul) in UNITS {
        if let Some(n) = s.strip_suffix(u) {
            return n.trim().parse::<f64>().ok().map(|v| v * mul);
        }
    }
    s.parse().ok()
}

// ── drawing ──

/// Draw the dashboard. `now` is unix seconds, for container ages.
pub fn render(inputs: &Inputs, source: &str, now: i64) -> Dashboard {
    let mut notes = inputs.notes.clone();
    let containers: Vec<&Container> = inputs
        .containers
        .iter()
        .filter(|c| inputs.project.as_deref().is_none_or(|p| c.project() == p))
        .collect();

    let running = containers.iter().filter(|c| c.state == "running").count();
    let unhealthy = containers
        .iter()
        .filter(|c| c.health() == "unhealthy")
        .count();
    let failing = containers
        .iter()
        .filter(|c| c.row_state() == State::Failing)
        .count();
    let restarting = containers
        .iter()
        .filter(|c| c.state == "restarting")
        .count();

    // Stacks.
    #[derive(Default)]
    struct Stack<'a> {
        services: BTreeSet<&'a str>,
        up: BTreeSet<&'a str>,
        containers: usize,
        state: Option<State>,
        files: &'a str,
        dir: &'a str,
    }
    let mut stacks: BTreeMap<&str, Stack> = BTreeMap::new();
    for c in &containers {
        let p = c.project();
        if p.is_empty() {
            continue;
        }
        let s = stacks.entry(p).or_default();
        s.containers += 1;
        s.services.insert(c.service());
        if c.state == "running" && c.health() != "unhealthy" {
            s.up.insert(c.service());
        }
        let st = c.row_state();
        // A one-off container that exited cleanly doesn't make a stack unhealthy.
        let counts = !(c.state == "exited" && c.exit_code() == Some(0)) && c.state != "created";
        if counts {
            s.state = Some(s.state.map_or(st, |x| x.worst(st)));
        }
        if s.files.is_empty() {
            s.files = c.labels.get(CONFIG_FILES).map(String::as_str).unwrap_or("");
        }
        if s.dir.is_empty() {
            s.dir = c.labels.get(WORKING_DIR).map(String::as_str).unwrap_or("");
        }
    }
    let mut healthy_stacks = 0;
    let mut stack_rows = Vec::new();
    for (name, s) in &stacks {
        let state = if s.up.len() == s.services.len() {
            s.state.unwrap_or(State::Ok).worst(State::Ok)
        } else if s.up.is_empty() {
            State::Failing
        } else {
            State::Warning
        };
        // All services up and none failing.
        let state = if state == State::Unknown {
            State::Ok
        } else {
            state
        };
        if state == State::Ok {
            healthy_stacks += 1;
        }
        let mut details = Vec::new();
        if !s.files.is_empty() {
            details.push(Detail::new("Config files", s.files));
        }
        if !s.dir.is_empty() {
            details.push(Detail::new("Working directory", s.dir));
        }
        let down: Vec<&str> = s.services.difference(&s.up).copied().collect();
        if !down.is_empty() {
            details.push(Detail::new("Not running", down.join(", ")));
        }
        stack_rows.push(Row {
            id: (*name).to_owned(),
            state,
            cells: vec![
                Cell::text(*name),
                Cell::num(
                    format!("{}/{}", s.up.len(), s.services.len()),
                    s.up.len() as f64,
                ),
                Cell::num(s.containers.to_string(), s.containers as f64),
                Cell::state(state_word(state), state),
                Cell::text(if s.dir.is_empty() { s.files } else { s.dir }),
            ],
            details,
            ..Default::default()
        });
    }

    // Containers.
    let mut rows = Vec::new();
    for c in &containers {
        let st = c.row_state();
        let mut details = vec![
            Detail::new("ID", c.id.chars().take(12).collect::<String>()),
            Detail::new("Image", &c.image),
            Detail::new("Status", &c.status),
        ];
        if !c.ports.is_empty() {
            details.push(Detail::new("Ports", &c.ports));
        }
        if let Some((rx, tx)) = c.net {
            details.push(Detail::new(
                "Network",
                format!("{} in, {} out", fmt_bytes(rx), fmt_bytes(tx)),
            ));
        }
        if let Some(files) = c.labels.get(CONFIG_FILES) {
            details.push(Detail::new("Compose file", files));
        }
        let mem = match (c.mem, c.mem_limit) {
            (Some(m), _) => Cell::num(fmt_bytes(m), m),
            _ => Cell::num("", -1.0),
        };
        let age = c
            .created
            .map(|t| Cell::num(fmt_age(now - t), (now - t) as f64))
            .unwrap_or_else(|| Cell::num("", -1.0));
        rows.push(Row {
            id: if c.name.is_empty() {
                c.id.clone()
            } else {
                c.name.clone()
            },
            state: st,
            cells: vec![
                Cell::text(&c.name),
                Cell::text(c.project()),
                Cell::text(c.service()),
                Cell::text(&c.image),
                Cell::state(&c.state, st),
                match c.health() {
                    "" => Cell::empty(),
                    "healthy" => Cell::state("healthy", State::Ok),
                    "starting" => Cell::state("starting", State::Warning),
                    h => Cell::state(h, State::Failing),
                },
                Cell::text(&c.status),
                c.cpu
                    .map(|p| Cell::num(fmt_percent(p), p))
                    .unwrap_or_else(|| Cell::num("", -1.0)),
                mem,
                age,
            ],
            details,
            ..Default::default()
        });
    }
    rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    stack_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));

    let info = inputs.info.as_ref();
    let istr = |k: &str| {
        info.and_then(|i| i.get(k))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut cards = vec![
        Card {
            id: "containers".into(),
            label: "Containers running".into(),
            value: format!("{running}/{}", containers.len()),
            detail: (restarting > 0).then(|| format!("{restarting} restarting")),
            state: if failing > 0 {
                State::Failing
            } else if restarting > 0 {
                State::Warning
            } else {
                State::Ok
            },
            ..Default::default()
        },
        Card {
            id: "unhealthy".into(),
            label: "Unhealthy".into(),
            value: unhealthy.to_string(),
            detail: None,
            state: if unhealthy > 0 {
                State::Failing
            } else {
                State::Ok
            },
            ..Default::default()
        },
    ];
    if !stacks.is_empty() {
        cards.push(Card {
            id: "stacks".into(),
            label: "Compose stacks healthy".into(),
            value: format!("{healthy_stacks}/{}", stacks.len()),
            detail: None,
            state: if healthy_stacks == stacks.len() {
                State::Ok
            } else {
                State::Warning
            },
            ..Default::default()
        });
    }
    if inputs.images.is_some() || inputs.disk.is_some() {
        cards.push(Card {
            id: "disk".into(),
            label: "Images".into(),
            value: inputs.images.map(|n| n.to_string()).unwrap_or_default(),
            detail: inputs.disk.map(|b| format!("{} on disk", fmt_bytes(b))),
            state: State::Ok,
            ..Default::default()
        });
    }
    if info.is_some() {
        let os = istr("OperatingSystem");
        cards.push(Card {
            id: "engine".into(),
            label: "Engine".into(),
            value: istr("ServerVersion"),
            detail: (!os.is_empty()).then_some(os),
            state: State::Ok,
            ..Default::default()
        });
    }
    if let Some(i) = info
        && let Some(w) = i.get("Warnings").and_then(Value::as_array)
    {
        notes.extend(w.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    let running_count = containers.iter().filter(|c| c.state == "running").count();
    if running_count > MAX_STATS
        && containers
            .iter()
            .any(|c| c.cpu.is_none() && c.state == "running")
    {
        notes.push(format!(
            "CPU and memory are read for {MAX_STATS} of {running_count} running containers."
        ));
    }

    let mut tables = vec![Table {
        id: "containers".into(),
        title: "Containers".into(),
        columns: vec![
            col("name", "Name"),
            col("stack", "Stack"),
            col("service", "Service"),
            col("image", "Image"),
            col("state", "State"),
            col("health", "Health"),
            col("status", "Status"),
            num_col("cpu", "CPU"),
            num_col("memory", "Memory"),
            num_col("age", "Created"),
        ],
        rows,
        filter: Some("stack".into()),
        ..Default::default()
    }];
    if !stack_rows.is_empty() {
        tables.push(Table {
            id: "stacks".into(),
            title: "Compose stacks".into(),
            columns: vec![
                col("project", "Project"),
                num_col("services", "Services up"),
                num_col("containers", "Containers"),
                col("state", "State"),
                col("path", "Path"),
            ],
            rows: stack_rows,
            filter: None,
            ..Default::default()
        });
    }
    let state = cards.iter().fold(State::Ok, |s, c| s.worst(c.state));
    Dashboard {
        source: source.to_owned(),
        state,
        cards,
        tables,
        notes,
        ..Default::default()
    }
}

fn state_word(s: State) -> &'static str {
    match s {
        State::Ok => "healthy",
        State::Warning => "degraded",
        State::Failing => "down",
        State::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: i64 = 1_765_000_000;

    fn api_inputs() -> Inputs {
        let mut i = Inputs::default();
        let containers = json!([
            {"Id": "aaa111", "Names": ["/shop-web-1"], "Image": "nginx:1.27", "State": "running",
             "Status": "Up 2 hours (healthy)", "Created": NOW - 7200,
             "Ports": [{"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                       {"IP": "::", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
             "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "web",
                        "com.docker.compose.project.working_dir": "/srv/shop"}},
            {"Id": "bbb222", "Names": ["/shop-db-1"], "Image": "postgres:17", "State": "running",
             "Status": "Up 2 hours (unhealthy)", "Created": NOW - 7200,
             "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "db"}},
            {"Id": "ccc333", "Names": ["/migrate"], "Image": "shop-migrate", "State": "exited",
             "Status": "Exited (0) 2 hours ago", "Created": NOW - 7300,
             "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "migrate"}},
            {"Id": "ddd444", "Names": ["/old"], "Image": "busybox", "State": "exited",
             "Status": "Exited (137) 3 days ago", "Created": NOW - 300000, "Labels": {}}
        ]);
        i.add(Part::Containers, 200, containers.to_string().as_bytes())
            .unwrap();
        i.add(
            Part::Info,
            200,
            json!({"ServerVersion": "28.1.1", "OperatingSystem": "Debian GNU/Linux 13"})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        i.add(
            Part::Disk,
            200,
            json!({"LayersSize": 1_000_000_000u64, "Images": [{}, {}, {}],
                   "Containers": [{"SizeRw": 1000}], "Volumes": [{"UsageData": {"Size": 5000}}, {"UsageData": {"Size": -1}}],
                   "BuildCache": []})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        i
    }

    fn table<'a>(d: &'a Dashboard, id: &str) -> &'a Table {
        d.tables.iter().find(|t| t.id == id).unwrap()
    }

    #[test]
    fn api_dashboard() {
        let mut i = api_inputs();
        assert_eq!(i.running_ids(), ["aaa111", "bbb222"]);
        i.add_stats(
            "aaa111",
            200,
            json!({"cpu_stats": {"cpu_usage": {"total_usage": 2_000_000u64}, "system_cpu_usage": 100_000_000u64, "online_cpus": 4},
                   "precpu_stats": {"cpu_usage": {"total_usage": 1_000_000u64}, "system_cpu_usage": 90_000_000u64},
                   "memory_stats": {"usage": 50_000_000u64, "stats": {"inactive_file": 10_000_000u64}, "limit": 2_000_000_000u64},
                   "networks": {"eth0": {"rx_bytes": 1000, "tx_bytes": 2000}}})
            .to_string()
            .as_bytes(),
        );
        let d = render(&i, "API", NOW);
        assert_eq!(d.cards[0].value, "2/4");
        assert_eq!(d.cards[0].state, State::Failing);
        assert_eq!(d.cards[1].value, "1");
        let stacks = d.cards.iter().find(|c| c.id == "stacks").unwrap();
        assert_eq!(stacks.value, "0/1");
        let disk = d.cards.iter().find(|c| c.id == "disk").unwrap();
        assert_eq!(disk.value, "3");
        assert_eq!(d.cards.last().unwrap().value, "28.1.1");
        assert_eq!(d.state, State::Failing);

        let t = table(&d, "containers");
        assert_eq!(t.rows[0].id, "shop-db-1");
        let web = t.rows.iter().find(|r| r.id == "shop-web-1").unwrap();
        assert_eq!(web.cells[5].text, "healthy");
        assert_eq!(web.cells[7].text, fmt_percent(40.0));
        assert_eq!(web.cells[8].sort, Some(40_000_000.0));
        assert!(
            web.details
                .iter()
                .any(|x| x.value == "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp")
        );
        let old = t.rows.iter().find(|r| r.id == "old").unwrap();
        assert_eq!(old.state, State::Warning);

        let s = table(&d, "stacks");
        assert_eq!(s.rows[0].cells[1].text, "1/3");
        assert_eq!(s.rows[0].cells[4].text, "/srv/shop");
        let down = s.rows[0]
            .details
            .iter()
            .find(|x| x.label == "Not running")
            .unwrap();
        assert_eq!(down.value, "db, migrate");
    }

    #[test]
    fn project_filter_and_paths() {
        let r = api_requests(Some("shop")).unwrap();
        assert!(r[1].path.contains("com.docker.compose.project%3Dshop"));
        assert!(api_requests(Some("Shop;rm")).is_err());
        assert!(stats_path("../x").is_err());
        assert_eq!(
            stats_path("abc123").unwrap(),
            "/containers/abc123/stats?stream=false"
        );
        assert!(valid_socket("/run/user/1000/docker.sock"));
        assert!(!valid_socket("/var/../etc/shadow"));
        assert!(!valid_socket("docker.sock"));
        let mut i = api_inputs();
        i.project = Some("other".into());
        let d = render(&i, "API", NOW);
        assert_eq!(d.cards[0].value, "0/0");
        assert!(
            api_inputs()
                .add(Part::Containers, 403, br#"{"message":"denied"}"#)
                .is_err()
        );
    }

    #[test]
    fn cli_round_trip() {
        let s = cli_script(true, Some("shop")).unwrap();
        assert!(s.starts_with("sh -c '"));
        assert!(s.contains("sudo -n docker"));
        assert!(s.contains("--format '\\''{{json .}}'\\''"));
        assert!(s.contains("label=com.docker.compose.project=shop"));
        assert!(!s.contains(" rm ") && !s.contains(" kill") && !s.contains(" exec"));
        assert!(cli_script(false, Some("x y")).is_err());

        let out = concat!(
            "@@labterm-docker:info@@\n",
            "{\"ServerVersion\":\"27.5.1\",\"OperatingSystem\":\"Ubuntu 24.04\",\"Warnings\":[\"No swap limit support\"]}\n",
            "@@labterm-docker:ps@@\n",
            "{\"ID\":\"aaa111\",\"Names\":\"web\",\"Image\":\"nginx\",\"State\":\"running\",\"Status\":\"Up 3 minutes\",\"Labels\":\"com.docker.compose.project=shop,com.docker.compose.service=web\",\"Ports\":\"0.0.0.0:80->80/tcp\"}\n",
            "{\"ID\":\"bbb222\",\"Names\":\"cron\",\"Image\":\"alpine\",\"State\":\"exited\",\"Status\":\"Exited (1) 1 minute ago\",\"Labels\":\"\",\"Ports\":\"\"}\n",
            "@@labterm-docker:stats@@\n",
            "{\"ID\":\"aaa111\",\"CPUPerc\":\"1.50%\",\"MemUsage\":\"20.5MiB / 1.94GiB\",\"NetIO\":\"1.2kB / 3kB\"}\n",
            "@@labterm-docker:df@@\n",
            "{\"Type\":\"Images\",\"TotalCount\":\"5\",\"Size\":\"1.2GB\"}\n",
            "{\"Type\":\"Local Volumes\",\"TotalCount\":\"2\",\"Size\":\"300MB\"}\n",
        );
        let i = cli_parse(out, None).unwrap();
        let d = render(&i, "docker on host", NOW);
        assert_eq!(d.cards[0].value, "1/2");
        assert_eq!(d.notes, vec!["No swap limit support".to_owned()]);
        let disk = d.cards.iter().find(|c| c.id == "disk").unwrap();
        assert_eq!(disk.value, "5");
        assert_eq!(
            disk.detail.as_deref(),
            Some(&*format!("{} on disk", fmt_bytes(1.5e9)))
        );
        let web = table(&d, "containers")
            .rows
            .iter()
            .find(|r| r.id == "web")
            .unwrap();
        assert_eq!(web.cells[1].text, "shop");
        assert_eq!(web.cells[7].sort, Some(1.5));
        assert_eq!(web.cells[8].sort, Some(20.5 * 1024.0 * 1024.0));

        let denied = "@@labterm-docker:info@@\npermission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock\n@@labterm-docker:ps@@\npermission denied while trying to connect to the Docker daemon socket\n";
        let e = cli_parse(denied, None).unwrap_err().to_string();
        assert!(e.contains("permission denied"), "{e}");
        assert!(cli_parse("docker was not found on this host\n", None).is_err());
    }
}
