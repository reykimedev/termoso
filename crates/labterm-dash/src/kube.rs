//! Kubernetes objects to a [`Dashboard`].
//!
//! The readers ([`crate::kubectl`], [`crate::api`]) collect lists into a [`Snapshot`]; [`render`]
//! turns it into cards and tables. Only fields that `kubectl get` shows are read; Secrets and
//! ConfigMaps are never asked for, and container env values are never shown.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::quantity::{bytes, cpu, fmt_bytes, fmt_cpu, fmt_percent};
use crate::time::{fmt_age, parse_rfc3339};

/// What is read, in the order the readers ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Nodes,
    Workloads,
    Events,
    NodeMetrics,
    PodMetrics,
}

impl Section {
    pub fn name(self) -> &'static str {
        match self {
            Section::Nodes => "nodes",
            Section::Workloads => "workloads",
            Section::Events => "events",
            Section::NodeMetrics => "node-metrics",
            Section::PodMetrics => "pod-metrics",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "nodes" => Section::Nodes,
            "workloads" => Section::Workloads,
            "events" => Section::Events,
            "node-metrics" => Section::NodeMetrics,
            "pod-metrics" => Section::PodMetrics,
            _ => return None,
        })
    }

    pub const ALL: [Section; 5] = [
        Section::Nodes,
        Section::Workloads,
        Section::Events,
        Section::NodeMetrics,
        Section::PodMetrics,
    ];

    /// Metrics need metrics-server; missing metrics are fine.
    pub fn optional(self) -> bool {
        matches!(self, Section::NodeMetrics | Section::PodMetrics)
    }
}

/// Objects read from one cluster, sorted by kind.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Snapshot {
    pub nodes: Vec<Value>,
    pub pods: Vec<Value>,
    pub deployments: Vec<Value>,
    pub statefulsets: Vec<Value>,
    pub daemonsets: Vec<Value>,
    pub events: Vec<Value>,
    pub node_metrics: Option<Vec<Value>>,
    pub pod_metrics: Option<Vec<Value>>,
    pub notes: Vec<String>,
}

impl Snapshot {
    /// Add a list (`NodeList`, `PodList`, kubectl's mixed `List`, or a single object). Items of
    /// an API list carry no `kind`; it comes from the list's.
    pub fn add_list(&mut self, section: Section, list: &Value) {
        let list_kind = list
            .get("kind")
            .and_then(Value::as_str)
            .and_then(|k| k.strip_suffix("List"))
            .filter(|k| !k.is_empty())
            .map(str::to_owned);
        let items: Vec<&Value> = match list.get("items").and_then(Value::as_array) {
            Some(items) => items.iter().collect(),
            None if list.get("metadata").is_some() => vec![list],
            None => Vec::new(),
        };
        if section == Section::NodeMetrics {
            self.node_metrics.get_or_insert_with(Vec::new);
        }
        if section == Section::PodMetrics {
            self.pod_metrics.get_or_insert_with(Vec::new);
        }
        for item in items {
            let kind = item
                .get("kind")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| list_kind.clone())
                .unwrap_or_else(|| {
                    match section {
                        Section::Nodes => "Node",
                        Section::Events => "Event",
                        _ => "",
                    }
                    .to_owned()
                });
            let item = item.clone();
            match (section, kind.as_str()) {
                (Section::NodeMetrics, _) => {
                    self.node_metrics.get_or_insert_with(Vec::new).push(item)
                }
                (Section::PodMetrics, _) => {
                    self.pod_metrics.get_or_insert_with(Vec::new).push(item)
                }
                (_, "Node") => self.nodes.push(item),
                (_, "Pod") => self.pods.push(item),
                (_, "Deployment") => self.deployments.push(item),
                (_, "StatefulSet") => self.statefulsets.push(item),
                (_, "DaemonSet") => self.daemonsets.push(item),
                (_, "Event") => self.events.push(item),
                _ => {}
            }
        }
    }

    /// A section that could not be read. Optional sections stay quiet unless the reason is not
    /// "not there".
    pub fn failed(&mut self, section: Section, why: &str) {
        let why = why.trim();
        let missing = why.contains("NotFound")
            || why.contains("not found")
            || why.contains("the server could not find")
            || why.contains("404");
        if section.optional() && missing {
            return;
        }
        let what = match section {
            Section::Nodes => "nodes",
            Section::Workloads => "pods and workloads",
            Section::Events => "events",
            Section::NodeMetrics => "node metrics",
            Section::PodMetrics => "pod metrics",
        };
        let short: String = why.lines().next().unwrap_or("").chars().take(300).collect();
        let note = format!("Could not read {what}: {short}");
        if !self.notes.contains(&note) {
            self.notes.push(note);
        }
    }
}

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

fn n(v: &Value, path: &[&str]) -> Option<i64> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_i64()
}

fn name(v: &Value) -> String {
    s(v, &["metadata", "name"]).unwrap_or("").to_owned()
}

fn namespace(v: &Value) -> String {
    s(v, &["metadata", "namespace"]).unwrap_or("").to_owned()
}

fn key(v: &Value) -> String {
    let ns = namespace(v);
    if ns.is_empty() {
        name(v)
    } else {
        format!("{ns}/{}", name(v))
    }
}

fn age_cell(v: &Value, now: i64) -> Cell {
    match s(v, &["metadata", "creationTimestamp"]).and_then(parse_rfc3339) {
        Some(t) => Cell::num(fmt_age(now - t), (now - t) as f64),
        None => Cell::empty(),
    }
}

fn condition<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    v.get("status")?
        .get("conditions")?
        .as_array()?
        .iter()
        .find(|c| s(c, &["type"]) == Some(kind))
}

/// Waiting or terminated reasons that mean a container is broken, not starting.
const BAD_REASONS: &[&str] = &[
    "CrashLoopBackOff",
    "ImagePullBackOff",
    "ErrImagePull",
    "ErrImageNeverPull",
    "InvalidImageName",
    "CreateContainerConfigError",
    "CreateContainerError",
    "RunContainerError",
    "OOMKilled",
    "Error",
    "ContainerCannotRun",
    "DeadlineExceeded",
];

struct PodView {
    state: State,
    status: String,
    ready: (usize, usize),
    restarts: i64,
    completed: bool,
}

fn pod_view(p: &Value) -> PodView {
    let phase = s(p, &["status", "phase"]).unwrap_or("Unknown");
    let statuses: Vec<&Value> = p
        .get("status")
        .and_then(|st| st.get("containerStatuses"))
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let total = p
        .get("spec")
        .and_then(|sp| sp.get("containers"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(statuses.len());
    let ready = statuses
        .iter()
        .filter(|c| c.get("ready").and_then(Value::as_bool) == Some(true))
        .count();
    let restarts = statuses
        .iter()
        .filter_map(|c| c.get("restartCount").and_then(Value::as_i64))
        .sum();
    let mut reason: Option<String> = None;
    for c in &statuses {
        if let Some(r) = s(c, &["state", "waiting", "reason"]) {
            reason = Some(r.to_owned());
            if BAD_REASONS.contains(&r) {
                break;
            }
        } else if let Some(r) = s(c, &["state", "terminated", "reason"])
            && reason.is_none()
        {
            reason = Some(r.to_owned());
        }
    }
    let deleting = p
        .get("metadata")
        .and_then(|m| m.get("deletionTimestamp"))
        .is_some();
    let status = if deleting {
        "Terminating".to_owned()
    } else if let Some(r) = s(p, &["status", "reason"]) {
        r.to_owned()
    } else if let Some(r) = &reason {
        r.clone()
    } else {
        phase.to_owned()
    };
    let completed = phase == "Succeeded";
    let state = if completed {
        State::Ok
    } else if phase == "Failed" || BAD_REASONS.contains(&status.as_str()) || status == "Evicted" {
        State::Failing
    } else if phase == "Pending" || deleting || (phase == "Running" && ready < total) {
        State::Warning
    } else if phase == "Running" {
        State::Ok
    } else {
        State::Unknown
    };
    PodView {
        state,
        status,
        ready: (ready, total),
        restarts,
        completed,
    }
}

struct Usage {
    cpu: f64,
    mem: f64,
}

fn usage_of(items: &Option<Vec<Value>>, containers: bool) -> HashMap<String, Usage> {
    let mut out = HashMap::new();
    for m in items.iter().flatten() {
        let (c, b) = if containers {
            let mut c = 0.0;
            let mut b = 0.0;
            for ct in m
                .get("containers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                c += s(ct, &["usage", "cpu"]).and_then(cpu).unwrap_or(0.0);
                b += s(ct, &["usage", "memory"]).and_then(bytes).unwrap_or(0.0);
            }
            (c, b)
        } else {
            (
                s(m, &["usage", "cpu"]).and_then(cpu).unwrap_or(0.0),
                s(m, &["usage", "memory"]).and_then(bytes).unwrap_or(0.0),
            )
        };
        out.insert(key(m), Usage { cpu: c, mem: b });
    }
    out
}

/// Draw the snapshot. `now` is Unix seconds (the caller's clock), for ages.
pub fn render(snap: &Snapshot, source: &str, now: i64) -> Dashboard {
    let node_use = usage_of(&snap.node_metrics, false);
    let pod_use = usage_of(&snap.pod_metrics, true);
    let mut cards = Vec::new();
    let mut tables = Vec::new();

    // Nodes.
    let mut node_rows = Vec::new();
    let (mut ready_nodes, mut alloc_cpu, mut alloc_mem, mut used_cpu, mut used_mem) =
        (0usize, 0.0, 0.0, 0.0, 0.0);
    for node in &snap.nodes {
        let nm = name(node);
        let ready = condition(node, "Ready").and_then(|c| s(c, &["status"])) == Some("True");
        let cordoned = node
            .get("spec")
            .and_then(|sp| sp.get("unschedulable"))
            .and_then(Value::as_bool)
            == Some(true);
        let pressure: Vec<&str> = ["MemoryPressure", "DiskPressure", "PIDPressure"]
            .into_iter()
            .filter(|k| condition(node, k).and_then(|c| s(c, &["status"])) == Some("True"))
            .collect();
        if ready {
            ready_nodes += 1;
        }
        let mut state = if !ready {
            State::Failing
        } else if !pressure.is_empty() || cordoned {
            State::Warning
        } else {
            State::Ok
        };
        if condition(node, "Ready").is_none() {
            state = State::Unknown;
        }
        let mut status = if ready { "Ready" } else { "NotReady" }.to_owned();
        if cordoned {
            status.push_str(", SchedulingDisabled");
        }
        let roles: Vec<String> = node
            .get("metadata")
            .and_then(|m| m.get("labels"))
            .and_then(Value::as_object)
            .map(|l| {
                l.keys()
                    .filter_map(|k| k.strip_prefix("node-role.kubernetes.io/"))
                    .filter(|r| !r.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let a_cpu = s(node, &["status", "allocatable", "cpu"])
            .and_then(cpu)
            .unwrap_or(0.0);
        let a_mem = s(node, &["status", "allocatable", "memory"])
            .and_then(bytes)
            .unwrap_or(0.0);
        alloc_cpu += a_cpu;
        alloc_mem += a_mem;
        let (cpu_cell, mem_cell) = match node_use.get(&nm) {
            Some(u) if a_cpu > 0.0 && a_mem > 0.0 => {
                used_cpu += u.cpu;
                used_mem += u.mem;
                let pc = u.cpu / a_cpu * 100.0;
                let pm = u.mem / a_mem * 100.0;
                (
                    Cell::num(format!("{} ({})", fmt_cpu(u.cpu), fmt_percent(pc)), pc),
                    Cell::num(format!("{} ({})", fmt_bytes(u.mem), fmt_percent(pm)), pm),
                )
            }
            _ => (Cell::empty(), Cell::empty()),
        };
        let version = s(node, &["status", "nodeInfo", "kubeletVersion"]).unwrap_or("");
        let mut details = vec![
            Detail::new(
                "OS",
                s(node, &["status", "nodeInfo", "osImage"]).unwrap_or(""),
            ),
            Detail::new(
                "Kernel",
                s(node, &["status", "nodeInfo", "kernelVersion"]).unwrap_or(""),
            ),
            Detail::new(
                "Runtime",
                s(node, &["status", "nodeInfo", "containerRuntimeVersion"]).unwrap_or(""),
            ),
            Detail::new(
                "Allocatable",
                format!("{} CPU, {}", fmt_cpu(a_cpu), fmt_bytes(a_mem)),
            ),
        ];
        for a in node
            .get("status")
            .and_then(|st| st.get("addresses"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(t), Some(addr)) = (s(a, &["type"]), s(a, &["address"])) {
                details.push(Detail::new(t, addr));
            }
        }
        for t in node
            .get("spec")
            .and_then(|sp| sp.get("taints"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            details.push(Detail::new(
                "Taint",
                format!(
                    "{}={}:{}",
                    s(t, &["key"]).unwrap_or(""),
                    s(t, &["value"]).unwrap_or(""),
                    s(t, &["effect"]).unwrap_or("")
                ),
            ));
        }
        node_rows.push(Row {
            id: nm.clone(),
            state,
            cells: vec![
                Cell::text(nm),
                Cell::state(status, state),
                Cell::text(if roles.is_empty() {
                    "<none>".to_owned()
                } else {
                    roles.join(",")
                }),
                Cell::text(version),
                cpu_cell,
                mem_cell,
                Cell::text(pressure.join(", ")),
                age_cell(node, now),
            ],
            details,
        });
    }
    let total_nodes = snap.nodes.len();
    cards.push(Card {
        id: "nodes".into(),
        label: "Nodes ready".into(),
        value: format!("{ready_nodes}/{total_nodes}"),
        detail: None,
        state: if total_nodes == 0 {
            State::Unknown
        } else if ready_nodes == total_nodes {
            State::Ok
        } else if ready_nodes == 0 {
            State::Failing
        } else {
            State::Warning
        },
    });

    // Pods.
    let mut pod_rows = Vec::new();
    let (mut running, mut pending, mut failing, mut counted) = (0, 0, 0, 0);
    for p in &snap.pods {
        let v = pod_view(p);
        if !v.completed {
            counted += 1;
            match v.state {
                State::Ok => running += 1,
                State::Warning => pending += 1,
                State::Failing => failing += 1,
                State::Unknown => {}
            }
        }
        let k = key(p);
        let (cpu_cell, mem_cell) = match pod_use.get(&k) {
            Some(u) => (
                Cell::num(fmt_cpu(u.cpu), u.cpu),
                Cell::num(fmt_bytes(u.mem), u.mem),
            ),
            None => (Cell::empty(), Cell::empty()),
        };
        let mut details = vec![
            Detail::new("IP", s(p, &["status", "podIP"]).unwrap_or("")),
            Detail::new("QoS", s(p, &["status", "qosClass"]).unwrap_or("")),
        ];
        if let Some(owner) = p
            .get("metadata")
            .and_then(|m| m.get("ownerReferences"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
        {
            details.push(Detail::new(
                "Owner",
                format!(
                    "{}/{}",
                    s(owner, &["kind"]).unwrap_or(""),
                    s(owner, &["name"]).unwrap_or("")
                ),
            ));
        }
        for c in p
            .get("status")
            .and_then(|st| st.get("containerStatuses"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let cname = s(c, &["name"]).unwrap_or("");
            let st = c.get("state");
            let now_state = if let Some(w) = st.and_then(|x| x.get("waiting")) {
                format!("waiting: {}", s(w, &["reason"]).unwrap_or(""))
            } else if let Some(t) = st.and_then(|x| x.get("terminated")) {
                format!(
                    "terminated: {} (exit {})",
                    s(t, &["reason"]).unwrap_or(""),
                    n(t, &["exitCode"]).unwrap_or(0)
                )
            } else if st.and_then(|x| x.get("running")).is_some() {
                "running".to_owned()
            } else {
                "unknown".to_owned()
            };
            let mut line = format!(
                "{now_state}, {} restarts",
                n(c, &["restartCount"]).unwrap_or(0)
            );
            if let Some(image) = s(c, &["image"]).filter(|i| !i.is_empty()) {
                line.push_str(&format!(", image {image}"));
            }
            if let Some(last) = c.get("lastState").and_then(|l| l.get("terminated")) {
                line.push_str(&format!(
                    "; last exit: {} (code {})",
                    s(last, &["reason"]).unwrap_or(""),
                    n(last, &["exitCode"]).unwrap_or(0)
                ));
            }
            details.push(Detail::new(format!("Container {cname}"), line));
        }
        pod_rows.push(Row {
            id: k,
            state: v.state,
            cells: vec![
                Cell::text(namespace(p)),
                Cell::text(name(p)),
                Cell::state(v.status, v.state),
                Cell::num(format!("{}/{}", v.ready.0, v.ready.1), v.ready.0 as f64),
                Cell::num(v.restarts.to_string(), v.restarts as f64),
                Cell::text(s(p, &["spec", "nodeName"]).unwrap_or("")),
                cpu_cell,
                mem_cell,
                age_cell(p, now),
            ],
            details,
        });
    }
    pod_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    cards.push(Card {
        id: "pods".into(),
        label: "Pods running".into(),
        value: format!("{running}/{counted}"),
        detail: (pending + failing > 0).then(|| format!("{pending} pending, {failing} failing")),
        state: if failing > 0 {
            State::Failing
        } else if pending > 0 {
            State::Warning
        } else if counted == 0 && snap.pods.is_empty() {
            State::Unknown
        } else {
            State::Ok
        },
    });

    // Workloads.
    let mut wl_rows = Vec::new();
    let (mut wl_ok, mut wl_total) = (0, 0);
    let workloads = snap
        .deployments
        .iter()
        .map(|w| ("Deployment", w))
        .chain(snap.statefulsets.iter().map(|w| ("StatefulSet", w)))
        .chain(snap.daemonsets.iter().map(|w| ("DaemonSet", w)));
    for (kind, w) in workloads {
        let (desired, ready, updated) = if kind == "DaemonSet" {
            (
                n(w, &["status", "desiredNumberScheduled"]).unwrap_or(0),
                n(w, &["status", "numberReady"]).unwrap_or(0),
                n(w, &["status", "updatedNumberScheduled"]).unwrap_or(0),
            )
        } else {
            (
                n(w, &["spec", "replicas"]).unwrap_or(1),
                n(w, &["status", "readyReplicas"]).unwrap_or(0),
                n(w, &["status", "updatedReplicas"]).unwrap_or(0),
            )
        };
        wl_total += 1;
        let state = if ready >= desired {
            wl_ok += 1;
            State::Ok
        } else if ready == 0 {
            State::Failing
        } else {
            State::Warning
        };
        let images: Vec<&str> = w
            .get("spec")
            .and_then(|sp| sp.get("template"))
            .and_then(|t| t.get("spec"))
            .and_then(|sp| sp.get("containers"))
            .and_then(Value::as_array)
            .map(|cs| cs.iter().filter_map(|c| s(c, &["image"])).collect())
            .unwrap_or_default();
        wl_rows.push(Row {
            id: format!("{kind}/{}", key(w)),
            state,
            cells: vec![
                Cell::text(namespace(w)),
                Cell::text(name(w)),
                Cell::text(kind),
                Cell::state(format!("{ready}/{desired}"), state),
                Cell::num(updated.to_string(), updated as f64),
                Cell::text(images.join(", ")),
                age_cell(w, now),
            ],
            details: Vec::new(),
        });
    }
    wl_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    cards.push(Card {
        id: "workloads".into(),
        label: "Workloads ready".into(),
        value: format!("{wl_ok}/{wl_total}"),
        detail: None,
        state: if wl_total == 0 {
            State::Unknown
        } else if wl_ok == wl_total {
            State::Ok
        } else {
            State::Warning
        },
    });

    // Warning events, newest first.
    let mut ev_rows = Vec::new();
    let mut recent = 0;
    for e in &snap.events {
        if s(e, &["type"]).is_some_and(|t| t != "Warning") {
            continue;
        }
        let last = s(e, &["lastTimestamp"])
            .or_else(|| s(e, &["eventTime"]))
            .or_else(|| s(e, &["metadata", "creationTimestamp"]))
            .and_then(parse_rfc3339);
        let ago = last.map(|t| now - t);
        if ago.is_some_and(|a| a <= 3600) {
            recent += 1;
        }
        let count = n(e, &["count"]).unwrap_or(1);
        ev_rows.push((
            last.unwrap_or(0),
            Row {
                id: key(e),
                state: State::Warning,
                cells: vec![
                    match ago {
                        Some(a) => Cell::num(fmt_age(a), a as f64),
                        None => Cell::empty(),
                    },
                    Cell::text(namespace(e)),
                    Cell::text(format!(
                        "{}/{}",
                        s(e, &["involvedObject", "kind"]).unwrap_or(""),
                        s(e, &["involvedObject", "name"]).unwrap_or("")
                    )),
                    Cell::text(s(e, &["reason"]).unwrap_or("")),
                    Cell::text(s(e, &["message"]).unwrap_or("").trim()),
                    Cell::num(count.to_string(), count as f64),
                ],
                details: Vec::new(),
            },
        ));
    }
    ev_rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    ev_rows.truncate(500);
    cards.push(Card {
        id: "events".into(),
        label: "Warnings, last hour".into(),
        value: recent.to_string(),
        detail: None,
        state: if recent > 0 {
            State::Warning
        } else {
            State::Ok
        },
    });

    if snap.node_metrics.is_some() && alloc_cpu > 0.0 && alloc_mem > 0.0 {
        let pc = used_cpu / alloc_cpu * 100.0;
        let pm = used_mem / alloc_mem * 100.0;
        let load = |p: f64| {
            if p >= 90.0 {
                State::Failing
            } else if p >= 75.0 {
                State::Warning
            } else {
                State::Ok
            }
        };
        cards.push(Card {
            id: "cpu".into(),
            label: "CPU in use".into(),
            value: fmt_percent(pc),
            detail: Some(format!(
                "{} of {} cores",
                fmt_cpu(used_cpu),
                fmt_cpu(alloc_cpu)
            )),
            state: load(pc),
        });
        cards.push(Card {
            id: "memory".into(),
            label: "Memory in use".into(),
            value: fmt_percent(pm),
            detail: Some(format!(
                "{} of {}",
                fmt_bytes(used_mem),
                fmt_bytes(alloc_mem)
            )),
            state: load(pm),
        });
    }

    tables.push(Table {
        id: "nodes".into(),
        title: "Nodes".into(),
        columns: vec![
            col("name", "Name"),
            col("status", "Status"),
            col("roles", "Roles"),
            col("version", "Version"),
            num_col("cpu", "CPU"),
            num_col("memory", "Memory"),
            col("pressure", "Pressure"),
            num_col("age", "Age"),
        ],
        rows: node_rows,
        filter: None,
    });
    tables.push(Table {
        id: "workloads".into(),
        title: "Workloads".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("name", "Name"),
            col("kind", "Kind"),
            col("ready", "Ready"),
            num_col("updated", "Up to date"),
            col("images", "Images"),
            num_col("age", "Age"),
        ],
        rows: wl_rows,
        filter: Some("namespace".into()),
    });
    tables.push(Table {
        id: "pods".into(),
        title: "Pods".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("name", "Name"),
            col("status", "Status"),
            num_col("ready", "Ready"),
            num_col("restarts", "Restarts"),
            col("node", "Node"),
            num_col("cpu", "CPU"),
            num_col("memory", "Memory"),
            num_col("age", "Age"),
        ],
        rows: pod_rows,
        filter: Some("namespace".into()),
    });
    tables.push(Table {
        id: "events".into(),
        title: "Warning events".into(),
        columns: vec![
            num_col("last", "Last seen"),
            col("namespace", "Namespace"),
            col("object", "Object"),
            col("reason", "Reason"),
            col("message", "Message"),
            num_col("count", "Count"),
        ],
        rows: ev_rows.into_iter().map(|(_, r)| r).collect(),
        filter: Some("namespace".into()),
    });

    let state = cards
        .iter()
        .filter(|c| c.id != "events")
        .fold(State::Ok, |a, c| a.worst(c.state));
    // Fields a source didn't report (no IP yet, no QoS) would only show as bare labels.
    for row in tables.iter_mut().flat_map(|t| t.rows.iter_mut()) {
        row.details.retain(|d| !d.value.trim().is_empty());
    }
    let mut notes = snap.notes.clone();
    if snap.node_metrics.is_none() && snap.pod_metrics.is_none() {
        notes.push("CPU and memory need metrics-server in the cluster.".into());
    }
    Dashboard {
        source: source.to_owned(),
        state,
        cards,
        tables,
        notes,
    }
}

/// Number of pods per namespace, for the namespace filter's labels.
pub fn namespaces(snap: &Snapshot) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for p in &snap.pods {
        *out.entry(namespace(p)).or_insert(0) += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn sample() -> Snapshot {
        let mut snap = Snapshot::default();
        snap.add_list(
            Section::Nodes,
            &json!({"kind":"NodeList","items":[
                {"metadata":{"name":"cp-1","creationTimestamp":"2026-12-01T00:00:00Z",
                  "labels":{"node-role.kubernetes.io/control-plane":""}},
                 "status":{"conditions":[{"type":"Ready","status":"True"}],
                  "allocatable":{"cpu":"4","memory":"8Gi"},
                  "nodeInfo":{"kubeletVersion":"v1.34.2"}}},
                {"metadata":{"name":"w-1","creationTimestamp":"2026-12-01T00:00:00Z"},
                 "spec":{"unschedulable":true},
                 "status":{"conditions":[{"type":"Ready","status":"False"}],
                  "allocatable":{"cpu":"2","memory":"4Gi"}}}
            ]}),
        );
        snap.add_list(
            Section::Workloads,
            &json!({"kind":"List","items":[
                {"kind":"Pod","metadata":{"name":"web-1","namespace":"app","creationTimestamp":"2026-12-08T12:00:00Z"},
                 "spec":{"nodeName":"cp-1","containers":[{"name":"web"}]},
                 "status":{"phase":"Running","containerStatuses":[{"name":"web","ready":true,"restartCount":0,"state":{"running":{}}}]}},
                {"kind":"Pod","metadata":{"name":"api-1","namespace":"app"},
                 "spec":{"containers":[{"name":"api"}]},
                 "status":{"phase":"Running","containerStatuses":[{"name":"api","ready":false,"restartCount":7,
                   "state":{"waiting":{"reason":"CrashLoopBackOff"}},
                   "lastState":{"terminated":{"reason":"Error","exitCode":1}}}]}},
                {"kind":"Pod","metadata":{"name":"job-1","namespace":"app"},"status":{"phase":"Succeeded"}},
                {"kind":"Deployment","metadata":{"name":"web","namespace":"app"},
                 "spec":{"replicas":2,"template":{"spec":{"containers":[{"image":"nginx:1.29"}]}}},
                 "status":{"readyReplicas":1,"updatedReplicas":2}},
                {"kind":"DaemonSet","metadata":{"name":"agent","namespace":"kube-system"},
                 "status":{"desiredNumberScheduled":2,"numberReady":2}}
            ]}),
        );
        snap.add_list(
            Section::Events,
            &json!({"items":[{"metadata":{"name":"api-1.1","namespace":"app"},"type":"Warning",
              "reason":"BackOff","message":"Back-off restarting failed container",
              "involvedObject":{"kind":"Pod","name":"api-1"},"count":12,
              "lastTimestamp":"2026-12-08T12:40:00Z"}]}),
        );
        snap.add_list(
            Section::NodeMetrics,
            &json!({"kind":"NodeMetricsList","items":[
                {"metadata":{"name":"cp-1"},"usage":{"cpu":"2","memory":"4Gi"}}]}),
        );
        snap
    }

    const NOW: i64 = 1_796_733_828; // 2026-12-08T12:43:48Z

    #[test]
    fn cards_count_states() {
        let d = render(&sample(), "test", NOW);
        let card = |id: &str| d.cards.iter().find(|c| c.id == id).unwrap().clone();
        assert_eq!(card("nodes").value, "1/2");
        assert_eq!(card("nodes").state, State::Warning);
        // The finished job counts neither way.
        assert_eq!(card("pods").value, "1/2");
        assert_eq!(card("pods").state, State::Failing);
        assert_eq!(card("pods").detail.as_deref(), Some("0 pending, 1 failing"));
        assert_eq!(card("workloads").value, "1/2");
        assert_eq!(card("events").value, "1");
        assert_eq!(card("cpu").value, "33%");
        assert_eq!(d.state, State::Failing);
    }

    #[test]
    fn tables_show_what_kubectl_shows() {
        let d = render(&sample(), "test", NOW);
        let nodes = &d.tables[0];
        assert_eq!(nodes.rows[0].cells[2].text, "control-plane");
        assert_eq!(nodes.rows[0].cells[4].text, "2.0 (50%)");
        assert_eq!(nodes.rows[1].cells[1].text, "NotReady, SchedulingDisabled");
        assert_eq!(nodes.rows[1].state, State::Failing);
        let pods = &d.tables[2];
        // Broken pods first.
        assert_eq!(pods.rows[0].id, "app/api-1");
        assert_eq!(pods.rows[0].cells[2].text, "CrashLoopBackOff");
        assert_eq!(pods.rows[0].cells[4].text, "7");
        assert!(
            pods.rows[0]
                .details
                .iter()
                .any(|d| d.value.contains("last exit: Error (code 1)"))
        );
        let web = pods.rows.iter().find(|r| r.id == "app/web-1").unwrap();
        assert_eq!(web.cells[8].text, "43m");
        let wl = &d.tables[1];
        assert_eq!(wl.rows[0].cells[3].text, "1/2");
        assert_eq!(wl.rows[0].cells[5].text, "nginx:1.29");
    }

    #[test]
    fn missing_metrics_are_a_hint_not_an_error() {
        let mut snap = Snapshot::default();
        snap.failed(
            Section::NodeMetrics,
            "Error from server (NotFound): the server could not find the requested resource",
        );
        snap.failed(
            Section::Nodes,
            "Error from server (Forbidden): nodes is forbidden",
        );
        let d = render(&snap, "test", NOW);
        assert_eq!(d.notes.len(), 2);
        assert!(d.notes[0].starts_with("Could not read nodes: Error from server (Forbidden)"));
        assert!(d.notes[1].contains("metrics-server"));
        assert_eq!(d.state, State::Unknown);
    }
}
