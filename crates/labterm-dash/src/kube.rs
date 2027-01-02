//! Kubernetes objects to a [`Dashboard`].
//!
//! The readers ([`crate::kubectl`], [`crate::api`]) collect lists into a [`Snapshot`]; [`render`]
//! turns it into cards and tables. Only fields that `kubectl get` and `kubectl describe` show are
//! used; Secrets and ConfigMaps are never asked for, and container env values are never shown.
//!
//! What is wrong is worked out in [`crate::problems`], what belongs to what in
//! [`crate::relations`], and the tables beyond nodes, workloads, pods and events in
//! [`crate::views`].

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::explain;
use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::problems;
use crate::quantity::{bytes, cpu, fmt_bytes, fmt_cpu, fmt_percent};
use crate::relations::{Relations, object_ref};
use crate::time::{fmt_age, parse_rfc3339};
use crate::views;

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

    fn what(self) -> &'static str {
        match self {
            Section::Nodes => "nodes",
            Section::Workloads => "pods and workloads",
            Section::Events => "events",
            Section::NodeMetrics => "node metrics",
            Section::PodMetrics => "pod metrics",
        }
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
    pub jobs: Vec<Value>,
    pub cronjobs: Vec<Value>,
    pub volume_claims: Vec<Value>,
    pub events: Vec<Value>,
    pub node_metrics: Option<Vec<Value>>,
    pub pod_metrics: Option<Vec<Value>>,
    /// Sections that could not be read (all of it, or some namespaces), with the reason.
    pub failures: Vec<(Section, String)>,
    /// Some nodes, workloads or events list was read, even an empty one.
    any_read: bool,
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
        self.any_read |= !section.optional();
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
                (_, "Job") => self.jobs.push(item),
                (_, "CronJob") => self.cronjobs.push(item),
                (_, "PersistentVolumeClaim") => self.volume_claims.push(item),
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
        let failure = (section, why.to_owned());
        if !self.failures.contains(&failure) {
            self.failures.push(failure);
        }
    }

    /// Fails when nothing at all could be read, so the client shows one clear error instead of a
    /// dashboard full of zeros.
    pub fn check(&self) -> crate::Result<()> {
        match self.failures.iter().find(|(s, _)| !s.optional()) {
            Some((_, why)) if !self.any_read => Err(crate::Error::Invalid(explain::with_hint(why))),
            _ => Ok(()),
        }
    }

    pub(crate) fn section_failed(&self, section: Section) -> bool {
        self.failures.iter().any(|(s, _)| *s == section)
    }

    /// One line per cause, not per list: an expired token fails them all the same way.
    fn warnings(&self) -> Vec<String> {
        let mut causes: Vec<(String, Vec<&str>, &str)> = Vec::new();
        for (section, why) in &self.failures {
            let cause = match explain::hint(why) {
                Some(h) => h.to_owned(),
                None => explain::short(why),
            };
            let what = section.what();
            match causes.iter_mut().find(|(c, _, _)| *c == cause) {
                Some((_, sections, _)) => {
                    if !sections.contains(&what) {
                        sections.push(what);
                    }
                }
                None => causes.push((cause, vec![what], why)),
            }
        }
        causes
            .into_iter()
            .map(|(_, sections, why)| {
                format!(
                    "Could not read {}: {}",
                    sections.join(", "),
                    explain::with_hint(why)
                )
            })
            .collect()
    }
}

pub(crate) fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

pub(crate) fn n(v: &Value, path: &[&str]) -> Option<i64> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_i64()
}

pub(crate) fn name(v: &Value) -> String {
    s(v, &["metadata", "name"]).unwrap_or("").to_owned()
}

pub(crate) fn namespace(v: &Value) -> String {
    s(v, &["metadata", "namespace"]).unwrap_or("").to_owned()
}

pub(crate) fn key(v: &Value) -> String {
    let ns = namespace(v);
    if ns.is_empty() {
        name(v)
    } else {
        format!("{ns}/{}", name(v))
    }
}

pub(crate) fn age_cell(v: &Value, now: i64) -> Cell {
    match s(v, &["metadata", "creationTimestamp"]).and_then(parse_rfc3339) {
        Some(t) => Cell::num(fmt_age(now - t), (now - t) as f64),
        None => Cell::empty(),
    }
}

pub(crate) fn condition<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    v.get("status")?
        .get("conditions")?
        .as_array()?
        .iter()
        .find(|c| s(c, &["type"]) == Some(kind))
}

/// Waiting or terminated reasons that mean a container is broken, not starting.
pub(crate) const BAD_REASONS: &[&str] = &[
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

/// The container that explains a pod's state.
pub(crate) struct Culprit {
    pub container: String,
    pub init: bool,
    /// `CrashLoopBackOff`, `OOMKilled`, ...
    pub reason: String,
    pub message: String,
}

pub(crate) struct PodView {
    pub state: State,
    pub status: String,
    pub ready: (usize, usize),
    pub restarts: i64,
    pub completed: bool,
    pub culprit: Option<Culprit>,
}

pub(crate) fn array<'a>(v: &'a Value, path: &[&str]) -> &'a [Value] {
    let mut cur = v;
    for p in path {
        match cur.get(p) {
            Some(x) => cur = x,
            None => return &[],
        }
    }
    cur.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn culprit(c: &Value, init: bool) -> Option<Culprit> {
    let state = c.get("state")?;
    let st = state.get("waiting").or_else(|| state.get("terminated"))?;
    let reason = s(st, &["reason"])?;
    if init {
        // Init containers wait for their turn and end with exit code 0: both are normal.
        let ended_well =
            state.get("terminated").is_some() && n(st, &["exitCode"]).unwrap_or(0) == 0;
        if ended_well || reason == "PodInitializing" {
            return None;
        }
    }
    Some(Culprit {
        container: s(c, &["name"]).unwrap_or("").to_owned(),
        init,
        reason: reason.to_owned(),
        message: s(st, &["message"]).unwrap_or("").trim().to_owned(),
    })
}

pub(crate) fn pod_view(p: &Value) -> PodView {
    let phase = s(p, &["status", "phase"]).unwrap_or("Unknown");
    let statuses = array(p, &["status", "containerStatuses"]);
    let total = match array(p, &["spec", "containers"]).len() {
        0 => statuses.len(),
        len => len,
    };
    let ready = statuses
        .iter()
        .filter(|c| c.get("ready").and_then(Value::as_bool) == Some(true))
        .count();
    let restarts = statuses
        .iter()
        .filter_map(|c| n(c, &["restartCount"]))
        .sum();
    // A broken container explains the pod better than one that is only waiting, and a failing
    // init container explains why the others wait.
    let found: Vec<Culprit> = array(p, &["status", "initContainerStatuses"])
        .iter()
        .filter_map(|c| culprit(c, true))
        .chain(statuses.iter().filter_map(|c| culprit(c, false)))
        .collect();
    let pick = found
        .iter()
        .position(|c| BAD_REASONS.contains(&c.reason.as_str()))
        .unwrap_or(0);
    let culprit = found.into_iter().nth(pick);
    let broken = culprit
        .as_ref()
        .is_some_and(|c| BAD_REASONS.contains(&c.reason.as_str()));
    let deleting = s(p, &["metadata", "deletionTimestamp"]).is_some();
    let status = if deleting {
        "Terminating".to_owned()
    } else if let Some(r) = s(p, &["status", "reason"]) {
        r.to_owned()
    } else if let Some(c) = &culprit {
        // As kubectl shows it.
        if c.init {
            format!("Init:{}", c.reason)
        } else {
            c.reason.clone()
        }
    } else {
        phase.to_owned()
    };
    let completed = phase == "Succeeded";
    let state = if completed {
        State::Ok
    } else if phase == "Failed" || status == "Evicted" || (broken && !deleting) {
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
        culprit,
    }
}

pub(crate) struct Usage {
    pub cpu: f64,
    pub mem: f64,
}

pub(crate) fn usage_of(items: &Option<Vec<Value>>, containers: bool) -> HashMap<String, Usage> {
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

/// When an event was last seen. Newer clients only fill `series` or `eventTime`.
pub(crate) fn event_time(e: &Value) -> Option<i64> {
    [
        &["lastTimestamp"][..],
        &["series", "lastObservedTime"],
        &["eventTime"],
        &["metadata", "creationTimestamp"],
    ]
    .into_iter()
    .filter_map(|p| s(e, p).and_then(parse_rfc3339))
    .next()
}

pub(crate) fn event_count(e: &Value) -> i64 {
    n(e, &["count"])
        .or_else(|| n(e, &["series", "count"]))
        .unwrap_or(1)
}

/// Kind, namespace and name of the object an event is about.
pub(crate) fn event_object(e: &Value) -> (&str, &str, &str) {
    let get = |f: &str| s(e, &["involvedObject", f]).unwrap_or("");
    let ns = match get("namespace") {
        // Events about nodes live in `default` but name no namespace.
        "" if matches!(get("kind"), "Node" | "PersistentVolume" | "Namespace") => "",
        "" => s(e, &["metadata", "namespace"]).unwrap_or(""),
        ns => ns,
    };
    (get("kind"), ns, get("name"))
}

/// Strategy, selector and the conditions that are not as they should be.
fn workload_details(w: &Value) -> Vec<Detail> {
    let mut out = Vec::new();
    if let Some(t) =
        s(w, &["spec", "strategy", "type"]).or_else(|| s(w, &["spec", "updateStrategy", "type"]))
    {
        out.push(Detail::new("Update strategy", t));
    }
    if let Some(l) = w
        .get("spec")
        .and_then(|x| x.get("selector"))
        .and_then(|x| x.get("matchLabels"))
        .and_then(Value::as_object)
    {
        let l: Vec<String> = l
            .iter()
            .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
            .collect();
        out.push(Detail::new("Selector", l.join(", ")));
    }
    for c in array(w, &["status", "conditions"]) {
        out.push(Detail::new(
            s(c, &["type"]).unwrap_or("Condition"),
            format!(
                "{}: {}",
                s(c, &["status"]).unwrap_or(""),
                s(c, &["message"]).unwrap_or("")
            ),
        ));
    }
    out
}

/// Draw the snapshot. `now` is Unix seconds (the caller's clock), for ages.
pub fn render(snap: &Snapshot, source: &str, now: i64) -> Dashboard {
    let rel = Relations::new(snap);
    let problems = problems::find(snap, &rel, now);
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
            object: Some(object_ref("Node", "", &nm)),
            related: Vec::new(),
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
        table: Some("nodes".into()),
        label: "Nodes ready".into(),
        value: if total_nodes == 0 && snap.section_failed(Section::Nodes) {
            "?".into()
        } else {
            format!("{ready_nodes}/{total_nodes}")
        },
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
        let mut v = pod_view(p);
        // Failed pods Kubernetes keeps around after their workload recovered.
        if problems.leftover.contains(&key(p)) {
            v.state = State::Warning;
        }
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
        for (label, text) in [
            ("Message", s(p, &["status", "message"])),
            (
                "Scheduling",
                condition(p, "PodScheduled")
                    .filter(|c| s(c, &["status"]) == Some("False"))
                    .and_then(|c| s(c, &["message"])),
            ),
        ] {
            details.push(Detail::new(label, text.unwrap_or("")));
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
            object: Some(object_ref("Pod", &namespace(p), &name(p))),
            related: rel.of_pod(p),
            state: v.state,
            cells: vec![
                Cell::text(namespace(p)),
                Cell::text(name(p)),
                Cell::state(v.status, v.state),
                Cell::num(format!("{}/{}", v.ready.0, v.ready.1), v.ready.0 as f64),
                Cell::num(v.restarts.to_string(), v.restarts as f64),
                Cell::text(
                    rel.workload(&k)
                        .map(|w| w.rsplit('/').next().unwrap_or(w))
                        .unwrap_or(""),
                ),
                Cell::text(s(p, &["spec", "nodeName"]).unwrap_or("")),
                cpu_cell,
                mem_cell,
                age_cell(p, now),
            ],
            details,
            id: k,
        });
    }
    pod_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    cards.push(Card {
        id: "pods".into(),
        table: Some("pods".into()),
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
            object: Some(object_ref(kind, &namespace(w), &name(w))),
            related: rel.parents(kind, &namespace(w), &name(w)),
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
            details: workload_details(w),
        });
    }
    wl_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    cards.push(Card {
        id: "workloads".into(),
        table: Some("workloads".into()),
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
        let last = event_time(e);
        let ago = last.map(|t| now - t);
        if ago.is_some_and(|a| a <= 3600) {
            recent += 1;
        }
        let count = event_count(e);
        let (kind, obj_ns, obj_name) = event_object(e);
        let mut related = vec![object_ref(kind, obj_ns, obj_name)];
        related.extend(rel.parents(kind, obj_ns, obj_name));
        let message = s(e, &["message"]).unwrap_or("").trim();
        let first = s(e, &["firstTimestamp"]).and_then(parse_rfc3339);
        ev_rows.push((
            last.unwrap_or(0),
            Row {
                id: key(e),
                state: State::Warning,
                object: related.first().cloned(),
                related,
                cells: vec![
                    match ago {
                        Some(a) => Cell::num(fmt_age(a), a as f64),
                        None => Cell::empty(),
                    },
                    Cell::text(namespace(e)),
                    Cell::text(format!("{kind}/{obj_name}")),
                    Cell::text(s(e, &["reason"]).unwrap_or("")),
                    Cell::text(message),
                    Cell::num(count.to_string(), count as f64),
                ],
                details: vec![
                    Detail::new("Message", message),
                    Detail::new(
                        "First seen",
                        first.map(|t| fmt_age(now - t)).unwrap_or_default(),
                    ),
                    Detail::new(
                        "Reported by",
                        s(e, &["source", "component"])
                            .or_else(|| s(e, &["reportingComponent"]))
                            .unwrap_or(""),
                    ),
                ],
            },
        ));
    }
    ev_rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    ev_rows.truncate(500);
    cards.push(Card {
        id: "events".into(),
        table: Some("events".into()),
        label: "Warnings, last hour".into(),
        value: if snap.events.is_empty() && snap.section_failed(Section::Events) {
            "?".into()
        } else {
            recent.to_string()
        },
        detail: None,
        state: if snap.events.is_empty() && snap.section_failed(Section::Events) {
            State::Unknown
        } else if recent > 0 {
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
            table: Some("nodes".into()),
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
            table: Some("nodes".into()),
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

    cards.insert(0, problems.card(snap));
    tables.push(problems.table());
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
        groups: ["roles", "version", "status"].map(str::to_owned).to_vec(),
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
        groups: ["namespace", "kind"].map(str::to_owned).to_vec(),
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
            col("workload", "Workload"),
            col("node", "Node"),
            num_col("cpu", "CPU"),
            num_col("memory", "Memory"),
            num_col("age", "Age"),
        ],
        rows: pod_rows,
        filter: Some("namespace".into()),
        groups: ["namespace", "workload", "node", "status"]
            .map(str::to_owned)
            .to_vec(),
    });
    tables.push(views::namespaces(snap, &rel, &problems, &pod_use));
    tables.push(views::containers(snap, &rel));
    tables.extend(views::jobs(snap, &rel, now));
    tables.extend(views::volumes(snap, &rel, now));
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
        groups: ["reason", "namespace", "object"]
            .map(str::to_owned)
            .to_vec(),
    });

    let state = cards
        .iter()
        .filter(|c| c.id != "events")
        .fold(State::Ok, |a, c| a.worst(c.state));
    // Fields a source didn't report (no IP yet, no QoS) would only show as bare labels.
    for row in tables.iter_mut().flat_map(|t| t.rows.iter_mut()) {
        row.details.retain(|d| !d.value.trim().is_empty());
    }
    let mut notes = Vec::new();
    if snap.node_metrics.is_none()
        && snap.pod_metrics.is_none()
        && !snap.section_failed(Section::NodeMetrics)
    {
        notes.push("CPU and memory need metrics-server in the cluster.".into());
    }
    Dashboard {
        source: source.to_owned(),
        state,
        cards,
        tables,
        warnings: snap.warnings(),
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
        let table = |id: &str| d.tables.iter().find(|t| t.id == id).unwrap();
        let nodes = table("nodes");
        assert_eq!(nodes.rows[0].cells[2].text, "control-plane");
        assert_eq!(nodes.rows[0].cells[4].text, "2.0 (50%)");
        assert_eq!(nodes.rows[1].cells[1].text, "NotReady, SchedulingDisabled");
        assert_eq!(nodes.rows[1].state, State::Failing);
        let pods = table("pods");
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
        assert_eq!(web.cells[9].text, "43m");
        let wl = table("workloads");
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
        let forbidden = "Error from server (Forbidden): it is forbidden";
        snap.failed(Section::Nodes, forbidden);
        snap.failed(Section::Events, forbidden);
        assert!(snap.check().is_err());
        let d = render(&snap, "test", NOW);
        assert_eq!(
            d.notes,
            ["CPU and memory need metrics-server in the cluster."]
        );
        // One line for one cause.
        assert_eq!(d.warnings.len(), 1);
        assert!(d.warnings[0].starts_with("Could not read nodes, events: it is forbidden. "));
        assert_eq!(d.state, State::Unknown);
        // Unread is not "all fine".
        for id in ["problems", "nodes", "events"] {
            let c = d.cards.iter().find(|c| c.id == id).unwrap();
            assert_eq!((c.value.as_str(), c.state), ("?", State::Unknown), "{id}");
        }
    }

    #[test]
    fn rows_link_to_what_they_belong_to() {
        let d = render(&sample(), "test", NOW);
        let of = |object: &str| -> Vec<String> {
            d.tables
                .iter()
                .flat_map(|t| t.rows.iter().map(move |r| (t, r)))
                .filter(|(_, r)| r.related.iter().any(|x| x == object))
                .map(|(t, r)| format!("{}:{}", t.id, r.id))
                .collect()
        };
        assert_eq!(
            of("Pod/app/api-1"),
            [
                "problems:Pod/app/api-1|Keeps crashing",
                "containers:app/api-1/api",
                "events:app/api-1.1"
            ]
        );
        assert!(of("Node/cp-1").contains(&"pods:app/web-1".to_owned()));
        assert!(of("Namespace/app").contains(&"workloads:Deployment/app/web".to_owned()));
        // Every column a client may group by exists, and every row fills every column.
        for t in &d.tables {
            for g in t.groups.iter().chain(&t.filter) {
                assert!(t.columns.iter().any(|c| c.id == *g), "{}: {g}", t.id);
            }
            assert!(
                t.rows.iter().all(|r| r.cells.len() == t.columns.len()),
                "{}",
                t.id
            );
        }
        for c in &d.cards {
            assert!(
                d.tables.iter().any(|t| Some(&t.id) == c.table.as_ref()),
                "{}",
                c.id
            );
        }
    }
}
