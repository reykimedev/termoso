//! More tables of the overview: namespaces, containers, jobs and volumes.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::kube::{
    Snapshot, Usage, age_cell, array, condition, key, n, name, namespace, pod_view, s,
};
use crate::model::{Cell, Detail, Row, State, Table, col, num_col};
use crate::problems::{Problems, claim_users, exit_text, readiness};
use crate::quantity::{bytes, cpu, fmt_bytes, fmt_cpu, fmt_percent};
use crate::relations::{Relations, object_ref};
use crate::time::{fmt_age, parse_rfc3339};

fn groups(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| (*s).to_owned()).collect()
}

/// One row per namespace that has pods or workloads, counted from what was read.
pub(crate) fn namespaces(
    snap: &Snapshot,
    rel: &Relations,
    problems: &Problems,
    usage: &HashMap<String, Usage>,
) -> Table {
    #[derive(Default)]
    struct Ns {
        pods: usize,
        running: usize,
        workloads: usize,
        ready: usize,
        cpu: f64,
        mem: f64,
        nodes: BTreeMap<String, usize>,
    }
    let mut all: BTreeMap<String, Ns> = BTreeMap::new();
    for p in &snap.pods {
        let ns = all.entry(namespace(p)).or_default();
        let v = pod_view(p);
        if v.completed {
            continue;
        }
        ns.pods += 1;
        ns.running += usize::from(v.state == State::Ok);
        if let Some(u) = usage.get(&key(p)) {
            ns.cpu += u.cpu;
            ns.mem += u.mem;
        }
        for o in rel.of_pod(p) {
            if let Some(node) = o.strip_prefix("Node/") {
                *ns.nodes.entry(node.to_owned()).or_default() += 1;
            }
        }
    }
    for (kind, list) in [
        ("Deployment", &snap.deployments),
        ("StatefulSet", &snap.statefulsets),
        ("DaemonSet", &snap.daemonsets),
    ] {
        for w in list {
            let ns = all.entry(namespace(w)).or_default();
            let (ready, desired) = readiness(kind, w);
            ns.workloads += 1;
            ns.ready += usize::from(ready >= desired);
        }
    }
    let rows = all
        .into_iter()
        .map(|(nm, ns)| {
            let object = object_ref("Namespace", "", &nm);
            let found: Vec<State> = problems
                .list
                .iter()
                .filter(|p| p.related.contains(&object))
                .map(|p| p.state)
                .collect();
            let state = found.iter().fold(State::Ok, |a, s| a.worst(*s));
            let used = |v: f64, text: String| {
                if snap.pod_metrics.is_some() {
                    Cell::num(text, v)
                } else {
                    Cell::empty()
                }
            };
            let mut problem_cell = Cell::num(found.len().to_string(), found.len() as f64);
            problem_cell.state = (state != State::Ok).then_some(state);
            Row {
                id: nm.clone(),
                state,
                object: Some(object),
                cells: vec![
                    Cell::text(nm),
                    problem_cell,
                    Cell::num(
                        format!("{}/{}", ns.ready, ns.workloads),
                        ns.workloads as f64,
                    ),
                    Cell::num(format!("{}/{}", ns.running, ns.pods), ns.pods as f64),
                    used(ns.cpu, fmt_cpu(ns.cpu)),
                    used(ns.mem, fmt_bytes(ns.mem)),
                ],
                details: vec![Detail::new(
                    "Pods by node",
                    ns.nodes
                        .iter()
                        .map(|(n, c)| format!("{n}: {c}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                )],
                ..Default::default()
            }
        })
        .collect();
    Table {
        id: "namespaces".into(),
        title: "Namespaces".into(),
        columns: vec![
            col("name", "Name"),
            num_col("problems", "Problems"),
            num_col("workloads", "Workloads ready"),
            num_col("pods", "Pods running"),
            num_col("cpu", "CPU"),
            num_col("memory", "Memory"),
        ],
        rows,
        ..Default::default()
    }
}

/// `150m` of a limit of `200m` as `0.15 (75%)`.
fn of_limit(used: f64, limit: Option<f64>, text: String) -> Cell {
    match limit.filter(|l| *l > 0.0) {
        Some(l) => Cell::num(format!("{text} ({})", fmt_percent(used / l * 100.0)), used),
        None => Cell::num(text, used),
    }
}

fn probe(spec: &Value, kind: &str) -> String {
    let Some(p) = spec.get(kind) else {
        return String::new();
    };
    let port = |v: &Value| match v.get("port") {
        Some(Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        None => String::new(),
    };
    let what = if let Some(h) = p.get("httpGet") {
        format!("HTTP {} on {}", s(h, &["path"]).unwrap_or("/"), port(h))
    } else if let Some(t) = p.get("tcpSocket") {
        format!("TCP {}", port(t))
    } else if let Some(g) = p.get("grpc") {
        format!("gRPC {}", port(g))
    } else {
        "command".to_owned()
    };
    format!(
        "{what}, every {}s, fails after {}",
        n(p, &["periodSeconds"]).unwrap_or(10),
        n(p, &["failureThreshold"]).unwrap_or(3)
    )
}

/// Every container of every pod that has not finished.
pub(crate) fn containers(snap: &Snapshot, rel: &Relations) -> Table {
    let mut used: HashMap<(String, String), (f64, f64)> = HashMap::new();
    for m in snap.pod_metrics.iter().flatten() {
        for c in array(m, &["containers"]) {
            used.insert(
                (key(m), name_of(c)),
                (
                    s(c, &["usage", "cpu"]).and_then(cpu).unwrap_or(0.0),
                    s(c, &["usage", "memory"]).and_then(bytes).unwrap_or(0.0),
                ),
            );
        }
    }
    let mut rows = Vec::new();
    for p in &snap.pods {
        if pod_view(p).completed {
            continue;
        }
        let (ns, pod) = (namespace(p), name(p));
        for (field, statuses, init) in [
            ("initContainers", "initContainerStatuses", true),
            ("containers", "containerStatuses", false),
        ] {
            for spec in array(p, &["spec", field]) {
                let cname = name_of(spec);
                let st = array(p, &["status", statuses])
                    .iter()
                    .find(|c| name_of(c) == cname);
                let (status, state) = container_state(st, init);
                let restarts = st.and_then(|c| n(c, &["restartCount"])).unwrap_or(0);
                let (cpu_cell, mem_cell) = match used.get(&(key(p), cname.clone())) {
                    Some((c, m)) => (
                        of_limit(
                            *c,
                            s(spec, &["resources", "limits", "cpu"]).and_then(cpu),
                            fmt_cpu(*c),
                        ),
                        of_limit(
                            *m,
                            s(spec, &["resources", "limits", "memory"]).and_then(bytes),
                            fmt_bytes(*m),
                        ),
                    ),
                    None => (Cell::empty(), Cell::empty()),
                };
                let amounts = |what: &str| {
                    ["cpu", "memory"]
                        .iter()
                        .filter_map(|r| Some(format!("{} {r}", s(spec, &["resources", what, r])?)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let last = st
                    .and_then(|c| c.get("lastState"))
                    .and_then(|l| l.get("terminated"))
                    .or_else(|| {
                        st.and_then(|c| c.get("state"))
                            .and_then(|l| l.get("terminated"))
                    });
                let mut related = vec![object_ref("Pod", &ns, &pod)];
                related.extend(rel.of_pod(p));
                rows.push(Row {
                    id: format!("{ns}/{pod}/{cname}"),
                    state,
                    related,
                    cells: vec![
                        Cell::text(ns.as_str()),
                        Cell::text(pod.as_str()),
                        Cell::text(if init {
                            format!("{cname} (init)")
                        } else {
                            cname
                        }),
                        Cell::state(status, state),
                        Cell::num(restarts.to_string(), restarts as f64),
                        cpu_cell,
                        mem_cell,
                        Cell::text(s(spec, &["image"]).unwrap_or("")),
                    ],
                    details: vec![
                        Detail::new("Image", s(spec, &["image"]).unwrap_or("")),
                        Detail::new("Last exit", last.map(exit_text).unwrap_or_default()),
                        Detail::new(
                            "Last message",
                            last.and_then(|t| s(t, &["message"])).unwrap_or("").trim(),
                        ),
                        Detail::new(
                            "Waiting",
                            st.and_then(|c| s(c, &["state", "waiting", "message"]))
                                .unwrap_or(""),
                        ),
                        Detail::new("Requests", amounts("requests")),
                        Detail::new("Limits", amounts("limits")),
                        Detail::new("Readiness check", probe(spec, "readinessProbe")),
                        Detail::new("Liveness check", probe(spec, "livenessProbe")),
                        Detail::new(
                            "Ports",
                            array(spec, &["ports"])
                                .iter()
                                .filter_map(|p| {
                                    Some(format!(
                                        "{}/{}",
                                        n(p, &["containerPort"])?,
                                        s(p, &["protocol"]).unwrap_or("TCP")
                                    ))
                                })
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    ],
                    ..Default::default()
                });
            }
        }
    }
    rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    Table {
        id: "containers".into(),
        title: "Containers".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("pod", "Pod"),
            col("name", "Name"),
            col("status", "Status"),
            num_col("restarts", "Restarts"),
            num_col("cpu", "CPU (of limit)"),
            num_col("memory", "Memory (of limit)"),
            col("image", "Image"),
        ],
        rows,
        filter: Some("namespace".into()),
        groups: groups(&["namespace", "pod", "image", "status"]),
    }
}

fn name_of(v: &Value) -> String {
    s(v, &["name"]).unwrap_or("").to_owned()
}

fn container_state(st: Option<&Value>, init: bool) -> (String, State) {
    let Some(st) = st else {
        return ("Waiting".into(), State::Unknown);
    };
    let ready = st.get("ready").and_then(Value::as_bool) == Some(true);
    let at = |k: &str| st.get("state").and_then(|x| x.get(k));
    if let Some(w) = at("waiting") {
        let r = s(w, &["reason"]).unwrap_or("Waiting");
        let state = if crate::kube::BAD_REASONS.contains(&r) {
            State::Failing
        } else {
            State::Warning
        };
        return (r.to_owned(), state);
    }
    if let Some(t) = at("terminated") {
        let ok = n(t, &["exitCode"]).unwrap_or(0) == 0;
        let r = s(t, &["reason"]).unwrap_or(if ok { "Completed" } else { "Error" });
        return (r.to_owned(), if ok { State::Ok } else { State::Failing });
    }
    if at("running").is_some() {
        return if ready || init {
            ("Running".into(), State::Ok)
        } else {
            ("Running, not ready".into(), State::Warning)
        };
    }
    ("Unknown".into(), State::Unknown)
}

/// Cron jobs and jobs, when there are any.
pub(crate) fn jobs(snap: &Snapshot, rel: &Relations, now: i64) -> Option<Table> {
    if snap.jobs.is_empty() && snap.cronjobs.is_empty() {
        return None;
    }
    let ago = |v: &Value, path: &[&str]| match s(v, path).and_then(parse_rfc3339) {
        Some(t) => Cell::num(fmt_age(now - t), (now - t) as f64),
        None => Cell::empty(),
    };
    let mut rows = Vec::new();
    for c in &snap.cronjobs {
        let active = array(c, &["status", "active"]).len();
        let suspended = c
            .get("spec")
            .and_then(|x| x.get("suspend"))
            .and_then(Value::as_bool)
            == Some(true);
        let (status, state) = if suspended {
            ("Suspended".to_owned(), State::Unknown)
        } else if active > 0 {
            (format!("{active} running"), State::Ok)
        } else {
            ("Waiting for next run".to_owned(), State::Ok)
        };
        rows.push(job_row(
            c,
            "CronJob",
            rel,
            (status, state),
            [
                Cell::empty(),
                Cell::text(s(c, &["spec", "schedule"]).unwrap_or("")),
                ago(c, &["status", "lastScheduleTime"]),
                age_cell(c, now),
            ],
            vec![
                Detail::new(
                    "Last success",
                    ago(c, &["status", "lastSuccessfulTime"]).text,
                ),
                Detail::new("Time zone", s(c, &["spec", "timeZone"]).unwrap_or("")),
                Detail::new(
                    "Overlapping runs",
                    s(c, &["spec", "concurrencyPolicy"]).unwrap_or(""),
                ),
            ],
        ));
    }
    for j in &snap.jobs {
        let is = |k: &str| condition(j, k).filter(|c| s(c, &["status"]) == Some("True"));
        let status = if is("Failed").is_some() {
            ("Failed".to_owned(), State::Failing)
        } else if is("Complete").is_some() {
            ("Complete".to_owned(), State::Ok)
        } else if is("Suspended").is_some() {
            ("Suspended".to_owned(), State::Unknown)
        } else {
            ("Running".to_owned(), State::Ok)
        };
        rows.push(job_row(
            j,
            "Job",
            rel,
            status,
            [
                Cell::text(format!(
                    "{}/{}",
                    n(j, &["status", "succeeded"]).unwrap_or(0),
                    n(j, &["spec", "completions"]).unwrap_or(1)
                )),
                Cell::empty(),
                ago(j, &["status", "startTime"]),
                age_cell(j, now),
            ],
            vec![
                Detail::new(
                    "Message",
                    is("Failed").and_then(|c| s(c, &["message"])).unwrap_or(""),
                ),
                Detail::new(
                    "Failed pods",
                    n(j, &["status", "failed"])
                        .map(|n| n.to_string())
                        .unwrap_or_default(),
                ),
            ],
        ));
    }
    rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    Some(Table {
        id: "jobs".into(),
        title: "Jobs".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("name", "Name"),
            col("kind", "Kind"),
            col("status", "Status"),
            col("completions", "Done"),
            col("schedule", "Schedule"),
            num_col("last", "Last run"),
            num_col("age", "Age"),
        ],
        rows,
        filter: Some("namespace".into()),
        groups: groups(&["namespace", "kind", "status"]),
    })
}

fn job_row(
    v: &Value,
    kind: &str,
    rel: &Relations,
    (status, state): (String, State),
    rest: [Cell; 4],
    details: Vec<Detail>,
) -> Row {
    let (ns, nm) = (namespace(v), name(v));
    let object = object_ref(kind, &ns, &nm);
    let mut cells = vec![
        Cell::text(ns.as_str()),
        Cell::text(nm.as_str()),
        Cell::text(kind),
        Cell::state(status, state),
    ];
    cells.extend(rest);
    Row {
        id: object.clone(),
        state,
        object: Some(object),
        related: rel.parents(kind, &ns, &nm),
        cells,
        details,
    }
}

/// Persistent volume claims, when there are any.
pub(crate) fn volumes(snap: &Snapshot, rel: &Relations, now: i64) -> Option<Table> {
    if snap.volume_claims.is_empty() {
        return None;
    }
    let mut rows: Vec<Row> = snap
        .volume_claims
        .iter()
        .map(|c| {
            let (ns, nm) = (namespace(c), name(c));
            let users = claim_users(snap, c);
            let phase = s(c, &["status", "phase"]).unwrap_or("Unknown");
            let state = match phase {
                "Bound" => State::Ok,
                "Lost" => State::Failing,
                "Pending" if !users.is_empty() => State::Warning,
                _ => State::Unknown,
            };
            let size = s(c, &["status", "capacity", "storage"])
                .or_else(|| s(c, &["spec", "resources", "requests", "storage"]))
                .unwrap_or("");
            let mut related = vec![object_ref("Namespace", "", &ns)];
            for p in &users {
                related.push(object_ref("Pod", &ns, &name(p)));
                related.extend(rel.of_pod(p));
            }
            related.sort();
            related.dedup();
            Row {
                id: format!("{ns}/{nm}"),
                state,
                object: Some(object_ref("PersistentVolumeClaim", &ns, &nm)),
                related,
                cells: vec![
                    Cell::text(ns.as_str()),
                    Cell::text(nm.as_str()),
                    Cell::state(phase, state),
                    match bytes(size) {
                        Some(b) => Cell::num(size, b),
                        None => Cell::text(size),
                    },
                    Cell::text(s(c, &["spec", "storageClassName"]).unwrap_or("")),
                    Cell::text(users.iter().map(|p| name(p)).collect::<Vec<_>>().join(", ")),
                    age_cell(c, now),
                ],
                details: vec![
                    Detail::new("Volume", s(c, &["spec", "volumeName"]).unwrap_or("")),
                    Detail::new(
                        "Access",
                        array(c, &["spec", "accessModes"])
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                ],
            }
        })
        .collect();
    rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));
    Some(Table {
        id: "volumes".into(),
        title: "Volumes".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("name", "Name"),
            col("status", "Status"),
            num_col("size", "Size"),
            col("class", "Storage class"),
            col("pods", "Used by"),
            num_col("age", "Age"),
        ],
        rows,
        filter: Some("namespace".into()),
        groups: groups(&["namespace", "class", "status"]),
    })
}
