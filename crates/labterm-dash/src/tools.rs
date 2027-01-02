//! Tools that run inside a cluster, read through the API server's service proxy
//! (`/api/v1/namespaces/<ns>/services/<scheme>:<name>:<port>/proxy/...`):
//!
//! - **Alertmanager** (`/api/v2/alerts`): firing alerts as a card and a table;
//! - **VictoriaLogs** (`/select/logsql/query`): a LogsQL query as a table of log lines.
//!
//! The proxy reuses the cluster's sign-in, CA pin and way in, so nothing about the tools needs
//! its own credential. The kubectl source reaches the same paths with `kubectl get --raw`.
//! Both answers come back as a [`Dashboard`], so every client draws them with the dashboard
//! view it already has. Reading only: no silences are made or expired here.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::kubectl::valid_namespace;
use crate::model::{Card, Cell, Column, Dashboard, Detail, Row, State, Table};
use crate::resources::{kubectl, kubectl_error, quote};
use crate::time::{fmt_age, parse_rfc3339};
use crate::{Error, Result};

/// [`Tool::kind`] of Prometheus Alertmanager.
pub const ALERTMANAGER: &str = "alertmanager";
/// [`Tool::kind`] of VictoriaLogs.
pub const VICTORIALOGS: &str = "victorialogs";

/// Most log lines one query returns.
pub const LOG_LIMIT: usize = 500;

/// Alerts that are always on by design (dead man's switches), left out of the table.
const ALWAYS_ON: &[&str] = &["Watchdog", "InfoInhibitor"];

/// A Service that serves a tool.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    /// [`ALERTMANAGER`] or [`VICTORIALOGS`].
    pub kind: String,
    pub namespace: String,
    pub service: String,
    /// Port name or number.
    pub port: String,
    /// `https`, or empty for `http`.
    #[serde(default)]
    pub scheme: String,
    /// Path the tool is served under (`/alertmanager`), or empty.
    #[serde(default)]
    pub path: String,
}

impl Tool {
    /// `alertmanager-main in monitoring`.
    pub fn label(&self) -> String {
        format!("{} in {}", self.service, self.namespace)
    }

    /// Checks every part that goes into the proxy path.
    pub fn validate(&self) -> Result<()> {
        if !valid_namespace(&self.namespace) {
            return Err(Error::Invalid(format!(
                "not a namespace name: {}",
                self.namespace
            )));
        }
        if !valid_namespace(&self.service) {
            return Err(Error::Invalid(format!(
                "not a service name: {}",
                self.service
            )));
        }
        let port_ok = !self.port.is_empty()
            && self.port.len() <= 15
            && self
                .port
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !self.port.starts_with('-')
            && !self.port.ends_with('-');
        if !port_ok {
            return Err(Error::Invalid(format!("not a port name: {}", self.port)));
        }
        if !matches!(self.scheme.as_str(), "" | "http" | "https") {
            return Err(Error::Invalid(format!("not a scheme: {}", self.scheme)));
        }
        let path_ok = self.path.is_empty()
            || (self.path.starts_with('/')
                && !self.path.contains("..")
                && self
                    .path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b)));
        if !path_ok {
            return Err(Error::Invalid(format!("not a usable path: {}", self.path)));
        }
        Ok(())
    }

    /// The proxy path for `sub` (`/api/v2/alerts`, with its query string) under `prefix`
    /// (the API server's own path prefix, usually empty).
    pub fn proxy_path(&self, prefix: &str, sub: &str) -> Result<String> {
        self.validate()?;
        let scheme = if self.scheme == "https" { "https:" } else { "" };
        Ok(format!(
            "{prefix}/api/v1/namespaces/{}/services/{scheme}{}:{}/proxy{}{sub}",
            self.namespace,
            self.service,
            self.port,
            self.path.trim_end_matches('/'),
        ))
    }
}

/// A tool setting as people write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    /// Empty: look for it by its usual Service names.
    Find,
    /// `off`: not used.
    Off,
    /// `[http(s)://]namespace/service:port[/path]`.
    Service(Tool),
}

impl Tool {
    /// `[https://]namespace/service:port[/path]`, the form [`parse_spec`] reads.
    pub fn spec(&self) -> String {
        format!(
            "{}{}/{}:{}{}",
            if self.scheme == "https" {
                "https://"
            } else {
                ""
            },
            self.namespace,
            self.service,
            self.port,
            self.path
        )
    }
}

/// Reads a tool setting for `kind` (see [`Spec`]).
pub fn parse_spec(kind: &str, spec: &str) -> Result<Spec> {
    let s = spec.trim();
    if s.is_empty() {
        return Ok(Spec::Find);
    }
    if s.eq_ignore_ascii_case("off") {
        return Ok(Spec::Off);
    }
    let bad = || {
        Error::Invalid(format!(
            "Write {kind} as namespace/service:port (like monitoring/alertmanager:9093), or off."
        ))
    };
    let (scheme, rest) = if let Some(r) = s.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = s.strip_prefix("http://") {
        ("", r)
    } else {
        ("", s)
    };
    let (namespace, rest) = rest.split_once('/').ok_or_else(bad)?;
    let (service, rest) = rest.split_once(':').ok_or_else(bad)?;
    let (port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let t = Tool {
        kind: kind.into(),
        namespace: namespace.into(),
        service: service.into(),
        port: port.into(),
        scheme: scheme.into(),
        path: path.trim_end_matches('/').into(),
    };
    t.validate()?;
    Ok(Spec::Service(t))
}

/// Percent-encoding for a query value (everything but RFC 3986 unreserved characters).
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ── finding the tools ──

/// The tools found in a Service list (`/api/v1/services`, or `kubectl get services -A -o json`),
/// by the names and ports their usual charts use. One per kind, the best match.
pub fn find(services: &[u8]) -> Result<Vec<Tool>> {
    let v: Value = serde_json::from_slice(services).map_err(|e| Error::Parse(e.to_string()))?;
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::Parse("no Service list".into()))?;
    let mut best: Vec<(i32, Tool)> = Vec::new();
    for svc in items {
        let name = str_at(svc, &["metadata", "name"]).unwrap_or_default();
        let ns = str_at(svc, &["metadata", "namespace"]).unwrap_or_default();
        let headless = str_at(svc, &["spec", "clusterIP"]) == Some("None");
        let ports = svc
            .pointer("/spec/ports")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for (kind, score, port) in [
            match_alertmanager(name, &ports),
            match_victorialogs(name, &ports),
        ]
        .into_iter()
        .flatten()
        {
            // A ClusterIP Service balances over the replicas; the headless one names pods.
            let score = score - i32::from(headless) * 5;
            let tool = Tool {
                kind: kind.into(),
                namespace: ns.into(),
                service: name.into(),
                port,
                scheme: String::new(),
                path: String::new(),
            };
            if tool.validate().is_err() {
                continue;
            }
            match best.iter_mut().find(|(_, t)| t.kind == kind) {
                Some(b) if b.0 >= score => {}
                Some(b) => *b = (score, tool),
                None => best.push((score, tool)),
            }
        }
    }
    let mut out: Vec<Tool> = best.into_iter().map(|(_, t)| t).collect();
    out.sort_by(|a, b| a.kind.cmp(&b.kind));
    Ok(out)
}

fn port_of(ports: &[Value], numbers: &[u64], names: &[&str]) -> Option<(i32, String)> {
    for p in ports {
        let n = p.get("port").and_then(Value::as_u64);
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        if n.is_some_and(|n| numbers.contains(&n)) {
            return Some((
                10,
                if name.is_empty() {
                    n.unwrap_or_default().to_string()
                } else {
                    name.to_owned()
                },
            ));
        }
        if names.contains(&name) {
            return Some((5, name.to_owned()));
        }
    }
    // One port only: that is it.
    match ports {
        [p] => {
            let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
            let n = p.get("port").and_then(Value::as_u64)?;
            Some((
                1,
                if name.is_empty() {
                    n.to_string()
                } else {
                    name.to_owned()
                },
            ))
        }
        _ => None,
    }
}

fn match_alertmanager(name: &str, ports: &[Value]) -> Option<(&'static str, i32, String)> {
    if !name.contains("alertmanager") {
        return None;
    }
    let (score, port) = port_of(ports, &[9093], &["web", "http-web", "http"])?;
    // `alertmanager-operated` is the operator's headless Service; the chart's own one is better.
    Some((
        ALERTMANAGER,
        score + i32::from(!name.ends_with("-operated")),
        port,
    ))
}

fn match_victorialogs(name: &str, ports: &[Value]) -> Option<(&'static str, i32, String)> {
    let named = [
        "victoria-logs",
        "victorialogs",
        "vlogs",
        "vlsingle",
        "vlselect",
        "vlcluster",
    ]
    .iter()
    .any(|n| name.contains(n));
    // A VictoriaLogs cluster takes queries on vlselect, never on vlinsert or vlstorage.
    if !named || name.contains("vlinsert") || name.contains("vlstorage") || name.contains("insert")
    {
        return None;
    }
    let (score, port) = port_of(ports, &[9428, 9471], &["http"])?;
    Some((VICTORIALOGS, score, port))
}

// ── Alertmanager ──

/// Path of the alert list (active alerts, silenced and inhibited ones included).
pub const ALERTS_PATH: &str = "/api/v2/alerts";

fn severity_state(sev: &str) -> State {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "error" | "page" | "high" => State::Failing,
        "warning" | "warn" | "medium" => State::Warning,
        _ => State::Unknown,
    }
}

const TARGET_LABELS: &[&str] = &[
    "pod",
    "node",
    "deployment",
    "statefulset",
    "daemonset",
    "job_name",
    "persistentvolumeclaim",
    "service",
    "instance",
];

/// Alertmanager's `/api/v2/alerts` answer as a dashboard: a card for the firing alerts and a
/// table, worst first. `now` is the reader's clock (Unix seconds), for "since".
pub fn alerts(body: &[u8], source: &str, now: i64) -> Result<Dashboard> {
    let v: Value = serde_json::from_slice(body).map_err(|e| Error::Parse(e.to_string()))?;
    let list = v
        .as_array()
        .ok_or_else(|| Error::Parse("Alertmanager did not answer with a list of alerts".into()))?;
    let mut rows = Vec::new();
    let (mut critical, mut warning, mut other, mut silenced, mut hidden) = (0, 0, 0, 0, 0);
    for a in list {
        let labels = a
            .get("labels")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let ann = a
            .get("annotations")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let label = |k: &str| labels.get(k).and_then(Value::as_str).unwrap_or_default();
        let name = label("alertname");
        if ALWAYS_ON.contains(&name) {
            hidden += 1;
            continue;
        }
        let sev = label("severity");
        let st = str_at(a, &["status", "state"]).unwrap_or("active");
        let suppressed = st != "active";
        let mut state = severity_state(sev);
        if suppressed {
            silenced += 1;
            state = State::Unknown;
        } else {
            match state {
                State::Failing => critical += 1,
                State::Warning => warning += 1,
                _ => other += 1,
            }
        }
        let target = TARGET_LABELS
            .iter()
            .find_map(|k| labels.get(*k).and_then(Value::as_str))
            .unwrap_or_default();
        let since = a
            .get("startsAt")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339);
        let summary = ann
            .get("summary")
            .or_else(|| ann.get("message"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let sev_text = match (suppressed, sev.is_empty()) {
            (true, _) => format!("{} (silenced)", if sev.is_empty() { "none" } else { sev }),
            (false, true) => "none".to_owned(),
            (false, false) => sev.to_owned(),
        };
        let mut details = Vec::new();
        if let Some(d) = ann.get("description").and_then(Value::as_str) {
            details.push(Detail::new("Description", d));
        }
        if let Some(r) = ann.get("runbook_url").and_then(Value::as_str) {
            details.push(Detail::new("Runbook", r));
        }
        if suppressed {
            let by = |k: &str| {
                a.pointer(&format!("/status/{k}"))
                    .and_then(Value::as_array)
                    .map(|l| l.len())
                    .unwrap_or(0)
            };
            details.push(Detail::new(
                "State",
                format!(
                    "{st} ({} silences, {} inhibiting alerts)",
                    by("silencedBy"),
                    by("inhibitedBy")
                ),
            ));
        }
        details.push(Detail::new("Labels", labels_text(&labels)));
        if let Some(g) = a.get("generatorURL").and_then(Value::as_str)
            && !g.is_empty()
        {
            details.push(Detail::new("Source", g));
        }
        let id = a
            .get("fingerprint")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{name}/{}", rows.len()));
        rows.push(Row {
            id,
            state,
            cells: vec![
                Cell::state(sev_text, state),
                Cell::text(name),
                Cell::text(label("namespace")),
                Cell::text(target),
                match since {
                    Some(t) => Cell::num(fmt_age(now - t), (now - t) as f64),
                    None => Cell::empty(),
                },
                Cell::text(summary),
            ],
            details,
            ..Default::default()
        });
    }
    // Worst first, then the oldest.
    rows.sort_by(|a, b| {
        b.state.cmp(&a.state).then_with(|| {
            let s = |r: &Row| r.cells[4].sort.unwrap_or(0.0);
            s(b).partial_cmp(&s(a)).unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    let firing = critical + warning + other;
    let state = if critical > 0 {
        State::Failing
    } else if warning > 0 {
        State::Warning
    } else {
        State::Ok
    };
    let mut parts = Vec::new();
    if critical > 0 {
        parts.push(format!("{critical} critical"));
    }
    if warning > 0 {
        parts.push(format!("{warning} warning"));
    }
    if other > 0 {
        parts.push(format!("{other} other"));
    }
    if silenced > 0 {
        parts.push(format!("{silenced} silenced"));
    }
    let mut notes = Vec::new();
    if hidden > 0 {
        notes.push(format!(
            "{hidden} always-on alert{} (Watchdog, InfoInhibitor) left out.",
            if hidden == 1 { "" } else { "s" }
        ));
    }
    Ok(Dashboard {
        source: source.to_owned(),
        state,
        cards: vec![Card {
            id: "alerts".into(),
            label: "Alerts firing".into(),
            value: firing.to_string(),
            detail: (!parts.is_empty()).then(|| parts.join(" · ")),
            state,
            ..Default::default()
        }],
        tables: vec![Table {
            id: "alerts".into(),
            title: "Alerts".into(),
            columns: vec![
                col("severity", "Severity"),
                col("alert", "Alert"),
                col("namespace", "Namespace"),
                col("target", "Target"),
                Column {
                    id: "since".into(),
                    label: "Since".into(),
                    numeric: true,
                },
                col("summary", "Summary"),
            ],
            rows,
            filter: Some("namespace".into()),
            ..Default::default()
        }],
        notes,
        ..Default::default()
    })
}

fn labels_text(labels: &Map<String, Value>) -> String {
    let mut l: Vec<String> = labels
        .iter()
        .filter(|(k, _)| *k != "alertname")
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default()))
        .collect();
    l.sort();
    l.join(", ")
}

// ── VictoriaLogs ──

/// Time windows offered for a log query, in LogsQL's `_time:` form.
pub const LOG_RANGES: &[&str] = &["5m", "15m", "1h", "6h", "24h", "7d"];

/// The query path for a LogsQL `query` over the last `range` (one of [`LOG_RANGES`]), newest
/// lines first, at most [`LOG_LIMIT`].
pub fn logs_path(query: &str, range: &str) -> Result<String> {
    if !LOG_RANGES.contains(&range) {
        return Err(Error::Invalid(format!("not a time range: {range}")));
    }
    let q = query.trim();
    if q.len() > 4096 {
        return Err(Error::Invalid("the query is too long".into()));
    }
    let full = if q.is_empty() || q == "*" {
        format!("_time:{range} | sort by (_time desc) | limit {LOG_LIMIT}")
    } else {
        format!("_time:{range} ({q}) | sort by (_time desc) | limit {LOG_LIMIT}")
    };
    Ok(format!("/select/logsql/query?query={}", encode(&full)))
}

const NS_FIELDS: &[&str] = &[
    "kubernetes.pod_namespace",
    "kubernetes.namespace_name",
    "kubernetes_namespace_name",
    "k8s.namespace.name",
    "namespace",
];
const POD_FIELDS: &[&str] = &[
    "kubernetes.pod_name",
    "kubernetes_pod_name",
    "k8s.pod.name",
    "pod",
];
const CONTAINER_FIELDS: &[&str] = &[
    "kubernetes.container_name",
    "kubernetes_container_name",
    "k8s.container.name",
    "container",
];
const LEVEL_FIELDS: &[&str] = &["level", "severity", "log.level", "lvl"];

fn first<'a>(o: &'a Map<String, Value>, keys: &[&str]) -> &'a str {
    keys.iter()
        .find_map(|k| o.get(*k).and_then(Value::as_str))
        .unwrap_or_default()
}

fn level_state(l: &str) -> State {
    match l.to_ascii_lowercase().as_str() {
        "error" | "err" | "fatal" | "critical" | "crit" | "panic" | "alert" | "emerg" => {
            State::Failing
        }
        "warn" | "warning" => State::Warning,
        "" => State::Unknown,
        _ => State::Ok,
    }
}

/// VictoriaLogs' answer (one JSON object per line) as a dashboard with one table.
pub fn logs(body: &[u8], source: &str) -> Result<Dashboard> {
    let text = String::from_utf8_lossy(body);
    let mut rows = Vec::new();
    let mut bad = 0;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(Value::Object(o)) = serde_json::from_str::<Value>(line) else {
            bad += 1;
            continue;
        };
        let time = o.get("_time").and_then(Value::as_str).unwrap_or_default();
        let t = parse_rfc3339(time);
        let level = first(&o, LEVEL_FIELDS);
        let mut details: Vec<Detail> = o
            .iter()
            .filter(|(k, _)| *k != "_msg")
            .map(|(k, v)| {
                Detail::new(
                    k.clone(),
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string()),
                )
            })
            .collect();
        details.sort_by(|a, b| a.label.cmp(&b.label));
        rows.push(Row {
            id: format!("{i}:{time}"),
            state: level_state(level),
            cells: vec![
                match t {
                    Some(t) => Cell::num(short_time(time), t as f64),
                    None => Cell::text(time),
                },
                Cell::text(first(&o, NS_FIELDS)),
                Cell::text(first(&o, POD_FIELDS)),
                Cell::text(first(&o, CONTAINER_FIELDS)),
                Cell::text(
                    o.get("_msg")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim_end(),
                ),
            ],
            details,
            ..Default::default()
        });
    }
    let mut notes = Vec::new();
    if rows.len() >= LOG_LIMIT {
        notes.push(format!("Showing the newest {LOG_LIMIT} lines only."));
    }
    if bad > 0 {
        notes.push(format!("{bad} lines could not be read."));
    }
    let state = rows.iter().map(|r| r.state).fold(State::Ok, State::worst);
    Ok(Dashboard {
        source: source.to_owned(),
        state,
        cards: Vec::new(),
        tables: vec![Table {
            id: "logs".into(),
            title: "Logs".into(),
            columns: vec![
                Column {
                    id: "time".into(),
                    label: "Time".into(),
                    numeric: true,
                },
                col("namespace", "Namespace"),
                col("pod", "Pod"),
                col("container", "Container"),
                col("message", "Message"),
            ],
            rows,
            filter: Some("namespace".into()),
            ..Default::default()
        }],
        notes,
        ..Default::default()
    })
}

/// `2026-12-08T13:04:05.123Z` as `2026-12-08 13:04:05`.
fn short_time(t: &str) -> String {
    match t.get(..19) {
        Some(s) => s.replacen('T', " ", 1),
        None => t.to_owned(),
    }
}

// ── answers through the proxy ──

/// An error the proxy or the tool answered with, readable for a person.
pub fn proxy_error(status: u16, body: &[u8]) -> Error {
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    let detail = serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| text.chars().take(300).collect());
    let hint = match status {
        403 => " (the sign-in may lack the services/proxy right)",
        404 | 503 => " (is the Service there and are its pods ready?)",
        _ => "",
    };
    Error::Invalid(format!("HTTP {status}{hint}: {detail}"))
}

// ── kubectl ──

/// `kubectl get services -A -o json`, for [`find`].
pub fn kubectl_services_script(context: Option<&str>) -> Result<String> {
    Ok(format!(
        "{}k get services -A -o json 2>&1",
        kubectl(context)?
    ))
}

/// `kubectl get --raw` on a proxy path from [`Tool::proxy_path`] (with an empty prefix).
pub fn kubectl_raw_script(context: Option<&str>, path: &str) -> Result<String> {
    if !path.starts_with("/api/v1/namespaces/") || path.contains('\'') || path.contains('\n') {
        return Err(Error::Invalid("not a service proxy path".into()));
    }
    Ok(format!(
        "{}k get --raw {} 2>&1",
        kubectl(context)?,
        quote(path)
    ))
}

/// The output of [`kubectl_raw_script`] or [`kubectl_services_script`]: the body, or the error
/// kubectl printed.
pub fn kubectl_raw(out: &str) -> Result<&str> {
    if let Some(e) = kubectl_error(out) {
        return Err(e);
    }
    Ok(out)
}

fn col(id: &str, label: &str) -> Column {
    Column {
        id: id.into(),
        label: label.into(),
        numeric: false,
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(*p)?;
    }
    cur.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn am() -> Tool {
        Tool {
            kind: ALERTMANAGER.into(),
            namespace: "monitoring".into(),
            service: "kps-alertmanager".into(),
            port: "http-web".into(),
            scheme: String::new(),
            path: String::new(),
        }
    }

    #[test]
    fn proxy_paths_are_checked() {
        assert_eq!(
            am().proxy_path("", ALERTS_PATH).unwrap(),
            "/api/v1/namespaces/monitoring/services/kps-alertmanager:http-web/proxy/api/v2/alerts"
        );
        let mut t = am();
        t.scheme = "https".into();
        t.path = "/am/".into();
        assert_eq!(
            t.proxy_path("/k8s", "/x").unwrap(),
            "/k8s/api/v1/namespaces/monitoring/services/https:kps-alertmanager:http-web/proxy/am/x"
        );
        for bad in [
            Tool {
                namespace: "Bad NS".into(),
                ..am()
            },
            Tool {
                service: "a/b".into(),
                ..am()
            },
            Tool {
                port: "9093;rm".into(),
                ..am()
            },
            Tool {
                path: "/../secret".into(),
                ..am()
            },
            Tool {
                scheme: "ftp".into(),
                ..am()
            },
        ] {
            assert!(bad.proxy_path("", ALERTS_PATH).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn finds_tools_by_their_usual_names() {
        let svcs = br#"{"items":[
          {"metadata":{"name":"alertmanager-operated","namespace":"monitoring"},
           "spec":{"clusterIP":"None","ports":[{"name":"web","port":9093},{"name":"tcp-mesh","port":9094}]}},
          {"metadata":{"name":"kps-alertmanager","namespace":"monitoring"},
           "spec":{"clusterIP":"10.43.0.9","ports":[{"name":"http-web","port":9093},{"name":"reloader-web","port":8080}]}},
          {"metadata":{"name":"vlcluster-vlinsert","namespace":"logs"},"spec":{"ports":[{"name":"http","port":9481}]}},
          {"metadata":{"name":"vlcluster-vlselect","namespace":"logs"},"spec":{"ports":[{"name":"http","port":9471}]}},
          {"metadata":{"name":"grafana","namespace":"monitoring"},"spec":{"ports":[{"name":"http","port":80}]}}
        ]}"#;
        let found = find(svcs).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, ALERTMANAGER);
        assert_eq!(found[0].service, "kps-alertmanager");
        assert_eq!(found[0].port, "http-web");
        assert_eq!(found[1].kind, VICTORIALOGS);
        assert_eq!(found[1].service, "vlcluster-vlselect");
    }

    #[test]
    fn alerts_become_a_card_and_a_table() {
        let body = br#"[
          {"labels":{"alertname":"Watchdog","severity":"none"},"annotations":{},"startsAt":"2026-12-08T10:00:00Z","status":{"state":"active"}},
          {"labels":{"alertname":"KubePodCrashLooping","severity":"warning","namespace":"apps","pod":"immich-ml-1"},
           "annotations":{"summary":"Pod is crash looping.","description":"Pod apps/immich-ml-1 restarts."},
           "startsAt":"2026-12-08T11:00:00Z","status":{"state":"active","silencedBy":[],"inhibitedBy":[]},"fingerprint":"a1"},
          {"labels":{"alertname":"NodeFilesystemAlmostOutOfSpace","severity":"critical","instance":"worker-2:9100"},
           "annotations":{"summary":"Filesystem has less than 5% left."},
           "startsAt":"2026-12-08T11:30:00Z","status":{"state":"active"},"fingerprint":"b2"},
          {"labels":{"alertname":"CPUThrottlingHigh","severity":"info","namespace":"kube-system","pod":"coredns-1"},
           "annotations":{},"startsAt":"2026-12-08T09:00:00Z","status":{"state":"suppressed","silencedBy":["s1"]},"fingerprint":"c3"}
        ]"#;
        let now = parse_rfc3339("2026-12-08T12:00:00Z").unwrap();
        let d = alerts(body, "API", now).unwrap();
        assert_eq!(d.state, State::Failing);
        assert_eq!(d.cards[0].value, "2");
        assert_eq!(
            d.cards[0].detail.as_deref(),
            Some("1 critical · 1 warning · 1 silenced")
        );
        assert_eq!(d.notes.len(), 1);
        let t = &d.tables[0];
        assert_eq!(t.rows.len(), 3);
        assert_eq!(t.rows[0].id, "b2");
        assert_eq!(t.rows[0].cells[3].text, "worker-2:9100");
        assert_eq!(t.rows[0].cells[4].text, "30m");
        assert_eq!(t.rows[1].cells[1].text, "KubePodCrashLooping");
        assert_eq!(t.rows[2].cells[0].text, "info (silenced)");
        assert!(t.rows[1].details.iter().any(|d| d.label == "Description"));
    }

    #[test]
    fn log_queries_and_lines() {
        let p = logs_path("kubernetes.pod_name:web* error", "15m").unwrap();
        assert!(p.starts_with("/select/logsql/query?query=_time%3A15m%20%28kubernetes.pod_name"));
        assert!(p.ends_with("limit%20500"));
        assert!(logs_path("x", "2w").is_err());
        let body = br#"{"_time":"2026-12-08T13:04:05.123Z","_msg":"listening on :8080","_stream":"{}","kubernetes.pod_namespace":"apps","kubernetes.pod_name":"web-1","kubernetes.container_name":"web","level":"info"}
{"_time":"2026-12-08T13:04:06Z","_msg":"db down","kubernetes.pod_namespace":"apps","kubernetes.pod_name":"web-1","level":"error"}
not json
"#;
        let d = logs(body, "API").unwrap();
        let t = &d.tables[0];
        assert_eq!(t.rows.len(), 2);
        assert_eq!(t.rows[0].cells[0].text, "2026-12-08 13:04:05");
        assert_eq!(t.rows[0].cells[2].text, "web-1");
        assert_eq!(t.rows[1].state, State::Failing);
        assert_eq!(d.notes, vec!["1 lines could not be read.".to_owned()]);
    }

    #[test]
    fn kubectl_raw_only_takes_proxy_paths() {
        let p = am().proxy_path("", ALERTS_PATH).unwrap();
        let s = kubectl_raw_script(Some("home"), &p).unwrap();
        assert!(s.ends_with(&format!("k get --raw '{p}' 2>&1")));
        assert!(kubectl_raw_script(None, "/api/v1/secrets").is_err());
        assert!(kubectl_raw("Error from server (NotFound): services \"x\" not found\n").is_err());
    }
}
