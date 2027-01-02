//! The resources browser: every kind the cluster serves (CRDs included), a list of one kind
//! with the columns `kubectl get` shows, and one object as YAML.
//!
//! Two sources, like the dashboard:
//! - the API: discovery (`/api/v1`, `/apis`, `/apis/<group>/<version>`), lists as server-side
//!   `Table`s (so columns, CRD printer columns included, match `kubectl get`), objects as JSON;
//! - kubectl on an SSH host: `kubectl api-resources -o wide`, `kubectl get -o wide` (the same
//!   server-side columns, printed as text), `kubectl get -o json`.
//!
//! Reading only. Secret values are hidden in the YAML unless the caller asks for them.

use serde_json::Value;

use crate::kubectl::{valid_context, valid_namespace};
use crate::model::{Cell, Column, Row, State, Table};
use crate::{Error, Result};

/// Most rows a list asks for; more is reported as a note.
pub const LIST_LIMIT: usize = 2000;

/// The `Accept` header that makes the API server answer a list as a `Table`.
pub const TABLE_ACCEPT: &str = "application/json;as=Table;v=v1;g=meta.k8s.io,application/json;as=Table;v=v1beta1;g=meta.k8s.io,application/json";

/// One kind the cluster serves (from discovery).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Kind {
    /// Empty for the core group (`pods`, `services`).
    pub group: String,
    pub version: String,
    /// `Pod`, `Certificate`.
    pub kind: String,
    /// Plural resource name (`pods`, `certificates`).
    pub name: String,
    pub namespaced: bool,
    pub short_names: Vec<String>,
}

/// The API kind of an object the overview links to (`Deployment/app/web`), so a client can show
/// its YAML without reading every kind first.
pub fn builtin_kind(kind: &str) -> Option<Kind> {
    let (group, name, namespaced) = match kind {
        "Pod" => ("", "pods", true),
        "Node" => ("", "nodes", false),
        "Namespace" => ("", "namespaces", false),
        "Service" => ("", "services", true),
        "PersistentVolumeClaim" => ("", "persistentvolumeclaims", true),
        "Deployment" => ("apps", "deployments", true),
        "StatefulSet" => ("apps", "statefulsets", true),
        "DaemonSet" => ("apps", "daemonsets", true),
        "ReplicaSet" => ("apps", "replicasets", true),
        "Job" => ("batch", "jobs", true),
        "CronJob" => ("batch", "cronjobs", true),
        _ => return None,
    };
    Some(Kind {
        group: group.into(),
        version: "v1".into(),
        kind: kind.into(),
        name: name.into(),
        namespaced,
        short_names: Vec::new(),
    })
}

impl Kind {
    /// `pods`, `certificates.cert-manager.io`: what `kubectl get` takes, and the id clients pass.
    pub fn id(&self) -> String {
        if self.group.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.name, self.group)
        }
    }

    fn base(&self, prefix: &str) -> String {
        if self.group.is_empty() {
            format!("{prefix}/api/{}", self.version)
        } else {
            format!("{prefix}/apis/{}/{}", self.group, self.version)
        }
    }

    /// API path of the list in `ns` (`None` = all namespaces, or a cluster-wide kind).
    pub fn list_path(&self, prefix: &str, ns: Option<&str>) -> Result<String> {
        let base = self.base(prefix);
        let q = format!("?limit={LIST_LIMIT}&includeObject=Metadata");
        Ok(match ns.filter(|_| self.namespaced) {
            Some(ns) => {
                check_ns(ns)?;
                format!("{base}/namespaces/{ns}/{}{q}", self.name)
            }
            None => format!("{base}/{}{q}", self.name),
        })
    }

    /// API path of one object.
    pub fn object_path(&self, prefix: &str, ns: Option<&str>, name: &str) -> Result<String> {
        check_name(name)?;
        let base = self.base(prefix);
        Ok(match ns.filter(|_| self.namespaced) {
            Some(ns) => {
                check_ns(ns)?;
                format!("{base}/namespaces/{ns}/{}/{name}", self.name)
            }
            None => format!("{base}/{}/{name}", self.name),
        })
    }
}

fn check_ns(ns: &str) -> Result<()> {
    if valid_namespace(ns) {
        Ok(())
    } else {
        Err(Error::Invalid(format!("not a namespace name: {ns}")))
    }
}

/// Object names: DNS subdomains for most kinds, a few (RBAC) also allow `:` and `@`.
fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':' | b'@'))
        && !name.starts_with('-');
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("not an object name: {name}")))
    }
}

/// Plural names and groups as discovery reports them.
fn valid_kind_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

fn json(body: &[u8]) -> Result<Value> {
    serde_json::from_slice(body).map_err(|e| Error::Parse(e.to_string()))
}

/// Why the API refused (`Status.message`), or the status code.
pub fn api_error(status: u16, body: &[u8]) -> Error {
    let msg = json(body)
        .ok()
        .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned));
    match (status, msg) {
        (401, _) => Error::Invalid("the cluster did not accept the sign-in (401)".into()),
        (_, Some(m)) => Error::Invalid(m),
        (s, None) => Error::Invalid(format!("the API server answered {s}")),
    }
}

// ── discovery over the API ──

/// The group versions to ask for after `/api/v1`: each group's preferred version from `/apis`.
pub fn api_group_versions(body: &[u8]) -> Result<Vec<String>> {
    let v = json(body)?;
    Ok(v.get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| {
            g.pointer("/preferredVersion/groupVersion")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|gv| {
            gv.split_once('/')
                .is_some_and(|(g, v)| valid_kind_part(g) && valid_kind_part(v))
        })
        .collect())
}

/// Kinds of one `APIResourceList` (`/api/v1` or `/apis/<group>/<version>`) that can be listed.
pub fn api_resource_list(body: &[u8]) -> Result<Vec<Kind>> {
    let v = json(body)?;
    let gv = v
        .get("groupVersion")
        .and_then(Value::as_str)
        .unwrap_or("v1");
    let (group, version) = gv.split_once('/').unwrap_or(("", gv));
    Ok(v.get("resources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let name = r.get("name")?.as_str()?;
            // Subresources (`pods/log`) are not lists of their own.
            if name.contains('/') || !valid_kind_part(name) {
                return None;
            }
            let verbs = r.get("verbs")?.as_array()?;
            if !verbs.iter().any(|v| v.as_str() == Some("list")) {
                return None;
            }
            Some(Kind {
                group: group.to_owned(),
                version: version.to_owned(),
                kind: r.get("kind")?.as_str()?.to_owned(),
                name: name.to_owned(),
                namespaced: r
                    .get("namespaced")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                short_names: r
                    .get("shortNames")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect(),
            })
        })
        .collect())
}

/// Sort for pickers: core kinds first, then by group, then by kind; one entry per id.
pub fn tidy(mut kinds: Vec<Kind>) -> Vec<Kind> {
    kinds.sort_by(|a, b| {
        (!a.group.is_empty(), &a.group, &a.kind).cmp(&(!b.group.is_empty(), &b.group, &b.kind))
    });
    kinds.dedup_by(|a, b| a.id() == b.id());
    kinds
}

// ── lists ──

fn cell_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(cell_text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// A best guess at how a row is doing from its status-like cells, so lists can be scanned.
fn row_state(cols: &[Column], cells: &[Cell]) -> State {
    let mut state = State::Ok;
    for (c, cell) in cols.iter().zip(cells) {
        let t = cell.text.as_str();
        match c.id.as_str() {
            "status" | "phase" => {
                let bad = [
                    "Failed",
                    "Error",
                    "CrashLoopBackOff",
                    "ImagePullBackOff",
                    "ErrImagePull",
                    "NotReady",
                    "Lost",
                    "Evicted",
                ];
                let warn = ["Pending", "Terminating", "ContainerCreating", "Unknown"];
                if bad.iter().any(|b| t.contains(b)) {
                    state = state.worst(State::Failing);
                } else if warn.iter().any(|w| t.contains(w)) {
                    state = state.worst(State::Warning);
                }
            }
            "ready" => {
                if t == "False" {
                    state = state.worst(State::Failing);
                } else if let Some((a, b)) = t.split_once('/')
                    && a.trim() != b.trim()
                    && b.trim() != "0"
                {
                    state = state.worst(State::Warning);
                }
            }
            _ => {}
        }
    }
    state
}

fn col_id(label: &str) -> String {
    label.trim().to_ascii_lowercase().replace([' ', '-'], "_")
}

/// One `Table` answer (or several, one per namespace) as a [`Table`]. `with_namespace` adds a
/// Namespace column first, taken from each row's object metadata.
pub fn api_table(
    kind: &Kind,
    bodies: &[Vec<u8>],
    with_namespace: bool,
) -> Result<(Table, Vec<String>)> {
    let mut columns: Vec<Column> = Vec::new();
    let mut rows = Vec::new();
    let mut notes = Vec::new();
    for body in bodies {
        let v = json(body)?;
        if v.get("kind").and_then(Value::as_str) != Some("Table") {
            return Err(Error::Parse(
                "the API server did not answer with a table (too old for server-side printing?)"
                    .into(),
            ));
        }
        let defs: Vec<&Value> = v
            .get("columnDefinitions")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        if columns.is_empty() {
            if with_namespace {
                columns.push(Column {
                    id: "namespace".into(),
                    label: "Namespace".into(),
                    numeric: false,
                });
            }
            for d in &defs {
                let name = d.get("name").and_then(Value::as_str).unwrap_or("");
                let ty = d.get("type").and_then(Value::as_str).unwrap_or("string");
                columns.push(Column {
                    id: col_id(name),
                    label: name.to_owned(),
                    numeric: matches!(ty, "integer" | "number"),
                });
            }
        }
        if v.pointer("/metadata/continue")
            .and_then(Value::as_str)
            .is_some_and(|c| !c.is_empty())
        {
            notes.push(format!("Showing the first {LIST_LIMIT} only."));
        }
        for r in v
            .get("rows")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let ns = r
                .pointer("/object/metadata/namespace")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let name = r
                .pointer("/object/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut cells = Vec::new();
            if with_namespace {
                cells.push(Cell::text(ns.clone()));
            }
            for (i, c) in r
                .get("cells")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let numeric = defs
                    .get(i)
                    .and_then(|d| d.get("type"))
                    .and_then(Value::as_str)
                    .is_some_and(|t| matches!(t, "integer" | "number"));
                cells.push(match (numeric, c.as_f64()) {
                    (true, Some(n)) => Cell::num(cell_text(c), n),
                    _ => Cell::text(cell_text(c)),
                });
            }
            let state = row_state(&columns, &cells);
            let name = if name.is_empty() {
                cells
                    .get(usize::from(with_namespace))
                    .map(|c| c.text.clone())
                    .unwrap_or_default()
            } else {
                name
            };
            rows.push(Row {
                id: if ns.is_empty() {
                    name
                } else {
                    format!("{ns}/{name}")
                },
                state,
                cells,
                details: Vec::new(),
                ..Default::default()
            });
        }
    }
    Ok((
        Table {
            id: kind.id(),
            title: kind.kind.clone(),
            columns,
            rows,
            filter: (with_namespace && kind.namespaced).then(|| "namespace".into()),
            ..Default::default()
        },
        notes,
    ))
}

// ── one object ──

/// An object as YAML, without `managedFields`; a Secret's values replaced unless `reveal`.
pub fn object_yaml(body: &[u8], reveal: bool) -> Result<String> {
    let mut v = json(body)?;
    if let Some(m) = v.get_mut("metadata").and_then(Value::as_object_mut) {
        m.remove("managedFields");
        if let Some(a) = m.get_mut("annotations").and_then(Value::as_object_mut) {
            // Holds the whole object again, Secret values included.
            a.remove("kubectl.kubernetes.io/last-applied-configuration");
        }
    }
    if !reveal && v.get("kind").and_then(Value::as_str) == Some("Secret") {
        for field in ["data", "stringData"] {
            if let Some(d) = v.get_mut(field).and_then(Value::as_object_mut) {
                for (_, val) in d.iter_mut() {
                    *val = Value::String("(hidden)".into());
                }
            }
        }
    }
    serde_norway::to_string(&v).map_err(|e| Error::Parse(e.to_string()))
}

// ── kubectl ──

pub(crate) fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

const NS_MARK: &str = "@@labterm-ns:";

pub(crate) fn kubectl(context: Option<&str>) -> Result<String> {
    let mut kc = "kubectl --request-timeout=20s".to_owned();
    if let Some(c) = context.map(str::trim).filter(|c| !c.is_empty()) {
        if !valid_context(c) {
            return Err(Error::Invalid(format!("not a usable context name: {c}")));
        }
        kc.push_str(" --context ");
        kc.push_str(&quote(c));
    }
    Ok(format!(
        "command -v kubectl >/dev/null 2>&1 || {{ echo 'kubectl was not found on this host'; exit 127; }}; k() {{ {kc} \"$@\"; }}; "
    ))
}

/// `kubectl api-resources` (listable kinds only).
pub fn kubectl_kinds_script(context: Option<&str>) -> Result<String> {
    Ok(format!(
        "{}k api-resources -o wide --verbs=list 2>&1",
        kubectl(context)?
    ))
}

/// Split a `kubectl` text table by its header's column starts (tabwriter pads every column to
/// its widest cell, so the header says where each one begins).
fn text_table(text: &str) -> Option<(Vec<String>, Vec<Vec<String>>)> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines.next()?;
    if header != header.to_ascii_uppercase() {
        return None;
    }
    let mut starts = Vec::new();
    let bytes = header.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b' ' && (i == 0 || bytes[i - 1] == b' ') {
            starts.push(i);
        }
    }
    // A header with spaces inside ("LAST SEEN", "NOMINATED NODE") is one column: merge starts
    // that follow a single space.
    let mut merged: Vec<usize> = Vec::new();
    for &s in &starts {
        if let Some(&prev_end) = merged.last()
            && s >= 2
            && bytes[s - 1] == b' '
            && bytes[s - 2] != b' '
            && prev_end < s
        {
            continue;
        }
        merged.push(s);
    }
    let names: Vec<String> = merged
        .iter()
        .enumerate()
        .map(|(i, &s)| {
            let end = merged.get(i + 1).copied().unwrap_or(header.len());
            header[s..end.min(header.len())].trim().to_owned()
        })
        .collect();
    let rows = lines
        .map(|l| {
            merged
                .iter()
                .enumerate()
                .map(|(i, &s)| {
                    let end = merged.get(i + 1).copied().unwrap_or(usize::MAX);
                    let from = s.min(l.len());
                    let to = end.min(l.len());
                    // Column starts are byte offsets of an ASCII header; a row with wide
                    // characters may not split on a boundary, so fall back to the rest.
                    l.get(from..to)
                        .unwrap_or_else(|| l.get(from..).unwrap_or(""))
                        .trim()
                        .to_owned()
                })
                .collect()
        })
        .collect();
    Some((names, rows))
}

pub(crate) fn kubectl_error(out: &str) -> Option<Error> {
    let first = out.lines().find(|l| !l.trim().is_empty())?;
    (first.starts_with("error:")
        || first.starts_with("Error from server")
        || first.starts_with("The connection to the server")
        || first.starts_with("Unable to connect")
        || first.contains("was not found on this host"))
    .then(|| Error::Invalid(first.trim().to_owned()))
}

/// Kinds from `kubectl api-resources -o wide`.
pub fn kubectl_kinds(out: &str) -> Result<Vec<Kind>> {
    if let Some(e) = kubectl_error(out) {
        return Err(e);
    }
    let (names, rows) =
        text_table(out).ok_or_else(|| Error::Parse("unexpected api-resources output".into()))?;
    let col = |n: &str| names.iter().position(|x| x == n);
    let (Some(name), Some(apiv), Some(nsd), Some(kind)) = (
        col("NAME"),
        col("APIVERSION"),
        col("NAMESPACED"),
        col("KIND"),
    ) else {
        return Err(Error::Parse("unexpected api-resources columns".into()));
    };
    let short = col("SHORTNAMES");
    Ok(tidy(
        rows.into_iter()
            .filter_map(|r| {
                let n = r.get(name)?.clone();
                let gv = r.get(apiv)?.clone();
                let (group, version) = match gv.split_once('/') {
                    Some((g, v)) => (g.to_owned(), v.to_owned()),
                    None => (String::new(), gv),
                };
                if !valid_kind_part(&n) || !(group.is_empty() || valid_kind_part(&group)) {
                    return None;
                }
                Some(Kind {
                    group,
                    version,
                    kind: r.get(kind)?.clone(),
                    name: n,
                    namespaced: r.get(nsd).is_some_and(|v| v == "true"),
                    short_names: short
                        .and_then(|i| r.get(i))
                        .map(|s| {
                            s.split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default(),
                })
            })
            .collect(),
    ))
}

fn kind_arg(kind: &Kind) -> Result<String> {
    if !valid_kind_part(&kind.name) || !(kind.group.is_empty() || valid_kind_part(&kind.group)) {
        return Err(Error::Invalid(format!(
            "not a resource kind: {}",
            kind.id()
        )));
    }
    Ok(kind.id())
}

/// `kubectl get <kind> -o wide`, across `namespaces` (empty = all) for namespaced kinds.
pub fn kubectl_list_script(
    context: Option<&str>,
    kind: &Kind,
    namespaces: &[String],
) -> Result<String> {
    let k = kubectl(context)?;
    let what = kind_arg(kind)?;
    let opts = format!("--chunk-size={LIST_LIMIT} -o wide");
    if !kind.namespaced {
        return Ok(format!("{k}k get {what} {opts} 2>&1"));
    }
    if namespaces.is_empty() {
        return Ok(format!("{k}k get {what} -A {opts} 2>&1"));
    }
    let mut list = Vec::new();
    for ns in namespaces {
        check_ns(ns)?;
        list.push(quote(ns));
    }
    Ok(format!(
        "{k}for ns in {}; do echo \"{NS_MARK}$ns@@\"; k get {what} -n \"$ns\" {opts} 2>&1; done",
        list.join(" ")
    ))
}

/// The output of [`kubectl_list_script`] as a [`Table`] (Namespace first for namespaced kinds).
pub fn kubectl_table(kind: &Kind, out: &str) -> Result<Table> {
    let mut parts: Vec<(Option<String>, String)> = Vec::new();
    if out.contains(NS_MARK) {
        for chunk in out.split(NS_MARK).skip(1) {
            let (ns, rest) = chunk
                .split_once("@@")
                .ok_or_else(|| Error::Parse("bad namespace marker".into()))?;
            parts.push((Some(ns.trim().to_owned()), rest.to_owned()));
        }
    } else {
        parts.push((None, out.to_owned()));
    }
    let mut columns: Vec<Column> = Vec::new();
    let mut rows = Vec::new();
    let mut errors = Vec::new();
    for (ns, text) in parts {
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with("No resources found") {
            continue;
        }
        if let Some(e) = kubectl_error(trimmed) {
            errors.push(match &ns {
                Some(n) => format!("{n}: {e}"),
                None => e.to_string(),
            });
            continue;
        }
        let Some((names, cells)) = text_table(trimmed) else {
            continue;
        };
        let has_ns = names.first().is_some_and(|n| n == "NAMESPACE");
        if columns.is_empty() {
            if kind.namespaced && !has_ns {
                columns.push(Column {
                    id: "namespace".into(),
                    label: "Namespace".into(),
                    numeric: false,
                });
            }
            for n in &names {
                columns.push(Column {
                    id: col_id(n),
                    label: title_case(n),
                    numeric: false,
                });
            }
        }
        for mut r in cells {
            if kind.namespaced && !has_ns {
                r.insert(0, ns.clone().unwrap_or_default());
            }
            let cells: Vec<Cell> = r.into_iter().map(Cell::text).collect();
            let name_i = columns.iter().position(|c| c.id == "name").unwrap_or(0);
            let name = cells
                .get(name_i)
                .map(|c| c.text.clone())
                .unwrap_or_default();
            let row_ns = if kind.namespaced {
                cells.first().map(|c| c.text.clone()).unwrap_or_default()
            } else {
                String::new()
            };
            rows.push(Row {
                id: if row_ns.is_empty() {
                    name
                } else {
                    format!("{row_ns}/{name}")
                },
                state: row_state(&columns, &cells),
                cells,
                details: Vec::new(),
                ..Default::default()
            });
        }
    }
    if rows.is_empty()
        && let Some(e) = errors.first()
    {
        return Err(Error::Invalid(e.clone()));
    }
    Ok(Table {
        id: kind.id(),
        title: kind.kind.clone(),
        columns,
        rows,
        filter: kind.namespaced.then(|| "namespace".into()),
        ..Default::default()
    })
}

fn title_case(header: &str) -> String {
    let lower = header.to_ascii_lowercase();
    let mut c = lower.chars();
    match c.next() {
        Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
        None => String::new(),
    }
}

/// `kubectl get <kind> <name> -o json`.
pub fn kubectl_object_script(
    context: Option<&str>,
    kind: &Kind,
    ns: Option<&str>,
    name: &str,
) -> Result<String> {
    let k = kubectl(context)?;
    let what = kind_arg(kind)?;
    check_name(name)?;
    let scope = match ns.filter(|_| kind.namespaced) {
        Some(ns) => {
            check_ns(ns)?;
            format!(" -n {}", quote(ns))
        }
        None => String::new(),
    };
    Ok(format!(
        "{k}k get {what} {}{scope} -o json 2>&1",
        quote(name)
    ))
}

/// The output of [`kubectl_object_script`] as YAML ([`object_yaml`]).
pub fn kubectl_object(out: &str, reveal: bool) -> Result<String> {
    if let Some(e) = kubectl_error(out) {
        return Err(e);
    }
    object_yaml(out.as_bytes(), reveal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pods() -> Kind {
        Kind {
            group: String::new(),
            version: "v1".into(),
            kind: "Pod".into(),
            name: "pods".into(),
            namespaced: true,
            short_names: vec!["po".into()],
        }
    }

    #[test]
    fn discovery_keeps_listable_kinds() {
        let core = br#"{"kind":"APIResourceList","groupVersion":"v1","resources":[
            {"name":"pods","namespaced":true,"kind":"Pod","verbs":["get","list","watch"],"shortNames":["po"]},
            {"name":"pods/log","namespaced":true,"kind":"Pod","verbs":["get"]},
            {"name":"bindings","namespaced":true,"kind":"Binding","verbs":["create"]},
            {"name":"nodes","namespaced":false,"kind":"Node","verbs":["list"]}]}"#;
        let k = api_resource_list(core).unwrap();
        assert_eq!(
            k.iter().map(Kind::id).collect::<Vec<_>>(),
            ["pods", "nodes"]
        );
        let groups = br#"{"kind":"APIGroupList","groups":[
            {"name":"cert-manager.io","preferredVersion":{"groupVersion":"cert-manager.io/v1"}},
            {"name":"bad","preferredVersion":{"groupVersion":"Bad Group/v1"}}]}"#;
        assert_eq!(api_group_versions(groups).unwrap(), ["cert-manager.io/v1"]);
        let crd = br#"{"groupVersion":"cert-manager.io/v1","resources":[
            {"name":"certificates","namespaced":true,"kind":"Certificate","verbs":["list"]}]}"#;
        let c = &api_resource_list(crd).unwrap()[0];
        assert_eq!(c.id(), "certificates.cert-manager.io");
        assert_eq!(
            c.list_path("", Some("apps")).unwrap(),
            "/apis/cert-manager.io/v1/namespaces/apps/certificates?limit=2000&includeObject=Metadata"
        );
        assert_eq!(
            pods().object_path("/k8s", None, "web-1").unwrap(),
            "/k8s/api/v1/pods/web-1"
        );
        assert!(pods().object_path("", Some("app"), "x;rm").is_err());
    }

    #[test]
    fn server_table_becomes_rows() {
        let body = br#"{"kind":"Table","apiVersion":"meta.k8s.io/v1","metadata":{},
          "columnDefinitions":[{"name":"Name","type":"string"},{"name":"Ready","type":"string"},
            {"name":"Status","type":"string"},{"name":"Restarts","type":"integer"},{"name":"Age","type":"string"}],
          "rows":[
            {"cells":["web-1","1/1","Running",0,"3d"],"object":{"metadata":{"name":"web-1","namespace":"app"}}},
            {"cells":["api-1","0/1","CrashLoopBackOff",7,"1h"],"object":{"metadata":{"name":"api-1","namespace":"app"}}}]}"#;
        let (t, notes) = api_table(&pods(), &[body.to_vec()], true).unwrap();
        assert!(notes.is_empty());
        assert_eq!(t.columns[0].id, "namespace");
        assert!(t.columns[4].numeric);
        assert_eq!(t.rows[0].id, "app/web-1");
        assert_eq!(t.rows[0].state, State::Ok);
        assert_eq!(t.rows[1].state, State::Failing);
        assert_eq!(t.rows[1].cells[4].sort, Some(7.0));
        assert_eq!(t.filter.as_deref(), Some("namespace"));
    }

    #[test]
    fn kubectl_text_tables_split_by_header() {
        let out = "NAME                              SHORTNAMES   APIVERSION                NAMESPACED   KIND          VERBS                 CATEGORIES\n\
                   pods                              po           v1                        true         Pod           create,delete,list    all\n\
                   nodes                             no           v1                        false        Node          list                  \n\
                   certificates                      cert,certs   cert-manager.io/v1        true         Certificate   list                  cert-manager\n";
        let k = kubectl_kinds(out).unwrap();
        assert_eq!(k.len(), 3);
        let cert = k.iter().find(|k| k.name == "certificates").unwrap();
        assert_eq!(cert.group, "cert-manager.io");
        assert_eq!(cert.short_names, ["cert", "certs"]);
        assert!(!k.iter().find(|k| k.name == "nodes").unwrap().namespaced);

        let list = "NAMESPACE   NAME     READY   STATUS             RESTARTS      AGE   IP          NODE   NOMINATED NODE   READINESS GATES\n\
                    app         web-1    1/1     Running            0             3d    10.42.0.5   cp-1   <none>           <none>\n\
                    app         api-1    0/1     CrashLoopBackOff   7 (2m ago)    1h    10.42.0.6   cp-1   <none>           <none>\n";
        let t = kubectl_table(&pods(), list).unwrap();
        assert_eq!(t.columns.len(), 10);
        assert_eq!(t.columns[8].label, "Nominated node");
        assert_eq!(t.rows[1].cells[4].text, "7 (2m ago)");
        assert_eq!(t.rows[1].id, "app/api-1");
        assert_eq!(t.rows[1].state, State::Failing);
    }

    #[test]
    fn kubectl_per_namespace_lists_merge() {
        let out = "@@labterm-ns:app@@\nNAME    READY   STATUS    RESTARTS   AGE\nweb-1   1/1     Running   0          3d\n\
                   @@labterm-ns:db@@\nNo resources found in db namespace.\n";
        let t = kubectl_table(&pods(), out).unwrap();
        assert_eq!(t.columns[0].id, "namespace");
        assert_eq!(t.rows.len(), 1);
        assert_eq!(t.rows[0].cells[0].text, "app");
        assert_eq!(t.rows[0].id, "app/web-1");
        let denied =
            "@@labterm-ns:kube-system@@\nError from server (Forbidden): pods is forbidden\n";
        assert!(kubectl_table(&pods(), denied).is_err());
    }

    #[test]
    fn secrets_stay_hidden() {
        let body = br#"{"kind":"Secret","metadata":{"name":"db","managedFields":[{}],
          "annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"data\":{\"pw\":\"c2VjcmV0\"}}"}},
          "data":{"pw":"c2VjcmV0"}}"#;
        let y = object_yaml(body, false).unwrap();
        assert!(!y.contains("c2VjcmV0"));
        assert!(y.contains("(hidden)"));
        assert!(!y.contains("managedFields"));
        assert!(object_yaml(body, true).unwrap().contains("c2VjcmV0"));
    }

    #[test]
    fn scripts_only_get_and_quote() {
        let s = kubectl_list_script(Some("admin@k3s"), &pods(), &["app".into()]).unwrap();
        assert!(s.contains("k get pods -n \"$ns\""));
        assert!(s.contains("--context 'admin@k3s'"));
        let o = kubectl_object_script(None, &pods(), Some("app"), "web-1").unwrap();
        assert!(o.ends_with("k get pods 'web-1' -n 'app' -o json 2>&1"));
        let bad = Kind {
            name: "pods;rm".into(),
            ..pods()
        };
        assert!(kubectl_list_script(None, &bad, &[]).is_err());
    }
}
