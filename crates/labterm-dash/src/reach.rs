//! "What can this reach?" for Kubernetes network policies: pick a source (one pod, a
//! namespace or a label selector) and see which running pods it may open connections to,
//! on which ports, and which policies allow or block each one. Or the other way round:
//! which pods may connect to the source. Read from the same answers as the Policies view
//! ([`crate::policies::Inputs`]), so picking another source needs no new read.
//!
//! A connection from pod A to pod B on a port is allowed when both ends allow it:
//! A's egress (open when no policy with Egress selects A, else some egress rule names B and
//! the port) and B's ingress (the same with Ingress). The allowed ports are the
//! intersection of both sides. Pods are grouped by workload label (`app.kubernetes.io/name`,
//! `app`, `k8s-app`) so a Deployment shows as one row.
//!
//! Limits: only `networking.k8s.io/v1` NetworkPolicy (no Cilium/Calico/AdminNetworkPolicy),
//! `ipBlock` peers count as outside the cluster (pod IPs are not matched), and a named port
//! is shown by name because its number depends on the destination's containers.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::policies::{
    Inputs, Labels, Model, NetPol, Peer, Pod, PortRef, PortSpec, Rule, Selector, World, model,
};
use crate::{Error, Result};

/// Source pods evaluated at most; a bigger pick gets a note.
const MAX_SOURCES: usize = 200;
/// Pods listed per row's details.
const MAX_LISTED: usize = 20;
/// Labels offered in the source picker.
const MAX_LABELS: usize = 300;
/// Pods offered in the source picker.
const MAX_PODS: usize = 2000;

/// What the explorer starts from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    /// One running pod.
    Pod { namespace: String, name: String },
    /// Every running pod of a namespace.
    Namespace { namespace: String },
    /// Pods matching a label selector (`app=web, tier!=db, env in (a,b), !legacy`), in one
    /// namespace or (no namespace) in all.
    Selector {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        selector: String,
    },
}

/// Outgoing: what the source may connect to. Incoming: who may connect to the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Outgoing,
    Incoming,
}

/// What the source picker offers, from the last read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SourceOptions {
    pub namespaces: Vec<String>,
    /// `namespace/name` of running pods.
    pub pods: Vec<String>,
    /// `key=value` labels seen on pods, most used first.
    pub labels: Vec<String>,
}

/// Labels that change with every rollout; useless as a source.
fn noisy_label(key: &str) -> bool {
    matches!(
        key,
        "pod-template-hash" | "controller-revision-hash" | "pod-template-generation"
    ) || key.ends_with("/pod-template-hash")
}

pub fn source_options(inputs: &Inputs) -> SourceOptions {
    let m = model(inputs, &mut Vec::new());
    let mut namespaces: BTreeSet<String> = m.ns_labels.keys().cloned().collect();
    namespaces.extend(m.pods.iter().map(|p| p.ns.clone()));
    let mut pods: Vec<String> = m
        .pods
        .iter()
        .map(|p| format!("{}/{}", p.ns, p.name))
        .collect();
    pods.sort();
    pods.truncate(MAX_PODS);
    let mut counts: HashMap<String, usize> = HashMap::new();
    for p in &m.pods {
        for (k, v) in &p.labels {
            if !noisy_label(k) {
                *counts.entry(format!("{k}={v}")).or_default() += 1;
            }
        }
    }
    let mut labels: Vec<(String, usize)> = counts.into_iter().collect();
    labels.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    SourceOptions {
        namespaces: namespaces.into_iter().collect(),
        pods,
        labels: labels
            .into_iter()
            .take(MAX_LABELS)
            .map(|(l, _)| l)
            .collect(),
    }
}

// ── selector text ──

fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 317
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '_' | '-'))
}

fn valid_value(v: &str) -> bool {
    v.len() <= 63
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Splits on commas outside parentheses.
fn split_terms(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&text[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect()
}

/// A label selector in kubectl's `-l` syntax.
pub(crate) fn parse_selector(text: &str) -> Result<Selector> {
    let bad = |t: &str| Error::Invalid(format!("not a label selector term: {t}"));
    let mut sel = Selector::default();
    for term in split_terms(text) {
        if let Some(k) = term.strip_prefix('!') {
            let k = k.trim();
            if !valid_key(k) {
                return Err(bad(term));
            }
            sel.exprs
                .push((k.into(), "DoesNotExist".into(), Vec::new()));
        } else if let Some((k, v)) = term.split_once("!=") {
            let (k, v) = (k.trim(), v.trim());
            if !valid_key(k) || !valid_value(v) {
                return Err(bad(term));
            }
            sel.exprs.push((k.into(), "NotIn".into(), vec![v.into()]));
        } else if let Some((k, v)) = term.split_once('=') {
            let (k, v) = (k.trim(), v.trim_start_matches('=').trim());
            if !valid_key(k) || !valid_value(v) {
                return Err(bad(term));
            }
            sel.labels.push((k.into(), v.into()));
        } else if let Some(open) = term.find('(') {
            let head: Vec<&str> = term[..open].split_whitespace().collect();
            let body = term[open + 1..]
                .strip_suffix(')')
                .ok_or_else(|| bad(term))?;
            let [k, op] = head.as_slice() else {
                return Err(bad(term));
            };
            let op = match *op {
                "in" => "In",
                "notin" => "NotIn",
                _ => return Err(bad(term)),
            };
            let values: Vec<String> = body
                .split(',')
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect();
            if !valid_key(k) || values.is_empty() || !values.iter().all(|v| valid_value(v)) {
                return Err(bad(term));
            }
            sel.exprs.push(((*k).into(), op.into(), values));
        } else {
            if !valid_key(term) {
                return Err(bad(term));
            }
            sel.exprs.push((term.into(), "Exists".into(), Vec::new()));
        }
    }
    Ok(sel)
}

/// Checks a selector's syntax, for the client to show before it asks.
pub fn check_selector(text: &str) -> Result<()> {
    parse_selector(text).map(|_| ())
}

// ── ports ──

#[derive(Debug, Clone, PartialEq)]
enum Ports {
    All,
    Some(BTreeSet<PortSpec>),
}

impl Ports {
    fn of(rule: &Rule) -> Ports {
        if rule.ports.is_empty() {
            Ports::All
        } else {
            Ports::Some(rule.ports.iter().cloned().collect())
        }
    }

    fn union(self, other: Ports) -> Ports {
        match (self, other) {
            (Ports::All, _) | (_, Ports::All) => Ports::All,
            (Ports::Some(mut a), Ports::Some(b)) => {
                a.extend(b);
                Ports::Some(a)
            }
        }
    }

    fn intersect(&self, other: &Ports) -> Option<Ports> {
        let out = match (self, other) {
            (Ports::All, x) | (x, Ports::All) => x.clone(),
            (Ports::Some(a), Ports::Some(b)) => Ports::Some(
                a.iter()
                    .flat_map(|x| b.iter().filter_map(move |y| spec_intersect(x, y)))
                    .collect(),
            ),
        };
        match &out {
            Ports::Some(s) if s.is_empty() => None,
            _ => Some(out),
        }
    }

    fn text(&self) -> String {
        match self {
            Ports::All => "all ports".into(),
            Ports::Some(s) => s.iter().map(PortSpec::text).collect::<Vec<_>>().join(", "),
        }
    }

    fn named(&self) -> bool {
        matches!(self, Ports::Some(s) if s.iter().any(|p| matches!(p.port, Some(PortRef::Named(_)))))
    }
}

fn spec_intersect(a: &PortSpec, b: &PortSpec) -> Option<PortSpec> {
    if a.proto != b.proto {
        return None;
    }
    match (&a.port, &b.port) {
        (None, _) => Some(b.clone()),
        (_, None) => Some(a.clone()),
        (Some(PortRef::Range(a1, b1)), Some(PortRef::Range(a2, b2))) => {
            let (lo, hi) = ((*a1).max(*a2), (*b1).min(*b2));
            (lo <= hi).then(|| PortSpec {
                proto: a.proto.clone(),
                port: Some(PortRef::Range(lo, hi)),
            })
        }
        (Some(PortRef::Named(x)), Some(PortRef::Named(y))) => (x == y).then(|| a.clone()),
        // A name against a number: open if the name is that number on the destination.
        // Keep the name so the row says which port it is about.
        (Some(PortRef::Named(_)), Some(PortRef::Range(..))) => Some(a.clone()),
        (Some(PortRef::Range(..)), Some(PortRef::Named(_))) => Some(b.clone()),
    }
}

// ── evaluation ──

/// One side's verdict for one peer.
struct Side {
    ports: Ports,
    /// Policy names that allow it; empty = no policy limits this side.
    by: BTreeSet<String>,
}

fn peer_matches(world: &World, peer: &Peer, policy_ns: &str, pod: &Pod) -> bool {
    match peer {
        Peer::Cidr { .. } => false,
        Peer::Pods { pods, ns } => {
            let ns_ok = match ns {
                None => pod.ns == policy_ns,
                Some(sel) => world
                    .ns_labels
                    .get(&pod.ns)
                    .is_some_and(|l: &Labels| sel.matches(l)),
            };
            ns_ok && pods.as_ref().is_none_or(|s| s.matches(&pod.labels))
        }
    }
}

fn rules(pol: &NetPol, ingress: bool) -> Option<&Vec<Rule>> {
    if ingress {
        pol.ingress.as_ref()
    } else {
        pol.egress.as_ref()
    }
}

/// What `mine` (the policies selecting a pod) allow towards (egress) or from (ingress) `peer`.
fn allowed(world: &World, mine: &[&NetPol], ingress: bool, peer: &Pod) -> Option<Side> {
    let limiting: Vec<&&NetPol> = mine
        .iter()
        .filter(|p| rules(p, ingress).is_some())
        .collect();
    if limiting.is_empty() {
        return Some(Side {
            ports: Ports::All,
            by: BTreeSet::new(),
        });
    }
    let mut ports: Option<Ports> = None;
    let mut by = BTreeSet::new();
    for pol in limiting {
        for rule in rules(pol, ingress).into_iter().flatten() {
            let hit = rule.peers.is_empty()
                || rule
                    .peers
                    .iter()
                    .any(|p| peer_matches(world, p, &pol.ns, peer));
            if hit {
                let p = Ports::of(rule);
                ports = Some(match ports {
                    None => p,
                    Some(q) => q.union(p),
                });
                by.insert(pol.name.clone());
            }
        }
    }
    ports.map(|ports| Side { ports, by })
}

fn limiting_names(mine: &[&NetPol], ingress: bool) -> String {
    let names: Vec<&str> = mine
        .iter()
        .filter(|p| rules(p, ingress).is_some())
        .map(|p| p.name.as_str())
        .collect();
    names.join(", ")
}

/// A workload name for grouping pods.
fn workload(p: &Pod) -> String {
    ["app.kubernetes.io/name", "app", "k8s-app", "name"]
        .iter()
        .find_map(|k| p.labels.get(*k).cloned())
        .unwrap_or_else(|| p.name.clone())
}

#[derive(Default)]
struct Group {
    pods: BTreeSet<String>,
    /// (source, peer) pairs looked at, and those with some port allowed.
    pairs: usize,
    allowed_pairs: usize,
    ports: Option<Ports>,
    out_by: BTreeSet<String>,
    out_open: bool,
    in_by: BTreeSet<String>,
    in_open: bool,
    blocked: BTreeSet<String>,
}

fn by_text(by: &BTreeSet<String>, open: bool) -> String {
    let mut parts: Vec<String> = by.iter().cloned().collect();
    if open {
        parts.push("no policy limits it".into());
    }
    parts.join(", ")
}

/// The source pods, as indices into `m.pods`, and a description.
fn resolve(m: &Model, source: &Source) -> Result<(Vec<usize>, String)> {
    let pick = |f: &dyn Fn(&Pod) -> bool| -> Vec<usize> {
        m.pods
            .iter()
            .enumerate()
            .filter(|(_, p)| f(p))
            .map(|(i, _)| i)
            .collect()
    };
    let (pods, label): (Vec<usize>, String) = match source {
        Source::Pod { namespace, name } => (
            pick(&|p| &p.ns == namespace && &p.name == name),
            format!("pod {namespace}/{name}"),
        ),
        Source::Namespace { namespace } => (
            pick(&|p| &p.ns == namespace),
            format!("namespace {namespace}"),
        ),
        Source::Selector {
            namespace,
            selector,
        } => {
            let sel = parse_selector(selector)?;
            let place = namespace
                .as_deref()
                .map_or("all namespaces".to_owned(), |n| format!("namespace {n}"));
            (
                pick(&|p| namespace.as_ref().is_none_or(|n| &p.ns == n) && sel.matches(&p.labels)),
                format!(
                    "pods {} in {place}",
                    if sel.is_empty() {
                        "(all)".to_owned()
                    } else {
                        sel.text()
                    }
                ),
            )
        }
    };
    if pods.is_empty() {
        return Err(Error::Invalid(format!("no running pod matches {label}")));
    }
    Ok((pods, label))
}

/// Rules of the sources that name something outside the cluster (or anywhere).
fn outside_rows(sources: &[usize], mine: &[Vec<&NetPol>], ingress: bool) -> Vec<Row> {
    let mut seen: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    let mut open = 0;
    for s in sources {
        let pols = &mine[*s];
        let limiting: Vec<&&NetPol> = pols
            .iter()
            .filter(|p| rules(p, ingress).is_some())
            .collect();
        if limiting.is_empty() {
            open += 1;
            continue;
        }
        for pol in limiting {
            for rule in rules(pol, ingress).into_iter().flatten() {
                let ports = Ports::of(rule).text();
                let mut places: Vec<String> = Vec::new();
                if rule.peers.is_empty() {
                    places.push("anywhere".into());
                }
                for p in &rule.peers {
                    if let Peer::Cidr { cidr, except } = p {
                        places.push(if except.is_empty() {
                            cidr.clone()
                        } else {
                            format!("{cidr} except {}", except.join(", "))
                        });
                    }
                }
                for place in places {
                    let e = seen
                        .entry(format!("{place} {ports}"))
                        .or_insert_with(|| (format!("{place}\u{1f}{ports}"), BTreeSet::new()));
                    e.1.insert(pol.name.clone());
                }
            }
        }
    }
    let mut rows: Vec<Row> = seen
        .into_iter()
        .map(|(id, (pair, by))| {
            let (place, ports) = pair.split_once('\u{1f}').unwrap_or((&pair, ""));
            Row {
                id,
                state: State::Ok,
                cells: vec![
                    Cell::text(place),
                    Cell::text(ports),
                    Cell::text(by.into_iter().collect::<Vec<_>>().join(", ")),
                ],
                details: Vec::new(),
                ..Default::default()
            }
        })
        .collect();
    if open > 0 {
        rows.insert(
            0,
            Row {
                id: "open".into(),
                state: State::Unknown,
                cells: vec![
                    Cell::text("anywhere"),
                    Cell::text("all ports"),
                    Cell::text(if open == sources.len() {
                        "no policy limits it".to_owned()
                    } else {
                        format!("no policy limits {open} of {} pods", sources.len())
                    }),
                ],
                details: Vec::new(),
                ..Default::default()
            },
        );
    }
    rows
}

/// The explorer's answer as a dashboard: cards, then "Can reach" (or "Can be reached
/// from"), "Blocked" and "Outside the cluster" tables.
pub fn explore(
    inputs: &Inputs,
    source: &Source,
    direction: Direction,
    label: &str,
) -> Result<Dashboard> {
    let mut notes = inputs.notes.clone();
    let m = model(inputs, &mut notes);
    let world = m.world();
    let (mut sources, what) = resolve(&m, source)?;
    if sources.len() > MAX_SOURCES {
        notes.push(format!(
            "The source matches {} pods; showing the first {MAX_SOURCES}. Pick a narrower source to see all.",
            sources.len()
        ));
        sources.truncate(MAX_SOURCES);
    }
    // The policies that select each pod, by pod index.
    let mine: Vec<Vec<&NetPol>> = m
        .pods
        .iter()
        .map(|p| m.pols.iter().filter(|pol| pol.selects(p)).collect())
        .collect();
    let outgoing = direction == Direction::Outgoing;

    let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
    for &si in &sources {
        let s = &m.pods[si];
        let s_pols = &mine[si];
        for (i, d) in m.pods.iter().enumerate() {
            if i == si {
                continue;
            }
            let d_pols = &mine[i];
            // Outgoing: s -> d. Incoming: d -> s.
            let (from, from_pols, to, to_pols) = if outgoing {
                (s, s_pols, d, d_pols)
            } else {
                (d, d_pols, s, s_pols)
            };
            let out = allowed(&world, from_pols, false, to);
            let inn = allowed(&world, to_pols, true, from);
            let g = groups.entry((d.ns.clone(), workload(d))).or_default();
            g.pods.insert(d.name.clone());
            g.pairs += 1;
            let from_name = format!("{}/{}", from.ns, from.name);
            let to_name = format!("{}/{}", to.ns, to.name);
            match (&out, &inn) {
                (Some(o), Some(n)) => match o.ports.intersect(&n.ports) {
                    Some(p) => {
                        g.allowed_pairs += 1;
                        g.ports = Some(match g.ports.take() {
                            None => p,
                            Some(q) => q.union(p),
                        });
                        g.out_by.extend(o.by.iter().cloned());
                        g.out_open |= o.by.is_empty();
                        g.in_by.extend(n.by.iter().cloned());
                        g.in_open |= n.by.is_empty();
                    }
                    None => {
                        g.blocked.insert(format!(
                            "no common port: {from_name} may send to {}, {to_name} accepts {}",
                            o.ports.text(),
                            n.ports.text()
                        ));
                    }
                },
                _ => {
                    if out.is_none() {
                        g.blocked.insert(format!(
                            "egress of {from_name} ({})",
                            limiting_names(from_pols, false)
                        ));
                    }
                    if inn.is_none() {
                        g.blocked.insert(format!(
                            "ingress of {to_name} ({})",
                            limiting_names(to_pols, true)
                        ));
                    }
                }
            }
        }
    }

    let n_src = sources.len();
    let mut reach_rows = Vec::new();
    let mut blocked_rows = Vec::new();
    let mut named = false;
    let (reach_pods, mut blocked_pods) = (
        groups
            .values()
            .filter(|g| g.allowed_pairs > 0)
            .map(|g| g.pods.len())
            .sum::<usize>(),
        0usize,
    );
    for ((ns, name), g) in &groups {
        let listed = |pods: &BTreeSet<String>| {
            let v: Vec<&str> = pods.iter().map(String::as_str).take(MAX_LISTED).collect();
            let more = pods.len().saturating_sub(MAX_LISTED);
            let mut t = v.join(", ");
            if more > 0 {
                t.push_str(&format!(" +{more}"));
            }
            t
        };
        let id = format!("{ns}/{name}");
        let pods_cell = Cell::num(g.pods.len().to_string(), g.pods.len() as f64);
        if g.allowed_pairs > 0 {
            let ports = g.ports.clone().unwrap_or(Ports::All);
            named |= ports.named();
            let mut details = vec![Detail::new("Pods", listed(&g.pods))];
            if g.allowed_pairs < g.pairs {
                details.push(Detail::new(
                    "Partly",
                    format!(
                        "{} of {} {} pairs allowed",
                        g.allowed_pairs,
                        g.pairs,
                        if outgoing {
                            "source → destination"
                        } else {
                            "source ← peer"
                        }
                    ),
                ));
                for b in g.blocked.iter().take(MAX_LISTED) {
                    details.push(Detail::new("Blocked for some", b));
                }
            }
            reach_rows.push(Row {
                id,
                state: if g.allowed_pairs < g.pairs {
                    State::Warning
                } else {
                    State::Ok
                },
                cells: vec![
                    Cell::text(ns),
                    Cell::text(name),
                    pods_cell,
                    Cell::text(ports.text()),
                    Cell::text(by_text(&g.out_by, g.out_open)),
                    Cell::text(by_text(&g.in_by, g.in_open)),
                ],
                details,
                ..Default::default()
            });
        } else {
            blocked_pods += g.pods.len();
            let mut details = vec![Detail::new("Pods", listed(&g.pods))];
            for b in g.blocked.iter().take(MAX_LISTED) {
                details.push(Detail::new("Blocked by", b));
            }
            // The usual reasons, without pod names, for the table cell.
            let mut sides: BTreeSet<&str> = BTreeSet::new();
            for b in &g.blocked {
                sides.insert(if b.starts_with("egress") {
                    "egress"
                } else if b.starts_with("ingress") {
                    "ingress"
                } else {
                    "no common port"
                });
            }
            blocked_rows.push(Row {
                id,
                state: State::Unknown,
                cells: vec![
                    Cell::text(ns),
                    Cell::text(name),
                    pods_cell,
                    Cell::text(sides.into_iter().collect::<Vec<_>>().join(", ")),
                ],
                details,
                ..Default::default()
            });
        }
    }

    let peer = if outgoing { "Destination" } else { "Peer" };
    let reach_table = Table {
        id: "reach".into(),
        title: if outgoing {
            "Can reach"
        } else {
            "Can be reached from"
        }
        .into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("peer", peer),
            num_col("pods", "Pods"),
            col("ports", "Ports"),
            col(
                "egress",
                if outgoing {
                    "Source egress allowed by"
                } else {
                    "Peer egress allowed by"
                },
            ),
            col(
                "ingress",
                if outgoing {
                    "Destination ingress allowed by"
                } else {
                    "Source ingress allowed by"
                },
            ),
        ],
        rows: reach_rows,
        filter: Some("namespace".into()),
        ..Default::default()
    };
    let blocked_table = Table {
        id: "blocked".into(),
        title: "Blocked".into(),
        columns: vec![
            col("namespace", "Namespace"),
            col("peer", peer),
            num_col("pods", "Pods"),
            col("by", "Blocked at"),
        ],
        rows: blocked_rows,
        filter: Some("namespace".into()),
        ..Default::default()
    };
    let outside_table = Table {
        id: "outside".into(),
        title: "Outside the cluster".into(),
        columns: vec![
            col("place", if outgoing { "To" } else { "From" }),
            col("ports", "Ports"),
            col("by", "Allowed by"),
        ],
        rows: outside_rows(&sources, &mine, !outgoing),
        filter: None,
        ..Default::default()
    };

    let reach_groups = reach_table.rows.len();
    let outside_text = match outside_table.rows.first() {
        None => "none".to_owned(),
        Some(r) if r.id == "open" => "anywhere".to_owned(),
        Some(_) => format!(
            "{} rule{}",
            outside_table.rows.len(),
            if outside_table.rows.len() == 1 {
                ""
            } else {
                "s"
            }
        ),
    };
    let cards = vec![
        Card {
            id: "source".into(),
            label: "Source pods".into(),
            value: n_src.to_string(),
            detail: Some(what.clone()),
            state: State::Ok,
            ..Default::default()
        },
        Card {
            id: "reach".into(),
            label: if outgoing {
                "Can reach"
            } else {
                "Reached from"
            }
            .into(),
            value: reach_groups.to_string(),
            detail: Some(format!("workloads, {reach_pods} pods")),
            state: State::Ok,
            ..Default::default()
        },
        Card {
            id: "blocked".into(),
            label: "Blocked".into(),
            value: blocked_table.rows.len().to_string(),
            detail: Some(format!("workloads, {blocked_pods} pods")),
            state: State::Unknown,
            ..Default::default()
        },
        Card {
            id: "outside".into(),
            label: "Outside the cluster".into(),
            value: outside_text,
            detail: None,
            state: State::Unknown,
            ..Default::default()
        },
    ];
    if named {
        notes.push(
            "Some ports are container port names; they apply where the destination's container has a port of that name."
                .into(),
        );
    }
    notes.push(
        "Computed from NetworkPolicy objects and the pods running now. A network plugin that does not enforce them, or other policy kinds (Cilium, Calico, AdminNetworkPolicy), can change what really passes."
            .into(),
    );
    Ok(Dashboard {
        source: format!(
            "{label} · {}",
            if outgoing { "outgoing" } else { "incoming" }
        ),
        state: State::Ok,
        cards,
        tables: vec![reach_table, blocked_table, outside_table],
        notes,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::policies::Part;

    fn pod(ns: &str, name: &str, labels: Value) -> Value {
        json!({"metadata": {"namespace": ns, "name": name, "labels": labels}, "status": {"phase": "Running"}})
    }

    fn sample() -> Inputs {
        let mut i = Inputs::default();
        i.add_list(
            Part::Pods,
            &json!({"items": [
                pod("shop", "web-1", json!({"app": "web"})),
                pod("shop", "web-2", json!({"app": "web"})),
                pod("shop", "db-1", json!({"app": "db"})),
                pod("monitoring", "prom-0", json!({"app": "prometheus"})),
                pod("tools", "debug", json!({})),
            ]}),
        );
        i.add_list(
            Part::Namespaces,
            &json!({"items": [
                {"metadata": {"name": "shop", "labels": {"kubernetes.io/metadata.name": "shop"}}},
                {"metadata": {"name": "monitoring", "labels": {"kubernetes.io/metadata.name": "monitoring", "team": "ops"}}},
                {"metadata": {"name": "tools", "labels": {"kubernetes.io/metadata.name": "tools"}}},
            ]}),
        );
        i.add_list(
            Part::NetworkPolicies,
            &json!({"items": [
                {"metadata": {"namespace": "shop", "name": "default-deny"},
                 "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}},
                {"metadata": {"namespace": "shop", "name": "db-from-web"},
                 "spec": {"podSelector": {"matchLabels": {"app": "db"}},
                          "ingress": [
                            {"from": [{"podSelector": {"matchLabels": {"app": "web"}}}],
                             "ports": [{"protocol": "TCP", "port": 5432}]},
                            {"from": [{"namespaceSelector": {"matchLabels": {"team": "ops"}}}],
                             "ports": [{"port": 9187}]}
                          ]}},
                {"metadata": {"namespace": "shop", "name": "web-egress"},
                 "spec": {"podSelector": {"matchLabels": {"app": "web"}},
                          "policyTypes": ["Egress"],
                          "egress": [
                            {"to": [{"podSelector": {"matchLabels": {"app": "db"}}}],
                             "ports": [{"protocol": "TCP", "port": 5000, "endPort": 6000}]},
                            {"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}],
                             "ports": [{"protocol": "TCP", "port": 443}]}
                          ]}}
            ]}),
        );
        i
    }

    fn row<'a>(d: &'a Dashboard, table: &str, id: &str) -> Option<&'a Row> {
        d.tables
            .iter()
            .find(|t| t.id == table)
            .and_then(|t| t.rows.iter().find(|r| r.id == id))
    }

    #[test]
    fn outgoing_from_web() {
        let src = Source::Selector {
            namespace: Some("shop".into()),
            selector: "app=web".into(),
        };
        let d = explore(&sample(), &src, Direction::Outgoing, "test").unwrap();
        assert_eq!(d.cards[0].value, "2");
        // Egress 5000-6000 to db, db accepts 5432 from web: 5432 only.
        let db = row(&d, "reach", "shop/db").expect("db reachable");
        assert_eq!(db.cells[3].text, "TCP 5432");
        assert_eq!(db.cells[4].text, "web-egress");
        assert_eq!(db.cells[5].text, "db-from-web");
        // Web's egress names only db; prometheus is blocked at web's egress.
        let prom = row(&d, "blocked", "monitoring/prometheus").expect("prom blocked");
        assert_eq!(prom.cells[3].text, "egress");
        // web-2 -> web-1: egress blocks it (and shop's default deny on ingress).
        let web = row(&d, "blocked", "shop/web").expect("web blocked");
        assert_eq!(web.cells[3].text, "egress, ingress");
        let out = &d.tables[2].rows;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].cells[0].text, "192.0.2.0/24");
        assert_eq!(out[0].cells[1].text, "TCP 443");
    }

    #[test]
    fn incoming_to_db() {
        let src = Source::Pod {
            namespace: "shop".into(),
            name: "db-1".into(),
        };
        let d = explore(&sample(), &src, Direction::Incoming, "test").unwrap();
        assert_eq!(
            row(&d, "reach", "shop/web").unwrap().cells[3].text,
            "TCP 5432"
        );
        let prom = row(&d, "reach", "monitoring/prometheus").unwrap();
        assert_eq!(prom.cells[3].text, "TCP 9187");
        assert_eq!(prom.cells[4].text, "no policy limits it");
        assert_eq!(
            row(&d, "blocked", "tools/debug").unwrap().cells[3].text,
            "ingress"
        );
    }

    #[test]
    fn open_namespace_reaches_everything_open() {
        let src = Source::Namespace {
            namespace: "tools".into(),
        };
        let d = explore(&sample(), &src, Direction::Outgoing, "test").unwrap();
        // prometheus has no policy: all ports.
        assert_eq!(
            row(&d, "reach", "monitoring/prometheus").unwrap().cells[3].text,
            "all ports"
        );
        // shop denies ingress by default; db lets in only web and ops namespaces.
        assert!(row(&d, "blocked", "shop/db").is_some());
        assert_eq!(d.tables[2].rows[0].id, "open");
    }

    #[test]
    fn selector_syntax() {
        let s = parse_selector("app=web, tier!=db, env in (a, b), !legacy, team").unwrap();
        assert_eq!(s.labels, vec![("app".into(), "web".into())]);
        assert_eq!(s.exprs.len(), 4);
        assert_eq!(
            s.exprs[1],
            ("env".into(), "In".into(), vec!["a".into(), "b".into()])
        );
        assert!(parse_selector("app=we b").is_err());
        assert!(parse_selector("x in a,b").is_err());
        assert!(
            explore(
                &sample(),
                &Source::Selector {
                    namespace: None,
                    selector: "app=nothing".into()
                },
                Direction::Outgoing,
                "t"
            )
            .is_err()
        );
    }

    #[test]
    fn options_skip_noisy_labels() {
        let o = source_options(&sample());
        assert_eq!(o.namespaces, vec!["monitoring", "shop", "tools"]);
        assert_eq!(o.labels[0], "app=web");
        assert!(o.pods.contains(&"shop/db-1".to_owned()));
    }

    #[test]
    fn source_json() {
        let s: Source =
            serde_json::from_str(r#"{"kind":"selector","selector":"app=web"}"#).unwrap();
        assert_eq!(
            s,
            Source::Selector {
                namespace: None,
                selector: "app=web".into()
            }
        );
    }
}
