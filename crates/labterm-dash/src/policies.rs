//! The Policies view: Kubernetes NetworkPolicies and, where the cluster runs it, Kyverno.
//!
//! Network policies are evaluated here, from the policies, pods and namespaces as listed: for
//! each pod which policies select it, whether it is isolated for ingress and egress, and what
//! the rules let in and out, with the pods each rule matches. It shows what the policies allow,
//! not live traffic, and plain `networking.k8s.io/v1` only (no Cilium or Calico CRDs).
//!
//! Kyverno is only read: ClusterPolicy and Policy (`kyverno.io/v1`) and the PolicyReports
//! Kyverno writes (`wgpolicyk8s.io/v1alpha2`). Nothing here evaluates or applies a policy.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::kubectl::valid_namespace;
use crate::model::{Card, Cell, Dashboard, Detail, Row, State, Table, col, num_col};
use crate::resources::{kubectl, quote};
use crate::{Error, Result};

/// Rows a table keeps; the rest is cut with a note.
pub const MAX_ROWS: usize = 3000;

/// One list the view reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Part {
    NetworkPolicies,
    Pods,
    Namespaces,
    ClusterPolicies,
    Policies,
    PolicyReports,
    ClusterPolicyReports,
}

impl Part {
    pub const ALL: [Part; 7] = [
        Part::NetworkPolicies,
        Part::Pods,
        Part::Namespaces,
        Part::ClusterPolicies,
        Part::Policies,
        Part::PolicyReports,
        Part::ClusterPolicyReports,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Part::NetworkPolicies => "networkpolicies",
            Part::Pods => "pods",
            Part::Namespaces => "namespaces",
            Part::ClusterPolicies => "clusterpolicies",
            Part::Policies => "policies",
            Part::PolicyReports => "policyreports",
            Part::ClusterPolicyReports => "clusterpolicyreports",
        }
    }

    fn from_name(s: &str) -> Option<Part> {
        Part::ALL.into_iter().find(|p| p.name() == s)
    }

    /// Kyverno's kinds: missing when Kyverno is not installed, which is no error.
    pub fn kyverno(self) -> bool {
        matches!(
            self,
            Part::ClusterPolicies
                | Part::Policies
                | Part::PolicyReports
                | Part::ClusterPolicyReports
        )
    }

    fn namespaced(self) -> bool {
        !matches!(
            self,
            Part::Namespaces | Part::ClusterPolicies | Part::ClusterPolicyReports
        )
    }

    /// API group path and resource.
    fn api(self) -> (&'static str, &'static str) {
        match self {
            Part::NetworkPolicies => ("/apis/networking.k8s.io/v1", "networkpolicies"),
            Part::Pods => ("/api/v1", "pods"),
            Part::Namespaces => ("/api/v1", "namespaces"),
            Part::ClusterPolicies => ("/apis/kyverno.io/v1", "clusterpolicies"),
            Part::Policies => ("/apis/kyverno.io/v1", "policies"),
            Part::PolicyReports => ("/apis/wgpolicyk8s.io/v1alpha2", "policyreports"),
            Part::ClusterPolicyReports => ("/apis/wgpolicyk8s.io/v1alpha2", "clusterpolicyreports"),
        }
    }

    /// The name kubectl knows it by (fully qualified, so a same-named CRD can't step in).
    fn kubectl_name(self) -> &'static str {
        match self {
            Part::NetworkPolicies => "networkpolicies.networking.k8s.io",
            Part::Pods => "pods",
            Part::Namespaces => "namespaces",
            Part::ClusterPolicies => "clusterpolicies.kyverno.io",
            Part::Policies => "policies.kyverno.io",
            Part::PolicyReports => "policyreports.wgpolicyk8s.io",
            Part::ClusterPolicyReports => "clusterpolicyreports.wgpolicyk8s.io",
        }
    }
}

/// One `GET` and the list its answer belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub part: Part,
    pub path: String,
}

fn check_namespaces(namespaces: &[String]) -> Result<()> {
    for ns in namespaces {
        if !valid_namespace(ns) {
            return Err(Error::Invalid(format!("not a namespace name: {ns}")));
        }
    }
    Ok(())
}

/// The reads for the view. `namespaces` empty = the whole cluster.
pub fn requests(prefix: &str, namespaces: &[String]) -> Result<Vec<Request>> {
    check_namespaces(namespaces)?;
    let mut out = Vec::new();
    for part in Part::ALL {
        let (group, resource) = part.api();
        if part.namespaced() && !namespaces.is_empty() {
            for ns in namespaces {
                out.push(Request {
                    part,
                    path: format!("{prefix}{group}/namespaces/{ns}/{resource}"),
                });
            }
        } else {
            out.push(Request {
                part,
                path: format!("{prefix}{group}/{resource}"),
            });
        }
    }
    Ok(out)
}

/// What was read, before it is drawn.
#[derive(Debug, Default, Clone)]
pub struct Inputs {
    items: BTreeMap<Part, Vec<Value>>,
    /// Lists the cluster doesn't have (Kyverno not installed).
    missing: BTreeSet<Part>,
    /// Lists that could not be read.
    failed: BTreeSet<Part>,
    pub(crate) notes: Vec<String>,
}

impl Inputs {
    /// Take one API answer. 401 stops (the credential is wrong); 404 on a Kyverno kind means
    /// Kyverno is not there; anything else that is not 200 becomes a note.
    pub fn add(&mut self, part: Part, status: u16, body: &[u8]) -> Result<()> {
        if status == 401 {
            return Err(Error::Invalid(
                "the cluster refused the credential (401 Unauthorized)".into(),
            ));
        }
        if status == 200 {
            let v: Value = serde_json::from_slice(body)
                .map_err(|e| Error::Parse(format!("{} list: {e}", part.name())))?;
            self.add_list(part, &v);
            return Ok(());
        }
        if status == 404 && part.kyverno() {
            self.missing.insert(part);
            return Ok(());
        }
        let message = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| format!("HTTP {status}"));
        self.fail(part, &message);
        Ok(())
    }

    pub(crate) fn add_list(&mut self, part: Part, list: &Value) {
        let items = list
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        self.items.entry(part).or_default().extend(items);
    }

    fn fail(&mut self, part: Part, why: &str) {
        if self.failed.insert(part) {
            self.notes
                .push(format!("Could not read {}: {}", part.name(), why.trim()));
        }
    }

    fn list(&self, part: Part) -> &[Value] {
        self.items.get(&part).map(Vec::as_slice).unwrap_or(&[])
    }

    fn kyverno_seen(&self) -> bool {
        [Part::ClusterPolicies, Part::Policies]
            .iter()
            .any(|p| self.items.contains_key(p))
    }
}

// ── kubectl ──

const MARK: &str = "@@labterm-pol:";

/// The read-only kubectl script for the view.
pub fn kubectl_script(context: Option<&str>, namespaces: &[String]) -> Result<String> {
    check_namespaces(namespaces)?;
    let mut body = kubectl(context)?;
    for part in Part::ALL {
        body.push_str(&format!("echo '{MARK}{}@@'; ", part.name()));
        let what = part.kubectl_name();
        if part.namespaced() && !namespaces.is_empty() {
            let list: Vec<String> = namespaces.iter().map(|n| quote(n)).collect();
            body.push_str(&format!(
                "for ns in {}; do k get {what} -n \"$ns\" -o json 2>&1; done; ",
                list.join(" ")
            ));
        } else if part.namespaced() {
            body.push_str(&format!("k get {what} -A -o json 2>&1; "));
        } else {
            body.push_str(&format!("k get {what} -o json 2>&1; "));
        }
    }
    body.push_str("exit 0");
    // The login shell may not be POSIX (fish); run the script in sh.
    Ok(format!("sh -c {}", quote(&body)))
}

/// Read [`kubectl_script`]'s output.
pub fn kubectl_parse(out: &str) -> Result<Inputs> {
    let Some(first) = out.find(MARK) else {
        let msg = out.trim();
        return Err(Error::Invalid(if msg.is_empty() {
            "kubectl printed nothing".into()
        } else {
            msg.lines().take(3).collect::<Vec<_>>().join(" ")
        }));
    };
    let mut inputs = Inputs::default();
    for chunk in out[first..].split(MARK).filter(|p| !p.is_empty()) {
        let Some((head, body)) = chunk.split_once("@@") else {
            continue;
        };
        let Some(part) = Part::from_name(head) else {
            continue;
        };
        add_kubectl(&mut inputs, part, body);
    }
    Ok(inputs)
}

fn add_kubectl(inputs: &mut Inputs, part: Part, body: &str) {
    // JSON documents (one per namespace), with kubectl's error lines between them.
    let mut pos = 0;
    while pos < body.len() {
        let rest = &body[pos..];
        let trimmed = rest.trim_start();
        if trimmed.is_empty() {
            break;
        }
        pos += rest.len() - trimmed.len();
        if trimmed.starts_with('{') {
            let mut it = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
            if let Some(Ok(v)) = it.next() {
                inputs.add_list(part, &v);
                pos += it.byte_offset();
                continue;
            }
        }
        let line_end = trimmed.find('\n').unwrap_or(trimmed.len());
        let line = &trimmed[..line_end];
        if part.kyverno() && line.contains("doesn't have a resource type") {
            inputs.missing.insert(part);
        } else {
            inputs.fail(part, line);
        }
        pos += line_end;
    }
}

// ── labels and selectors ──

pub(crate) type Labels = BTreeMap<String, String>;

pub(crate) fn labels_at(v: &Value) -> Labels {
    v.get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn meta<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get("metadata")
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// A Kubernetes LabelSelector. `None` in a peer = the field was absent.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Selector {
    pub(crate) labels: Vec<(String, String)>,
    pub(crate) exprs: Vec<(String, String, Vec<String>)>,
}

impl Selector {
    pub(crate) fn parse(v: &Value) -> Selector {
        let labels = v
            .get("matchLabels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let exprs = v
            .get("matchExpressions")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|e| {
                        let s = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
                        let values = e
                            .get("values")
                            .and_then(Value::as_array)
                            .map(|v| {
                                v.iter()
                                    .filter_map(|x| x.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        (s("key"), s("operator"), values)
                    })
                    .collect()
            })
            .unwrap_or_default();
        Selector { labels, exprs }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.labels.is_empty() && self.exprs.is_empty()
    }

    pub(crate) fn matches(&self, l: &Labels) -> bool {
        self.labels.iter().all(|(k, v)| l.get(k) == Some(v))
            && self.exprs.iter().all(|(k, op, vals)| match op.as_str() {
                "In" => l.get(k).is_some_and(|v| vals.contains(v)),
                "NotIn" => l.get(k).is_none_or(|v| !vals.contains(v)),
                "Exists" => l.contains_key(k),
                "DoesNotExist" => !l.contains_key(k),
                // An operator Kubernetes would have refused: match nothing rather than all.
                _ => false,
            })
    }

    pub(crate) fn text(&self) -> String {
        let mut parts: Vec<String> = self
            .labels
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        for (k, op, vals) in &self.exprs {
            parts.push(match op.as_str() {
                "In" => format!("{k} in ({})", vals.join(",")),
                "NotIn" => format!("{k} notin ({})", vals.join(",")),
                "Exists" => k.clone(),
                "DoesNotExist" => format!("!{k}"),
                other => format!("{k} {other}"),
            });
        }
        parts.join(", ")
    }
}

// ── network policies ──

#[derive(Debug, Clone)]
pub(crate) struct Pod {
    pub(crate) ns: String,
    pub(crate) name: String,
    pub(crate) labels: Labels,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Peer {
    /// Pods, in the policy's namespace (`ns: None`) or in namespaces matching `ns`.
    Pods {
        pods: Option<Selector>,
        ns: Option<Selector>,
    },
    Cidr {
        cidr: String,
        except: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Rule {
    /// Empty = from (or to) anywhere.
    pub(crate) peers: Vec<Peer>,
    /// Empty = every port.
    pub(crate) ports: Vec<PortSpec>,
}

/// One entry of a rule's `ports`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PortSpec {
    pub(crate) proto: String,
    /// `None` = every port of the protocol.
    pub(crate) port: Option<PortRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PortRef {
    /// A number or a range (`endPort`).
    Range(u32, u32),
    /// A container port name; which number it is depends on the destination pod.
    Named(String),
}

impl PortSpec {
    pub(crate) fn text(&self) -> String {
        let proto = &self.proto;
        match &self.port {
            None => format!("{proto} all"),
            Some(PortRef::Range(a, b)) if a == b => format!("{proto} {a}"),
            Some(PortRef::Range(a, b)) => format!("{proto} {a}-{b}"),
            Some(PortRef::Named(n)) => format!("{proto} {n}"),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NetPol {
    pub(crate) ns: String,
    pub(crate) name: String,
    pub(crate) select: Selector,
    pub(crate) ingress: Option<Vec<Rule>>,
    pub(crate) egress: Option<Vec<Rule>>,
}

impl NetPol {
    fn parse(v: &Value) -> NetPol {
        let spec = v.get("spec").cloned().unwrap_or(Value::Null);
        let select = spec
            .get("podSelector")
            .map(Selector::parse)
            .unwrap_or_default();
        let types: Vec<String> = spec
            .get("policyTypes")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|t| t.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        // Without policyTypes: Ingress always, Egress when there are egress rules.
        let (has_in, has_out) = if types.is_empty() {
            (true, spec.get("egress").is_some())
        } else {
            (
                types.iter().any(|t| t == "Ingress"),
                types.iter().any(|t| t == "Egress"),
            )
        };
        let rules = |key: &str, peers_key: &str| -> Vec<Rule> {
            spec.get(key)
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|r| parse_rule(r, peers_key)).collect())
                .unwrap_or_default()
        };
        NetPol {
            ns: meta(v, "namespace").to_owned(),
            name: meta(v, "name").to_owned(),
            select,
            ingress: has_in.then(|| rules("ingress", "from")),
            egress: has_out.then(|| rules("egress", "to")),
        }
    }

    pub(crate) fn selects(&self, p: &Pod) -> bool {
        p.ns == self.ns && self.select.matches(&p.labels)
    }

    fn types(&self) -> String {
        match (self.ingress.is_some(), self.egress.is_some()) {
            (true, true) => "Ingress, Egress".into(),
            (true, false) => "Ingress".into(),
            (false, true) => "Egress".into(),
            (false, false) => "-".into(),
        }
    }

    /// Selects every pod in its namespace and lets nothing in (or out).
    fn deny_all(&self, ingress: bool) -> bool {
        let rules = if ingress { &self.ingress } else { &self.egress };
        self.select.is_empty() && rules.as_ref().is_some_and(Vec::is_empty)
    }
}

fn parse_rule(r: &Value, peers_key: &str) -> Rule {
    let peers = r
        .get(peers_key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| {
                    if let Some(b) = p.get("ipBlock") {
                        Peer::Cidr {
                            cidr: b
                                .get("cidr")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            except: b
                                .get("except")
                                .and_then(Value::as_array)
                                .map(|e| {
                                    e.iter()
                                        .filter_map(|x| x.as_str().map(str::to_owned))
                                        .collect()
                                })
                                .unwrap_or_default(),
                        }
                    } else {
                        Peer::Pods {
                            pods: p.get("podSelector").map(Selector::parse),
                            ns: p.get("namespaceSelector").map(Selector::parse),
                        }
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let ports = r
        .get("ports")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(port_spec).collect())
        .unwrap_or_default();
    Rule { peers, ports }
}

fn port_spec(p: &Value) -> PortSpec {
    let proto = p
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("TCP")
        .to_owned();
    let port = match p.get("port") {
        Some(Value::Number(n)) => n.as_u64().map(|a| {
            let a = a.min(65535) as u32;
            let b = p
                .get("endPort")
                .and_then(Value::as_u64)
                .map_or(a, |e| (e.min(65535) as u32).max(a));
            PortRef::Range(a, b)
        }),
        // A number written as a string is still a number to Kubernetes.
        Some(Value::String(s)) => Some(match s.parse::<u32>() {
            Ok(n) => PortRef::Range(n, n),
            Err(_) => PortRef::Named(s.clone()),
        }),
        _ => None,
    };
    PortSpec { proto, port }
}

/// Everything a rule needs to name the pods its peers match.
pub(crate) struct World<'a> {
    pub(crate) pods: &'a [Pod],
    pub(crate) ns_labels: &'a BTreeMap<String, Labels>,
}

impl World<'_> {
    pub(crate) fn peer_pods(&self, peer: &Peer, policy_ns: &str) -> Vec<&Pod> {
        let Peer::Pods { pods, ns } = peer else {
            return Vec::new();
        };
        self.pods
            .iter()
            .filter(|p| match ns {
                None => p.ns == policy_ns,
                Some(sel) => self.ns_labels.get(&p.ns).is_some_and(|l| sel.matches(l)),
            })
            .filter(|p| pods.as_ref().is_none_or(|s| s.matches(&p.labels)))
            .collect()
    }

    pub(crate) fn peer_text(&self, peer: &Peer, policy_ns: &str) -> String {
        match peer {
            Peer::Cidr { cidr, except } if except.is_empty() => cidr.clone(),
            Peer::Cidr { cidr, except } => format!("{cidr} except {}", except.join(", ")),
            Peer::Pods { pods, ns } => {
                let who = match pods {
                    Some(s) if !s.is_empty() => format!("pods {}", s.text()),
                    _ => "all pods".to_owned(),
                };
                let place = match ns {
                    None => format!("in {policy_ns}"),
                    Some(s) if s.is_empty() => "in all namespaces".to_owned(),
                    Some(s) => format!("in namespaces {}", s.text()),
                };
                let n = self.peer_pods(peer, policy_ns).len();
                format!("{who} {place} ({n} now)")
            }
        }
    }

    fn rule_text(&self, rule: &Rule, policy_ns: &str, anywhere: &str) -> String {
        let peers = if rule.peers.is_empty() {
            anywhere.to_owned()
        } else {
            rule.peers
                .iter()
                .map(|p| self.peer_text(p, policy_ns))
                .collect::<Vec<_>>()
                .join("; ")
        };
        let ports = if rule.ports.is_empty() {
            "all ports".to_owned()
        } else {
            rule.ports
                .iter()
                .map(PortSpec::text)
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{peers} · {ports}")
    }

    /// Namespaces whose pods a rule lets in; `None` = anywhere (no peers, or a CIDR).
    fn rule_sources(&self, rule: &Rule, policy_ns: &str) -> Option<BTreeSet<String>> {
        if rule.peers.is_empty() {
            return None;
        }
        let mut out = BTreeSet::new();
        for peer in &rule.peers {
            match peer {
                Peer::Cidr { .. } => {
                    out.insert("CIDR".to_owned());
                }
                Peer::Pods { .. } => {
                    out.extend(self.peer_pods(peer, policy_ns).iter().map(|p| p.ns.clone()));
                }
            }
        }
        Some(out)
    }
}

/// How a pod stands in one direction.
enum Reach<'a> {
    /// No policy selects it for this direction.
    Open,
    /// Selected, with these rules (from these policies); none = nothing allowed.
    Limited(Vec<(&'a NetPol, &'a Rule)>),
}

fn reach<'a>(pols: &[&'a NetPol], ingress: bool) -> Reach<'a> {
    let mut isolated = false;
    let mut rules = Vec::new();
    for pol in pols {
        let r = if ingress { &pol.ingress } else { &pol.egress };
        if let Some(r) = r {
            isolated = true;
            rules.extend(r.iter().map(|rule| (*pol, rule)));
        }
    }
    if isolated {
        Reach::Limited(rules)
    } else {
        Reach::Open
    }
}

fn reach_cell(r: &Reach) -> Cell {
    match r {
        Reach::Open => Cell::state("open", State::Unknown),
        Reach::Limited(rules) if rules.is_empty() => Cell::state("deny all", State::Ok),
        Reach::Limited(rules) if rules.iter().any(|(_, r)| r.peers.is_empty()) => {
            Cell::state("limited ports", State::Ok)
        }
        Reach::Limited(rules) => Cell::state(
            format!(
                "{} rule{}",
                rules.len(),
                if rules.len() == 1 { "" } else { "s" }
            ),
            State::Ok,
        ),
    }
}

/// The policies, the running pods and the namespaces' labels, as the evaluation needs them.
pub(crate) struct Model {
    pub(crate) pols: Vec<NetPol>,
    pub(crate) pods: Vec<Pod>,
    pub(crate) ns_labels: BTreeMap<String, Labels>,
}

impl Model {
    pub(crate) fn world(&self) -> World<'_> {
        World {
            pods: &self.pods,
            ns_labels: &self.ns_labels,
        }
    }
}

pub(crate) fn model(inputs: &Inputs, notes: &mut Vec<String>) -> Model {
    let pols: Vec<NetPol> = inputs
        .list(Part::NetworkPolicies)
        .iter()
        .map(NetPol::parse)
        .collect();
    // Finished pods have no traffic; leaving them out keeps the lists about what runs.
    let pods: Vec<Pod> = inputs
        .list(Part::Pods)
        .iter()
        .filter(|p| {
            !matches!(
                p.get("status")
                    .and_then(|s| s.get("phase"))
                    .and_then(Value::as_str),
                Some("Succeeded" | "Failed")
            )
        })
        .map(|p| Pod {
            ns: meta(p, "namespace").to_owned(),
            name: meta(p, "name").to_owned(),
            labels: labels_at(p),
        })
        .collect();
    let mut ns_labels: BTreeMap<String, Labels> = inputs
        .list(Part::Namespaces)
        .iter()
        .map(|n| (meta(n, "name").to_owned(), labels_at(n)))
        .collect();
    if ns_labels.is_empty() {
        // Kubernetes sets this label on every namespace; enough for the usual selectors.
        for ns in pods.iter().map(|p| &p.ns).chain(pols.iter().map(|p| &p.ns)) {
            ns_labels.entry(ns.clone()).or_insert_with(|| {
                Labels::from([("kubernetes.io/metadata.name".to_owned(), ns.clone())])
            });
        }
        if inputs.failed.contains(&Part::Namespaces) {
            notes.push(
                "Namespace labels could not be read; namespace selectors only match by name."
                    .into(),
            );
        }
    }
    Model {
        pols,
        pods,
        ns_labels,
    }
}

fn network(inputs: &Inputs, notes: &mut Vec<String>) -> (Vec<Card>, Vec<Table>) {
    let m = model(inputs, notes);
    let world = m.world();
    let (pols, pods, ns_labels) = (&m.pols, &m.pods, &m.ns_labels);

    // Policies.
    let mut pol_rows = Vec::new();
    for pol in pols {
        let selected = pods.iter().filter(|p| pol.selects(p)).count();
        let mut details = vec![Detail::new(
            "Applies to",
            if pol.select.is_empty() {
                format!("all pods in {}", pol.ns)
            } else {
                format!("pods {} in {}", pol.select.text(), pol.ns)
            },
        )];
        for (label, rules, anywhere) in [
            ("Ingress from", &pol.ingress, "anywhere"),
            ("Egress to", &pol.egress, "anywhere"),
        ] {
            match rules {
                None => {}
                Some(r) if r.is_empty() => details.push(Detail::new(label, "nothing (deny all)")),
                Some(r) => {
                    for rule in r {
                        details.push(Detail::new(label, world.rule_text(rule, &pol.ns, anywhere)));
                    }
                }
            }
        }
        let rules_cell = |r: &Option<Vec<Rule>>| match r {
            None => Cell::num("-", -1.0),
            Some(v) if v.is_empty() => Cell::num("deny all", 0.0),
            Some(v) => Cell::num(v.len().to_string(), v.len() as f64),
        };
        pol_rows.push(Row {
            id: format!("{}/{}", pol.ns, pol.name),
            state: State::Ok,
            cells: vec![
                Cell::text(&pol.ns),
                Cell::text(&pol.name),
                Cell::num(selected.to_string(), selected as f64),
                Cell::text(pol.types()),
                rules_cell(&pol.ingress),
                rules_cell(&pol.egress),
            ],
            details,
            ..Default::default()
        });
    }

    // Pods.
    let mut pod_rows = Vec::new();
    let mut ns_stats: BTreeMap<&str, NsStat> = BTreeMap::new();
    for ns in ns_labels.keys() {
        ns_stats.entry(ns).or_default();
    }
    for pol in pols {
        let s = ns_stats.entry(&pol.ns).or_default();
        s.policies += 1;
        s.deny_in |= pol.deny_all(true);
        s.deny_out |= pol.deny_all(false);
    }
    let mut isolated_in = 0;
    for pod in pods {
        let mine: Vec<&NetPol> = pols.iter().filter(|p| p.selects(pod)).collect();
        let r_in = reach(&mine, true);
        let r_out = reach(&mine, false);
        let s = ns_stats.entry(&pod.ns).or_default();
        s.pods += 1;
        match &r_in {
            Reach::Open => s.open_in = true,
            Reach::Limited(rules) => {
                isolated_in += 1;
                s.iso_in += 1;
                for (pol, rule) in rules {
                    match world.rule_sources(rule, &pol.ns) {
                        None => s.open_in = true,
                        Some(src) => s.from.extend(src),
                    }
                }
            }
        }
        if matches!(r_out, Reach::Limited(_)) {
            s.iso_out += 1;
        }
        if pod_rows.len() >= MAX_ROWS {
            continue;
        }
        let mut details = vec![Detail::new(
            "Policies",
            if mine.is_empty() {
                "none select this pod".to_owned()
            } else {
                mine.iter()
                    .map(|p| p.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        )];
        for (label, r) in [("Ingress from", &r_in), ("Egress to", &r_out)] {
            match r {
                Reach::Open => details.push(Detail::new(label, "anywhere (no policy limits it)")),
                Reach::Limited(rules) if rules.is_empty() => {
                    details.push(Detail::new(label, "nothing (deny all)"))
                }
                Reach::Limited(rules) => {
                    for (pol, rule) in rules {
                        details.push(Detail::new(
                            label,
                            format!(
                                "{} (from {})",
                                world.rule_text(rule, &pol.ns, "anywhere"),
                                pol.name
                            ),
                        ));
                    }
                }
            }
        }
        pod_rows.push(Row {
            id: format!("{}/{}", pod.ns, pod.name),
            state: State::Ok,
            cells: vec![
                Cell::text(&pod.ns),
                Cell::text(&pod.name),
                reach_cell(&r_in),
                reach_cell(&r_out),
                Cell::num(mine.len().to_string(), mine.len() as f64),
            ],
            details,
            ..Default::default()
        });
    }
    if pods.len() > MAX_ROWS {
        notes.push(format!(
            "Showing {MAX_ROWS} of {} pods; limit the cluster to some namespaces to see the rest.",
            pods.len()
        ));
    }

    // Namespaces.
    let mut ns_rows = Vec::new();
    let mut deny_namespaces = 0;
    for (ns, s) in &ns_stats {
        if s.deny_in || s.deny_out {
            deny_namespaces += 1;
        }
        let deny = match (s.deny_in, s.deny_out) {
            (true, true) => "ingress, egress",
            (true, false) => "ingress",
            (false, true) => "egress",
            (false, false) => "-",
        };
        let from = if s.pods == 0 {
            "-".to_owned()
        } else if s.open_in {
            "anywhere".to_owned()
        } else if s.from.is_empty() {
            "nowhere".to_owned()
        } else {
            let mut v: Vec<&String> = s.from.iter().collect();
            let more = v.len().saturating_sub(8);
            v.truncate(8);
            let mut t = v.into_iter().cloned().collect::<Vec<_>>().join(", ");
            if more > 0 {
                t.push_str(&format!(" +{more}"));
            }
            t
        };
        ns_rows.push(Row {
            id: (*ns).to_owned(),
            state: State::Ok,
            cells: vec![
                Cell::text(*ns),
                Cell::num(s.policies.to_string(), s.policies as f64),
                Cell::num(s.pods.to_string(), s.pods as f64),
                Cell::text(format!("{}/{}", s.iso_in, s.pods)),
                Cell::text(format!("{}/{}", s.iso_out, s.pods)),
                Cell::text(deny),
                Cell::text(from),
            ],
            details: s
                .from
                .iter()
                .map(|n| Detail::new("Reachable from", n.clone()))
                .collect(),
            ..Default::default()
        });
    }

    let cards = vec![
        Card {
            id: "netpols".into(),
            label: "Network policies".into(),
            value: pols.len().to_string(),
            detail: Some(format!(
                "{deny_namespaces} namespace{} with default deny",
                if deny_namespaces == 1 { "" } else { "s" }
            )),
            state: State::Ok,
            ..Default::default()
        },
        Card {
            id: "pods-isolated".into(),
            label: "Pods with ingress limits".into(),
            value: format!("{isolated_in}/{}", pods.len()),
            detail: None,
            state: State::Ok,
            ..Default::default()
        },
    ];
    let tables = vec![
        Table {
            id: "namespaces".into(),
            title: "Namespaces".into(),
            columns: vec![
                col("namespace", "Namespace"),
                num_col("policies", "Policies"),
                num_col("pods", "Pods"),
                col("iso-in", "Ingress limited"),
                col("iso-out", "Egress limited"),
                col("deny", "Default deny"),
                col("from", "Reachable from"),
            ],
            rows: ns_rows,
            filter: None,
            ..Default::default()
        },
        Table {
            id: "networkpolicies".into(),
            title: "Network policies".into(),
            columns: vec![
                col("namespace", "Namespace"),
                col("name", "Name"),
                num_col("pods", "Pods"),
                col("types", "Types"),
                num_col("ingress", "Ingress rules"),
                num_col("egress", "Egress rules"),
            ],
            rows: pol_rows,
            filter: Some("namespace".into()),
            ..Default::default()
        },
        Table {
            id: "pod-reach".into(),
            title: "Pods".into(),
            columns: vec![
                col("namespace", "Namespace"),
                col("pod", "Pod"),
                col("ingress", "Ingress"),
                col("egress", "Egress"),
                num_col("policies", "Policies"),
            ],
            rows: pod_rows,
            filter: Some("namespace".into()),
            ..Default::default()
        },
    ];
    (cards, tables)
}

#[derive(Default)]
struct NsStat {
    policies: usize,
    pods: usize,
    iso_in: usize,
    iso_out: usize,
    deny_in: bool,
    deny_out: bool,
    /// Some pod is reachable from anywhere.
    open_in: bool,
    from: BTreeSet<String>,
}

// ── Kyverno ──

#[derive(Default, Clone, Copy)]
struct Counts {
    pass: u64,
    fail: u64,
    warn: u64,
    error: u64,
    skip: u64,
}

impl Counts {
    fn add(&mut self, result: &str) {
        match result {
            "pass" => self.pass += 1,
            "fail" => self.fail += 1,
            "warn" => self.warn += 1,
            "error" => self.error += 1,
            "skip" => self.skip += 1,
            _ => {}
        }
    }

    fn state(&self) -> State {
        if self.fail > 0 || self.error > 0 {
            State::Warning
        } else {
            State::Ok
        }
    }
}

fn result_state(result: &str) -> State {
    match result {
        "fail" | "error" => State::Failing,
        "warn" => State::Warning,
        "pass" => State::Ok,
        _ => State::Unknown,
    }
}

/// A policy's key in reports: `name` for a ClusterPolicy, `namespace/name` for a Policy.
fn policy_key(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.to_owned()
    } else {
        format!("{ns}/{name}")
    }
}

fn kyverno(inputs: &Inputs, notes: &mut Vec<String>) -> Option<(Card, Vec<Table>)> {
    // Not installed, or not readable (the note from `fail` says why).
    if !inputs.kyverno_seen() {
        return None;
    }
    // Results, counted per policy.
    let mut counts: BTreeMap<String, Counts> = BTreeMap::new();
    let mut total = Counts::default();
    let mut result_rows = Vec::new();
    let mut cut = 0usize;
    for report in inputs
        .list(Part::PolicyReports)
        .iter()
        .chain(inputs.list(Part::ClusterPolicyReports))
    {
        // Kyverno 1.11+: one report per resource, named by `scope`; older: `resources` per result.
        let scope = report.get("scope");
        for r in report
            .get("results")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("");
            let result = s("result");
            let policy = s("policy");
            counts.entry(policy.to_owned()).or_default().add(result);
            total.add(result);
            if !matches!(result, "fail" | "warn" | "error") {
                continue;
            }
            if result_rows.len() >= MAX_ROWS {
                cut += 1;
                continue;
            }
            let res = r
                .get("resources")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .or(scope);
            let rs = |k: &str| {
                res.and_then(|v| v.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned()
            };
            let (kind, ns, name) = (rs("kind"), rs("namespace"), rs("name"));
            let mut details = vec![Detail::new("Message", s("message"))];
            if !s("severity").is_empty() {
                details.push(Detail::new("Severity", s("severity")));
            }
            if !s("category").is_empty() {
                details.push(Detail::new("Category", s("category")));
            }
            result_rows.push(Row {
                id: format!("{policy}/{}/{kind}/{ns}/{name}", s("rule")),
                state: result_state(result),
                cells: vec![
                    Cell::state(result, result_state(result)),
                    Cell::text(policy),
                    Cell::text(s("rule")),
                    Cell::text(&ns),
                    Cell::text(format!("{kind}/{name}")),
                    Cell::text(s("message")),
                ],
                details,
                ..Default::default()
            });
        }
    }
    if cut > 0 {
        notes.push(format!("{cut} more failing policy results not shown."));
    }
    // Failing first, then by policy.
    result_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));

    let mut pol_rows = Vec::new();
    for p in inputs
        .list(Part::ClusterPolicies)
        .iter()
        .chain(inputs.list(Part::Policies))
    {
        let ns = meta(p, "namespace");
        let name = meta(p, "name");
        let spec = p.get("spec").cloned().unwrap_or(Value::Null);
        let rules = spec
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Per-rule failureAction (1.13+) wins over the policy's validationFailureAction.
        let policy_mode = spec
            .get("validationFailureAction")
            .and_then(Value::as_str)
            .unwrap_or("Audit");
        let mut modes = BTreeSet::new();
        let mut details = Vec::new();
        for r in &rules {
            let rname = r.get("name").and_then(Value::as_str).unwrap_or("");
            let kind = ["validate", "mutate", "generate", "verifyImages"]
                .into_iter()
                .find(|k| r.get(*k).is_some())
                .unwrap_or("rule");
            if kind == "validate" {
                let m = r
                    .get("validate")
                    .and_then(|v| v.get("failureAction"))
                    .and_then(Value::as_str)
                    .unwrap_or(policy_mode);
                modes.insert(capitalize(m));
            }
            let kinds = match_kinds(r.get("match"));
            details.push(Detail::new(
                rname,
                if kinds.is_empty() {
                    kind.to_owned()
                } else {
                    format!("{kind} · {}", kinds.join(", "))
                },
            ));
        }
        let mode = if modes.is_empty() {
            "-".to_owned()
        } else {
            modes.into_iter().collect::<Vec<_>>().join(", ")
        };
        let background = spec
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let ready = p
            .get("status")
            .and_then(|s| s.get("conditions"))
            .and_then(Value::as_array)
            .and_then(|c| {
                c.iter()
                    .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
            })
            .and_then(|c| c.get("status").and_then(Value::as_str))
            .map(|s| s == "True");
        let c = counts
            .get(&policy_key(ns, name))
            .or_else(|| counts.get(name))
            .copied()
            .unwrap_or_default();
        let state = if ready == Some(false) {
            State::Failing
        } else {
            c.state()
        };
        let n = |v: u64| Cell::num(v.to_string(), v as f64);
        pol_rows.push(Row {
            id: policy_key(ns, name),
            state,
            cells: vec![
                Cell::text(name),
                Cell::text(ns),
                Cell::text(mode),
                Cell::text(if background { "yes" } else { "no" }),
                match ready {
                    Some(true) => Cell::state("ready", State::Ok),
                    Some(false) => Cell::state("not ready", State::Failing),
                    None => Cell::state("unknown", State::Unknown),
                },
                n(rules.len() as u64),
                n(c.pass),
                n(c.fail),
                n(c.warn),
                n(c.error),
            ],
            details,
            ..Default::default()
        });
    }
    pol_rows.sort_by(|a, b| b.state.cmp(&a.state).then_with(|| a.id.cmp(&b.id)));

    let card = Card {
        id: "kyverno".into(),
        label: "Policy violations".into(),
        value: total.fail.to_string(),
        detail: Some(format!(
            "{} Kyverno polic{}, {} passed",
            pol_rows.len(),
            if pol_rows.len() == 1 { "y" } else { "ies" },
            total.pass
        )),
        state: total.state(),
        ..Default::default()
    };
    let tables = vec![
        Table {
            id: "kyverno-policies".into(),
            title: "Kyverno policies".into(),
            columns: vec![
                col("name", "Policy"),
                col("namespace", "Namespace"),
                col("mode", "Mode"),
                col("background", "Background"),
                col("ready", "Ready"),
                num_col("rules", "Rules"),
                num_col("pass", "Pass"),
                num_col("fail", "Fail"),
                num_col("warn", "Warn"),
                num_col("error", "Error"),
            ],
            rows: pol_rows,
            filter: None,
            ..Default::default()
        },
        Table {
            id: "kyverno-results".into(),
            title: "Policy results (not passing)".into(),
            columns: vec![
                col("result", "Result"),
                col("policy", "Policy"),
                col("rule", "Rule"),
                col("namespace", "Namespace"),
                col("resource", "Resource"),
                col("message", "Message"),
            ],
            rows: result_rows,
            filter: Some("namespace".into()),
            ..Default::default()
        },
    ];
    Some((card, tables))
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The kinds a rule's `match` names (`any`/`all` blocks or the old flat `resources`).
fn match_kinds(m: Option<&Value>) -> Vec<String> {
    let Some(m) = m else {
        return Vec::new();
    };
    let mut blocks: Vec<&Value> = Vec::new();
    for key in ["any", "all"] {
        if let Some(a) = m.get(key).and_then(Value::as_array) {
            blocks.extend(a);
        }
    }
    if blocks.is_empty() {
        blocks.push(m);
    }
    let mut kinds = BTreeSet::new();
    for b in blocks {
        if let Some(k) = b
            .get("resources")
            .and_then(|r| r.get("kinds"))
            .and_then(Value::as_array)
        {
            kinds.extend(k.iter().filter_map(|x| x.as_str().map(str::to_owned)));
        }
    }
    kinds.into_iter().collect()
}

/// Draw the view.
pub fn render(inputs: &Inputs, source: &str) -> Dashboard {
    let mut notes = inputs.notes.clone();
    let (mut cards, mut tables) = network(inputs, &mut notes);
    match kyverno(inputs, &mut notes) {
        Some((card, t)) => {
            cards.push(card);
            tables.extend(t);
        }
        None if inputs.missing.contains(&Part::ClusterPolicies) => {
            notes.push("Kyverno is not installed in this cluster.".into());
        }
        None => {}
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn pod(ns: &str, name: &str, labels: Value) -> Value {
        json!({"metadata": {"namespace": ns, "name": name, "labels": labels}, "status": {"phase": "Running"}})
    }

    fn sample() -> Inputs {
        let mut i = Inputs::default();
        i.add_list(
            Part::Pods,
            &json!({"items": [
                pod("shop", "web-1", json!({"app": "web"})),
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
                 "spec": {"podSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": ["web"]}]},
                          "policyTypes": ["Egress"],
                          "egress": [{"to": [{"ipBlock": {"cidr": "192.0.2.0/24", "except": ["192.0.2.9/32"]}}],
                                      "ports": [{"protocol": "TCP", "port": 443, "endPort": 445}]}]}}
            ]}),
        );
        i
    }

    fn table<'a>(d: &'a Dashboard, id: &str) -> &'a Table {
        d.tables.iter().find(|t| t.id == id).unwrap()
    }

    fn row<'a>(t: &'a Table, id: &str) -> &'a Row {
        t.rows.iter().find(|r| r.id == id).unwrap()
    }

    #[test]
    fn computes_pod_reach() {
        let d = render(&sample(), "test");
        let pods = table(&d, "pod-reach");
        let db = row(pods, "shop/db-1");
        assert_eq!(db.cells[2].text, "2 rules");
        assert_eq!(db.cells[3].text, "open");
        let from: Vec<&str> = db
            .details
            .iter()
            .filter(|d| d.label == "Ingress from")
            .map(|d| d.value.as_str())
            .collect();
        assert_eq!(from.len(), 2);
        assert!(from[0].contains("pods app=web in shop (1 now)"), "{from:?}");
        assert!(from[0].contains("TCP 5432"));
        assert!(from[1].contains("namespaces team=ops (1 now)"), "{from:?}");
        let web = row(pods, "shop/web-1");
        assert_eq!(web.cells[2].text, "deny all");
        let out = web.details.iter().find(|d| d.label == "Egress to").unwrap();
        assert!(out.value.contains("192.0.2.0/24 except 192.0.2.9/32"));
        assert!(out.value.contains("TCP 443-445"));
        assert_eq!(row(pods, "tools/debug").cells[2].text, "open");

        let ns = table(&d, "namespaces");
        let shop = row(ns, "shop");
        assert_eq!(shop.cells[1].text, "3");
        assert_eq!(shop.cells[3].text, "2/2");
        assert_eq!(shop.cells[5].text, "ingress");
        assert_eq!(shop.cells[6].text, "monitoring, shop");
        assert_eq!(row(ns, "tools").cells[6].text, "anywhere");
        assert_eq!(d.cards[0].value, "3");
        assert_eq!(d.cards[1].value, "2/4");
        assert!(d.notes.is_empty(), "{:?}", d.notes);
    }

    #[test]
    fn selectors_follow_kubernetes() {
        let s = Selector::parse(&json!({"matchExpressions": [
            {"key": "tier", "operator": "NotIn", "values": ["db"]},
            {"key": "legacy", "operator": "DoesNotExist"}
        ]}));
        let l = |pairs: &[(&str, &str)]| -> Labels {
            pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect()
        };
        assert!(s.matches(&l(&[])));
        assert!(s.matches(&l(&[("tier", "web")])));
        assert!(!s.matches(&l(&[("tier", "db")])));
        assert!(!s.matches(&l(&[("legacy", "1")])));
        let bad =
            Selector::parse(&json!({"matchExpressions": [{"key": "a", "operator": "Weird"}]}));
        assert!(!bad.matches(&l(&[("a", "1")])));
    }

    #[test]
    fn reads_kyverno_reports() {
        let mut i = sample();
        i.add_list(
            Part::ClusterPolicies,
            &json!({"items": [
                {"metadata": {"name": "require-labels"},
                 "spec": {"validationFailureAction": "Enforce", "background": true,
                          "rules": [{"name": "check-team", "match": {"any": [{"resources": {"kinds": ["Pod", "Deployment"]}}]},
                                     "validate": {"message": "label team is required"}}]},
                 "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
                {"metadata": {"name": "disallow-latest"},
                 "spec": {"rules": [{"name": "no-latest", "match": {"resources": {"kinds": ["Pod"]}},
                                     "validate": {"failureAction": "Audit"}}]}}
            ]}),
        );
        i.add_list(
            Part::PolicyReports,
            &json!({"items": [
                {"metadata": {"namespace": "shop", "name": "r1"},
                 "scope": {"kind": "Pod", "namespace": "shop", "name": "web-1"},
                 "results": [
                   {"policy": "require-labels", "rule": "check-team", "result": "fail", "message": "label team is required", "severity": "medium"},
                   {"policy": "disallow-latest", "rule": "no-latest", "result": "pass"}
                 ]},
                {"metadata": {"namespace": "shop", "name": "old"},
                 "results": [
                   {"policy": "disallow-latest", "rule": "no-latest", "result": "warn", "message": "uses latest",
                    "resources": [{"kind": "Pod", "namespace": "shop", "name": "db-1"}]}
                 ]}
            ]}),
        );
        i.missing.insert(Part::ClusterPolicyReports);
        let d = render(&i, "test");
        let card = d.cards.iter().find(|c| c.id == "kyverno").unwrap();
        assert_eq!(card.value, "1");
        assert_eq!(card.state, State::Warning);
        assert_eq!(d.state, State::Warning);
        let pols = table(&d, "kyverno-policies");
        let req = row(pols, "require-labels");
        assert_eq!(req.cells[2].text, "Enforce");
        assert_eq!(req.cells[7].text, "1");
        assert_eq!(req.details[0].value, "validate · Deployment, Pod");
        assert_eq!(pols.rows[0].id, "require-labels");
        let latest = row(pols, "disallow-latest");
        assert_eq!(latest.cells[2].text, "Audit");
        assert_eq!(latest.cells[4].text, "unknown");
        let res = table(&d, "kyverno-results");
        assert_eq!(res.rows.len(), 2);
        assert_eq!(res.rows[0].cells[0].text, "fail");
        assert_eq!(res.rows[0].cells[4].text, "Pod/web-1");
        assert_eq!(res.rows[1].cells[4].text, "Pod/db-1");
    }

    #[test]
    fn kubectl_round_trip() {
        let s = kubectl_script(Some("admin@k3s"), &["shop".into()]).unwrap();
        assert!(s.starts_with("sh -c '"));
        assert!(s.contains("clusterpolicies.kyverno.io -o json"));
        assert!(s.contains("networkpolicies.networking.k8s.io -n \"$ns\""));
        assert!(!s.contains("delete") && !s.contains(" apply") && !s.contains(" exec"));
        assert!(kubectl_script(None, &["$(id)".into()]).is_err());

        let out = concat!(
            "@@labterm-pol:networkpolicies@@\n{\"items\":[]}\n",
            "@@labterm-pol:pods@@\n{\"items\":[]}\n",
            "@@labterm-pol:namespaces@@\nError from server (Forbidden): namespaces is forbidden\n",
            "@@labterm-pol:clusterpolicies@@\nerror: the server doesn't have a resource type \"clusterpolicies\"\n",
            "@@labterm-pol:policies@@\nerror: the server doesn't have a resource type \"policies\"\n",
        );
        let i = kubectl_parse(out).unwrap();
        let d = render(&i, "test");
        assert!(
            d.notes.iter().any(|n| n.contains("Forbidden")),
            "{:?}",
            d.notes
        );
        assert!(
            d.notes
                .iter()
                .any(|n| n.contains("Kyverno is not installed"))
        );
        assert_eq!(d.tables.len(), 3);
        assert!(kubectl_parse("kubectl was not found on this host\n").is_err());
    }

    #[test]
    fn api_answers() {
        let r = requests("/k8s", &[]).unwrap();
        assert_eq!(r.len(), 7);
        assert_eq!(r[0].path, "/k8s/apis/networking.k8s.io/v1/networkpolicies");
        let r = requests("", &["a".into(), "b".into()]).unwrap();
        assert!(
            r.iter()
                .any(|q| q.path == "/apis/kyverno.io/v1/namespaces/b/policies")
        );
        assert!(
            r.iter()
                .any(|q| q.path == "/apis/kyverno.io/v1/clusterpolicies")
        );
        let mut i = Inputs::default();
        assert!(i.add(Part::Pods, 401, b"").is_err());
        i.add(Part::ClusterPolicies, 404, b"").unwrap();
        i.add(Part::Pods, 403, br#"{"message":"pods is forbidden"}"#)
            .unwrap();
        assert!(i.missing.contains(&Part::ClusterPolicies));
        assert_eq!(
            i.notes,
            vec!["Could not read pods: pods is forbidden".to_owned()]
        );
    }
}
