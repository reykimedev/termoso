//! What is wrong in the cluster right now, one row per cause, in plain words.
//!
//! Three crashing pods of one Deployment are one problem, not three: pods are grouped by their
//! workload and the kind of failure. Each problem names the object to look at, says since when
//! and what usually helps, and carries the latest events about it. Things that are only settling
//! (a pod that started a moment ago) are left out until [`GRACE`] has passed.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::kube::{
    Section, Snapshot, array, condition, event_count, event_object, event_time, key, n, name,
    namespace, pod_view, s,
};
use crate::model::{Card, Cell, Detail, Row, State, Table, col, num_col};
use crate::relations::{Relations, label, object_ref};
use crate::time::{fmt_age, parse_rfc3339};

/// Seconds something may take to settle before it counts as a problem.
const GRACE: i64 = 120;
/// Seconds a pod may take to shut down (the default grace period is 30).
const STUCK_TERMINATING: i64 = 600;
/// A crash this recent is worth a warning even though the container runs again.
const RECENT_RESTART: i64 = 3600;
/// Events and affected pods listed in one problem's details.
const MAX_LISTED: usize = 5;

pub(crate) struct Problem {
    pub state: State,
    /// What is wrong in two or three words (`Keeps crashing`). Problems of one object with the
    /// same title are one row.
    title: &'static str,
    object: String,
    namespace: String,
    /// The specifics: container, exit code, message.
    detail: String,
    hint: &'static str,
    since: Option<i64>,
    pods: Vec<String>,
    pub related: BTreeSet<String>,
    events: Vec<String>,
}

pub(crate) struct Problems {
    pub list: Vec<Problem>,
    /// Failed pods (`namespace/name`) whose workload is fine again.
    pub leftover: HashSet<String>,
    now: i64,
}

/// Why one pod (or other object) is not fine, before grouping.
struct Finding {
    state: State,
    title: &'static str,
    detail: String,
    hint: &'static str,
    since: Option<i64>,
}

fn time(v: &Value, path: &[&str]) -> Option<i64> {
    s(v, path).and_then(parse_rfc3339)
}

/// `exit code 137, killed (often out of memory)`.
pub(crate) fn exit_text(terminated: &Value) -> String {
    let code = n(terminated, &["exitCode"]).unwrap_or(0);
    let reason = s(terminated, &["reason"]).unwrap_or("");
    let why = match (reason, code) {
        ("OOMKilled", _) => "out of memory",
        (_, 126) => "the command can't be run",
        (_, 127) => "command not found",
        (_, 134) => "aborted",
        (_, 137) => "killed, often a failed liveness check or out of memory",
        (_, 139) => "segmentation fault",
        (_, 143) => "asked to stop",
        _ => "",
    };
    if why.is_empty() {
        format!("exit code {code}")
    } else {
        format!("exit code {code}, {why}")
    }
}

fn container_statuses(p: &Value) -> impl Iterator<Item = &Value> {
    array(p, &["status", "initContainerStatuses"])
        .iter()
        .chain(array(p, &["status", "containerStatuses"]))
}

/// The container's last end: the current one if it is down, else the one before its restart.
fn last_exit(c: &Value) -> Option<&Value> {
    let at = |k: &str| c.get(k).and_then(|x| x.get("terminated"));
    at("state").or_else(|| at("lastState"))
}

fn joined(parts: [&str; 2]) -> String {
    let parts: Vec<&str> = parts.into_iter().filter(|p| !p.is_empty()).collect();
    parts.join(": ")
}

fn crash(p: &Value, v_container: &str, since: Option<i64>) -> Finding {
    let c = container_statuses(p).find(|c| s(c, &["name"]) == Some(v_container));
    let exit = c.and_then(last_exit);
    let oom = exit.and_then(|t| s(t, &["reason"])) == Some("OOMKilled");
    let mut detail = format!("Container {v_container}");
    if let Some(t) = exit {
        detail.push_str(&format!(" ended with {}", exit_text(t)));
    }
    let restarts = c.and_then(|c| n(c, &["restartCount"])).unwrap_or(0);
    if restarts > 0 {
        detail.push_str(&format!(", {restarts} restarts"));
    }
    if let Some(m) = exit.and_then(|t| s(t, &["message"])) {
        let m: String = m.trim().chars().take(300).collect();
        if !m.is_empty() {
            detail.push_str(&format!(": {m}"));
        }
    }
    if oom {
        Finding {
            state: State::Failing,
            title: "Out of memory",
            detail,
            hint: "The container used more memory than its limit. Raise the memory limit or find what uses it.",
            since,
        }
    } else {
        Finding {
            state: State::Failing,
            title: "Keeps crashing",
            detail,
            hint: "Read the logs of the previous run (kubectl logs --previous); the program ends right after it starts.",
            since,
        }
    }
}

/// What is wrong with a pod, if anything. `leftover` = its workload is fine without it.
fn pod_finding(p: &Value, leftover: bool, now: i64) -> Option<Finding> {
    let v = pod_view(p);
    if v.completed {
        return None;
    }
    let created = time(p, &["metadata", "creationTimestamp"]);
    let settling = created.is_some_and(|t| now - t < GRACE);
    let message = s(p, &["status", "message"]).unwrap_or("");

    if let Some(t) = time(p, &["metadata", "deletionTimestamp"]) {
        return (now - t > STUCK_TERMINATING).then(|| Finding {
            state: State::Warning,
            title: "Stuck terminating",
            detail: "Deleted, but still there".into(),
            hint: "Its node may be down, or a finalizer waits for something. Check the node and the pod's finalizers.",
            since: Some(t),
        });
    }
    if v.status == "Evicted" || s(p, &["status", "phase"]) == Some("Failed") {
        let exit = container_statuses(p)
            .filter_map(last_exit)
            .find(|t| n(t, &["exitCode"]) != Some(0))
            .map(exit_text)
            .unwrap_or_default();
        let detail = match joined([&v.status, message]) {
            d if message.is_empty() && !exit.is_empty() => format!("{d}: {exit}"),
            d => d,
        };
        return Some(if leftover {
            Finding {
                state: State::Warning,
                title: "Old failed pods",
                detail,
                hint: "The workload is fine again. These pods only remain as a record and can be deleted.",
                since: created,
            }
        } else if v.status == "Evicted" {
            Finding {
                state: State::Failing,
                title: "Evicted",
                detail,
                hint: "The node ran short of memory or disk. Free some, or set requests that match what the pod uses.",
                since: created,
            }
        } else {
            Finding {
                state: State::Failing,
                title: "Failed",
                detail,
                hint: "Read the pod's logs to see why it ended.",
                since: created,
            }
        });
    }
    if let Some(c) = &v.culprit {
        let text = || {
            joined([
                &format!("Container {}", c.container),
                if c.message.is_empty() {
                    &c.reason
                } else {
                    &c.message
                },
            ])
        };
        match c.reason.as_str() {
            "CrashLoopBackOff" | "OOMKilled" | "Error" => {
                return Some(crash(p, &c.container, created));
            }
            "ImagePullBackOff" | "ErrImagePull" | "ErrImageNeverPull" | "InvalidImageName" => {
                let image = container_statuses(p)
                    .find(|x| s(x, &["name"]) == Some(&c.container))
                    .and_then(|x| s(x, &["image"]))
                    .unwrap_or("");
                return Some(Finding {
                    state: State::Failing,
                    title: "Can't pull image",
                    detail: if c.message.contains(image) {
                        text()
                    } else {
                        format!("{} (image {image})", text())
                    },
                    hint: "Check the image name and tag, that the registry is reachable, and the pull secret.",
                    since: created,
                });
            }
            "CreateContainerConfigError" => {
                return Some(Finding {
                    state: State::Failing,
                    title: "Missing configuration",
                    detail: text(),
                    hint: "A ConfigMap, Secret or key the container needs is not there.",
                    since: created,
                });
            }
            "CreateContainerError" | "RunContainerError" | "ContainerCannotRun" => {
                return Some(Finding {
                    state: State::Failing,
                    title: "Can't start container",
                    detail: text(),
                    hint: "Check the command, the mounts and the security settings of the container.",
                    since: created,
                });
            }
            _ => {}
        }
    }
    if s(p, &["status", "phase"]) == Some("Pending") {
        if let Some(c) =
            condition(p, "PodScheduled").filter(|c| s(c, &["status"]) == Some("False") && !settling)
        {
            return Some(Finding {
                state: State::Failing,
                title: "Can't be scheduled",
                detail: s(c, &["message"])
                    .or_else(|| s(c, &["reason"]))
                    .unwrap_or("No node takes the pod")
                    .to_owned(),
                hint: "No node fits. Check free CPU and memory, taints, node selectors and volumes.",
                since: time(c, &["lastTransitionTime"]).or(created),
            });
        }
        return (!settling).then(|| Finding {
            state: State::Warning,
            title: "Stuck starting",
            detail: format!("Waiting: {}", v.status),
            hint: "The events below usually name the cause: a volume, a Secret or the pod network.",
            since: created,
        });
    }
    if s(p, &["status", "phase"]) == Some("Unknown") {
        return Some(Finding {
            state: State::Warning,
            title: "Node lost contact",
            detail: joined(["Pod state unknown", message]),
            hint: "The node does not report. Check the node.",
            since: created,
        });
    }
    if v.ready.0 < v.ready.1 {
        let since = condition(p, "Ready")
            .and_then(|c| time(c, &["lastTransitionTime"]))
            .or(created);
        if since.is_some_and(|t| now - t < GRACE) {
            return None;
        }
        // Containers that ended well are not ready either, and that is fine.
        let waiting: Vec<&str> = array(p, &["status", "containerStatuses"])
            .iter()
            .filter(|c| {
                c.get("ready").and_then(Value::as_bool) != Some(true)
                    && c.get("state").and_then(|x| x.get("terminated")).is_none()
            })
            .filter_map(|c| s(c, &["name"]))
            .collect();
        if waiting.is_empty() {
            return None;
        }
        return Some(Finding {
            state: State::Warning,
            title: "Not ready",
            detail: format!(
                "{} running but not ready: {}",
                if waiting.len() == 1 {
                    "Container"
                } else {
                    "Containers"
                },
                waiting.join(", ")
            ),
            hint: "The readiness check fails, so the pod gets no traffic. Check what the probe asks for and the logs.",
            since,
        });
    }
    // Running and ready again, but it crashed not long ago.
    container_statuses(p)
        .filter_map(|c| {
            let t = c.get("lastState")?.get("terminated")?;
            let at = time(t, &["finishedAt"])?;
            (now - at < RECENT_RESTART && n(t, &["exitCode"]) != Some(0)).then_some((at, c, t))
        })
        .max_by_key(|(at, _, _)| *at)
        .map(|(at, c, t)| Finding {
            state: State::Warning,
            title: "Restarted recently",
            detail: format!(
                "Container {} ended with {}, {} restarts",
                s(c, &["name"]).unwrap_or(""),
                exit_text(t),
                n(c, &["restartCount"]).unwrap_or(0)
            ),
            hint: "It runs again. Read the logs of the previous run if this repeats.",
            since: Some(at),
        })
}

fn node_findings(node: &Value) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(c) =
        condition(node, "Ready").filter(|c| s(c, &["status"]).is_some_and(|x| x != "True"))
    {
        out.push(Finding {
            state: State::Failing,
            title: "Node not ready",
            detail: s(c, &["message"])
                .or_else(|| s(c, &["reason"]))
                .unwrap_or("")
                .to_owned(),
            hint: "Check that the machine is up and that its kubelet and network plugin run.",
            since: time(c, &["lastTransitionTime"]),
        });
    }
    for (kind, title, hint) in [
        (
            "MemoryPressure",
            "Node low on memory",
            "Pods may be evicted. Move work away or add memory.",
        ),
        (
            "DiskPressure",
            "Node low on disk",
            "Pods may be evicted and images removed. Free disk space on the node.",
        ),
        (
            "PIDPressure",
            "Node low on process ids",
            "Something starts too many processes. Find the pod that does.",
        ),
        (
            "NetworkUnavailable",
            "Node network not set up",
            "The network plugin has not configured this node. Check its pods.",
        ),
    ] {
        if let Some(c) = condition(node, kind).filter(|c| s(c, &["status"]) == Some("True")) {
            out.push(Finding {
                state: State::Warning,
                title,
                detail: s(c, &["message"]).unwrap_or("").to_owned(),
                hint,
                since: time(c, &["lastTransitionTime"]),
            });
        }
    }
    if node
        .get("spec")
        .and_then(|x| x.get("unschedulable"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        out.push(Finding {
            state: State::Warning,
            title: "Node takes no new pods",
            detail: "Scheduling is disabled (cordoned)".into(),
            hint: "Someone cordoned or drained it. kubectl uncordon brings it back.",
            since: None,
        });
    }
    out
}

/// Ready and wanted pods of a workload.
pub(crate) fn readiness(kind: &str, w: &Value) -> (i64, i64) {
    if kind == "DaemonSet" {
        (
            n(w, &["status", "numberReady"]).unwrap_or(0),
            n(w, &["status", "desiredNumberScheduled"]).unwrap_or(0),
        )
    } else {
        (
            n(w, &["status", "readyReplicas"]).unwrap_or(0),
            n(w, &["spec", "replicas"]).unwrap_or(1),
        )
    }
}

fn is_true(v: &Value, kind: &str) -> bool {
    condition(v, kind).and_then(|c| s(c, &["status"])) == Some("True")
}

/// Jobs (`namespace/name`) that failed and were not followed by a good run of their CronJob.
/// The second set holds the failures that were.
fn failed_jobs<'a>(snap: &'a Snapshot, rel: &Relations) -> (Vec<&'a Value>, HashSet<String>) {
    let good: HashMap<String, i64> = snap
        .cronjobs
        .iter()
        .filter_map(|c| {
            Some((
                object_ref("CronJob", &namespace(c), &name(c)),
                time(c, &["status", "lastSuccessfulTime"])?,
            ))
        })
        .collect();
    let mut failed = Vec::new();
    let mut past = HashSet::new();
    for j in snap.jobs.iter().filter(|j| is_true(j, "Failed")) {
        let at = condition(j, "Failed").and_then(|c| time(c, &["lastTransitionTime"]));
        let recovered = rel
            .parents("Job", &namespace(j), &name(j))
            .iter()
            .filter_map(|o| good.get(o))
            .any(|t| at.is_some_and(|at| *t > at));
        if recovered {
            past.insert(key(j));
        } else {
            failed.push(j);
        }
    }
    (failed, past)
}

impl Problems {
    fn add(&mut self, f: Finding, object: String, ns: String, pod: Option<String>) -> usize {
        let i = match self
            .list
            .iter()
            .position(|p| p.object == object && p.title == f.title)
        {
            Some(i) => {
                let p = &mut self.list[i];
                p.state = p.state.worst(f.state);
                p.since = match (p.since, f.since) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                i
            }
            None => {
                self.list.push(Problem {
                    state: f.state,
                    title: f.title,
                    related: BTreeSet::from([object.clone()]),
                    object,
                    namespace: ns,
                    detail: f.detail,
                    hint: f.hint,
                    since: f.since,
                    pods: Vec::new(),
                    events: Vec::new(),
                });
                self.list.len() - 1
            }
        };
        self.list[i].pods.extend(pod);
        i
    }

    /// The card that counts them. Unknown, not OK, when workloads could not be read.
    pub fn card(&self, snap: &Snapshot) -> Card {
        let failing = self
            .list
            .iter()
            .filter(|p| p.state == State::Failing)
            .count();
        let warning = self.list.len() - failing;
        let blind = self.list.is_empty()
            && (snap.section_failed(Section::Workloads) || snap.section_failed(Section::Nodes));
        Card {
            id: "problems".into(),
            label: "Problems".into(),
            value: if blind {
                "?".into()
            } else {
                self.list.len().to_string()
            },
            detail: (!self.list.is_empty()).then(|| {
                [(failing, "failing"), (warning, "warning")]
                    .into_iter()
                    .filter(|(n, _)| *n > 0)
                    .map(|(n, what)| format!("{n} {what}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            }),
            state: if blind {
                State::Unknown
            } else {
                self.list.iter().fold(State::Ok, |a, p| a.worst(p.state))
            },
            table: Some("problems".into()),
        }
    }

    pub fn table(&self) -> Table {
        let rows = self
            .list
            .iter()
            .map(|p| {
                let mut details = vec![
                    Detail::new("Details", p.detail.as_str()),
                    Detail::new("What helps", p.hint),
                ];
                if p.pods.len() > 1 {
                    let mut pods = p.pods.iter().take(MAX_LISTED).cloned().collect::<Vec<_>>();
                    if p.pods.len() > MAX_LISTED {
                        pods.push(format!("and {} more", p.pods.len() - MAX_LISTED));
                    }
                    details.push(Detail::new("Pods", pods.join(", ")));
                }
                details.extend(p.events.iter().map(|e| Detail::new("Event", e.as_str())));
                Row {
                    id: format!("{}|{}", p.object, p.title),
                    state: p.state,
                    object: Some(p.object.clone()),
                    related: p.related.iter().cloned().collect(),
                    cells: vec![
                        Cell::state(
                            if p.state == State::Failing {
                                "Failing"
                            } else {
                                "Warning"
                            },
                            p.state,
                        ),
                        Cell::text(p.title),
                        Cell::text(p.namespace.as_str()),
                        Cell::text(label(&p.object)),
                        if p.pods.is_empty() {
                            Cell::empty()
                        } else {
                            Cell::num(p.pods.len().to_string(), p.pods.len() as f64)
                        },
                        match p.since {
                            Some(t) => {
                                Cell::num(fmt_age(self.now - t), (self.now - t).max(0) as f64)
                            }
                            None => Cell::empty(),
                        },
                        Cell::text(p.detail.as_str()),
                    ],
                    details,
                }
            })
            .collect();
        Table {
            id: "problems".into(),
            title: "Problems".into(),
            columns: vec![
                col("severity", "Severity"),
                col("problem", "Problem"),
                col("namespace", "Namespace"),
                col("object", "Object"),
                num_col("pods", "Pods"),
                num_col("since", "Since"),
                col("details", "Details"),
            ],
            rows,
            filter: Some("namespace".into()),
            groups: ["severity", "problem", "namespace"]
                .map(str::to_owned)
                .to_vec(),
        }
    }
}

pub(crate) fn find(snap: &Snapshot, rel: &Relations, now: i64) -> Problems {
    let mut out = Problems {
        list: Vec::new(),
        leftover: HashSet::new(),
        now,
    };

    for node in &snap.nodes {
        for f in node_findings(node) {
            out.add(f, object_ref("Node", "", &name(node)), String::new(), None);
        }
    }

    let workloads: Vec<(String, &Value, i64, i64)> = [
        ("Deployment", &snap.deployments),
        ("StatefulSet", &snap.statefulsets),
        ("DaemonSet", &snap.daemonsets),
    ]
    .into_iter()
    .flat_map(|(kind, list)| {
        list.iter().map(move |w| {
            let (ready, desired) = readiness(kind, w);
            (object_ref(kind, &namespace(w), &name(w)), w, ready, desired)
        })
    })
    .collect();
    let (failed_jobs, past_jobs) = failed_jobs(snap, rel);
    let healthy: HashSet<String> = workloads
        .iter()
        .filter(|(_, _, ready, desired)| ready >= desired)
        .map(|(r, ..)| r.clone())
        .chain(
            snap.jobs
                .iter()
                .filter(|j| is_true(j, "Complete") || past_jobs.contains(&key(j)))
                .map(|j| object_ref("Job", &namespace(j), &name(j))),
        )
        .collect();
    let failed_refs: HashSet<String> = failed_jobs
        .iter()
        .map(|j| object_ref("Job", &namespace(j), &name(j)))
        .collect();

    // Pods, under their workload.
    let mut young: HashSet<String> = HashSet::new();
    let mut job_exits: HashMap<String, String> = HashMap::new();
    for p in &snap.pods {
        let k = key(p);
        let workload = rel.workload(&k).map(str::to_owned);
        if let Some(w) = &workload
            && time(p, &["metadata", "creationTimestamp"]).is_some_and(|t| now - t < GRACE)
        {
            young.insert(w.clone());
        }
        let leftover = workload.as_ref().is_some_and(|w| healthy.contains(w));
        let Some(f) = pod_finding(p, leftover, now) else {
            continue;
        };
        if f.title == "Old failed pods" {
            out.leftover.insert(k.clone());
        }
        let pod_ref = object_ref("Pod", &namespace(p), &name(p));
        if let Some(w) = workload.as_ref().filter(|w| failed_refs.contains(*w)) {
            // The failed job is the problem; its pods say why.
            job_exits.entry(w.clone()).or_insert(f.detail);
            continue;
        }
        let object = workload.unwrap_or_else(|| pod_ref.clone());
        let i = out.add(f, object, namespace(p), Some(name(p)));
        let related = &mut out.list[i].related;
        related.insert(pod_ref);
        related.extend(rel.of_pod(p));
    }

    // Workloads that are short of pods for a reason no pod shows.
    for (object, w, ready, desired) in &workloads {
        let bad = |kind: &str, status: &str| {
            condition(w, kind).filter(|c| s(c, &["status"]) == Some(status))
        };
        let found = if let Some(c) = bad("ReplicaFailure", "True") {
            Finding {
                state: State::Failing,
                title: "Can't create pods",
                detail: s(c, &["message"]).unwrap_or("").to_owned(),
                hint: "Something refuses the pods: a quota, a policy or a missing service account.",
                since: time(c, &["lastTransitionTime"]),
            }
        } else if out.list.iter().any(|p| p.object == *object) || ready >= desired {
            continue;
        } else if let Some(c) = bad("Progressing", "False") {
            Finding {
                state: State::Failing,
                title: "Rollout stuck",
                detail: s(c, &["message"]).unwrap_or("").to_owned(),
                hint: "The new version does not get ready in time. Check its pods, or roll back.",
                since: time(c, &["lastTransitionTime"]),
            }
        } else if young.contains(object) {
            continue;
        } else {
            Finding {
                state: if *ready == 0 {
                    State::Failing
                } else {
                    State::Warning
                },
                title: "Too few pods ready",
                detail: format!("{ready} of {desired} ready"),
                hint: "See its pods and the events below.",
                since: condition(w, "Available")
                    .filter(|c| s(c, &["status"]) == Some("False"))
                    .and_then(|c| time(c, &["lastTransitionTime"])),
            }
        };
        out.add(found, object.clone(), namespace(w), None);
    }

    for j in failed_jobs {
        let object = object_ref("Job", &namespace(j), &name(j));
        let c = condition(j, "Failed");
        let message = c.and_then(|c| s(c, &["message"])).unwrap_or("");
        let exit = job_exits.get(&object).map(String::as_str).unwrap_or("");
        let f = Finding {
            state: State::Failing,
            title: "Job failed",
            detail: [message, exit]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(". "),
            hint: "Read the logs of its pods. Delete the job or run it again once fixed.",
            since: c.and_then(|c| time(c, &["lastTransitionTime"])),
        };
        let i = out.add(f, object, namespace(j), None);
        out.list[i]
            .related
            .extend(rel.parents("Job", &namespace(j), &name(j)));
    }

    for c in &snap.volume_claims {
        let (phase, users) = (
            s(c, &["status", "phase"]).unwrap_or(""),
            claim_users(snap, c),
        );
        let created = time(c, &["metadata", "creationTimestamp"]);
        let f = match phase {
            "Lost" => Finding {
                state: State::Failing,
                title: "Volume lost",
                detail: format!(
                    "Its volume {} is gone",
                    s(c, &["spec", "volumeName"]).unwrap_or("")
                ),
                hint: "The data's volume no longer exists. Restore it from a backup.",
                since: created,
            },
            // A claim nobody uses may wait for its first pod by design.
            "Pending" if !users.is_empty() && created.is_none_or(|t| now - t > GRACE) => Finding {
                state: State::Failing,
                title: "Volume not provided",
                detail: format!(
                    "Waiting for storage class {}",
                    s(c, &["spec", "storageClassName"]).unwrap_or("(none)")
                ),
                hint: "Check that the storage class exists and its provisioner runs.",
                since: created,
            },
            _ => continue,
        };
        let i = out.add(
            f,
            object_ref("PersistentVolumeClaim", &namespace(c), &name(c)),
            namespace(c),
            None,
        );
        for p in users {
            let related = &mut out.list[i].related;
            related.insert(object_ref("Pod", &namespace(p), &name(p)));
            related.extend(rel.of_pod(p));
        }
    }

    for p in &mut out.list {
        if !p.namespace.is_empty() {
            p.related.insert(object_ref("Namespace", "", &p.namespace));
        }
    }
    attach_events(&mut out.list, snap, rel, now);
    out.list.sort_by(|a, b| {
        b.state
            .cmp(&a.state)
            .then_with(|| a.namespace.cmp(&b.namespace))
            .then_with(|| a.object.cmp(&b.object))
            .then_with(|| a.title.cmp(b.title))
    });
    out
}

/// The pods that mount a claim.
pub(crate) fn claim_users<'a>(snap: &'a Snapshot, claim: &Value) -> Vec<&'a Value> {
    let (ns, nm) = (namespace(claim), name(claim));
    snap.pods
        .iter()
        .filter(|p| {
            namespace(p) == ns
                && array(p, &["spec", "volumes"])
                    .iter()
                    .any(|v| s(v, &["persistentVolumeClaim", "claimName"]) == Some(&nm))
        })
        .collect()
}

/// The latest warning events about a problem's object and its pods, newest first.
fn attach_events(list: &mut [Problem], snap: &Snapshot, rel: &Relations, now: i64) {
    let mut by_object: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    for e in &snap.events {
        if s(e, &["type"]).is_some_and(|t| t != "Warning") {
            continue;
        }
        let (kind, ns, nm) = event_object(e);
        let at = event_time(e).unwrap_or(0);
        let text = format!(
            "{}: {} ({} ago, {}×)",
            s(e, &["reason"]).unwrap_or(""),
            s(e, &["message"]).unwrap_or("").trim(),
            fmt_age(now - at),
            event_count(e)
        );
        // The object and its workloads. Its node and namespace have problems of their own.
        let objects = std::iter::once(object_ref(kind, ns, nm)).chain(
            rel.parents(kind, ns, nm)
                .into_iter()
                .filter(|o| !o.starts_with("Node/") && !o.starts_with("Namespace/")),
        );
        for o in objects {
            by_object.entry(o).or_default().push((at, text.clone()));
        }
    }
    for p in list {
        let Some(found) = by_object.get_mut(&p.object) else {
            continue;
        };
        found.sort_by_key(|e| std::cmp::Reverse(e.0));
        p.events = found.iter().take(3).map(|(_, t)| t.clone()).collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_796_733_828; // 2026-12-08T12:43:48Z
    const OLD: &str = "2026-12-08T10:00:00Z";

    fn snap(items: Value) -> Snapshot {
        let mut s = Snapshot::default();
        s.add_list(Section::Workloads, &json!({"kind":"List","items":items}));
        s
    }

    fn titles(s: &Snapshot) -> Vec<(String, &'static str, State)> {
        find(s, &Relations::new(s), NOW)
            .list
            .iter()
            .map(|p| (p.object.clone(), p.title, p.state))
            .collect()
    }

    fn pod(name: &str, owner: (&str, &str), status: Value) -> Value {
        json!({"kind":"Pod",
            "metadata":{"name":name,"namespace":"app","creationTimestamp":OLD,
                "ownerReferences":[{"kind":owner.0,"name":owner.1,"controller":true}]},
            "spec":{"nodeName":"w-1","containers":[{"name":"c"}]},
            "status":status})
    }

    fn crashing(reason: &str, code: i64) -> Value {
        json!({"phase":"Running","containerStatuses":[{"name":"c","ready":false,"restartCount":9,
            "state":{"waiting":{"reason":"CrashLoopBackOff"}},
            "lastState":{"terminated":{"reason":reason,"exitCode":code}}}]})
    }

    fn deployment(ready: i64, desired: i64) -> Value {
        json!({"kind":"Deployment","metadata":{"name":"web","namespace":"app"},
            "spec":{"replicas":desired},"status":{"readyReplicas":ready}})
    }

    #[test]
    fn pods_of_a_workload_are_one_problem() {
        let mut s = snap(json!([
            deployment(0, 2),
            pod(
                "web-5d9-a",
                ("ReplicaSet", "web-5d9"),
                crashing("Error", 127)
            ),
            pod(
                "web-5d9-b",
                ("ReplicaSet", "web-5d9"),
                crashing("Error", 127)
            ),
        ]));
        s.add_list(
            Section::Events,
            &json!({"items":[{"metadata":{"name":"e","namespace":"app"},"type":"Warning",
                "reason":"BackOff","message":"Back-off restarting","lastTimestamp":"2026-12-08T12:40:00Z",
                "involvedObject":{"kind":"Pod","namespace":"app","name":"web-5d9-a"}}]}),
        );
        let p = find(&s, &Relations::new(&s), NOW);
        assert_eq!(p.list.len(), 1);
        let row = &p.table().rows[0];
        assert_eq!(row.object.as_deref(), Some("Deployment/app/web"));
        assert_eq!(row.cells[1].text, "Keeps crashing");
        assert_eq!(row.cells[4].text, "2");
        assert!(row.cells[6].text.contains("command not found"));
        for r in ["Pod/app/web-5d9-b", "Node/w-1", "Namespace/app"] {
            assert!(row.related.iter().any(|x| x == r), "{r}");
        }
        assert!(
            row.details
                .iter()
                .any(|d| d.label == "Event" && d.value.starts_with("BackOff: "))
        );
    }

    #[test]
    fn causes_are_told_apart() {
        let s = snap(json!([
            pod("oom", ("StatefulSet", "db"), crashing("OOMKilled", 137)),
            pod(
                "img",
                ("StatefulSet", "img"),
                json!({"phase":"Pending","containerStatuses":[
                {"name":"c","image":"x:1","ready":false,"restartCount":0,
                 "state":{"waiting":{"reason":"ImagePullBackOff"}}}]})
            ),
            pod(
                "init",
                ("StatefulSet", "init"),
                json!({"phase":"Pending",
                "initContainerStatuses":[{"name":"wait","restartCount":3,
                    "state":{"waiting":{"reason":"CrashLoopBackOff"}}}],
                "containerStatuses":[{"name":"c","ready":false,"restartCount":0,
                    "state":{"waiting":{"reason":"PodInitializing"}}}]})
            ),
            pod(
                "sched",
                ("StatefulSet", "big"),
                json!({"phase":"Pending","conditions":[
                {"type":"PodScheduled","status":"False","message":"0/3 nodes are available"}]})
            ),
        ]));
        let got: Vec<_> = titles(&s).into_iter().map(|(o, t, _)| (o, t)).collect();
        let want = [
            ("StatefulSet/app/big", "Can't be scheduled"),
            ("StatefulSet/app/db", "Out of memory"),
            ("StatefulSet/app/img", "Can't pull image"),
            ("StatefulSet/app/init", "Keeps crashing"),
        ]
        .map(|(o, t)| (o.to_owned(), t));
        assert_eq!(got, want);
    }

    #[test]
    fn healthy_and_settling_things_are_no_problem() {
        let mut fresh = pod(
            "new",
            ("ReplicaSet", "web-5d9"),
            json!({"phase":"Pending","containerStatuses":[
            {"name":"c","ready":false,"restartCount":0,
             "state":{"waiting":{"reason":"ContainerCreating"}}}]}),
        );
        fresh["metadata"]["creationTimestamp"] = json!("2026-12-08T12:43:00Z");
        let s = snap(json!([
            deployment(0, 1),
            fresh,
            pod("done", ("Job", "j"), json!({"phase":"Succeeded"})),
            {"kind":"PersistentVolumeClaim","metadata":{"name":"unused","namespace":"app",
                "creationTimestamp":OLD},"status":{"phase":"Pending"}},
        ]));
        assert_eq!(titles(&s), vec![]);
    }

    #[test]
    fn failures_that_were_followed_by_success_fade() {
        let failed = json!({"phase":"Failed","reason":"Evicted","message":"low on memory"});
        let job = |name: &str, at: &str| {
            json!({"kind":"Job","metadata":{"name":name,"namespace":"app",
                "ownerReferences":[{"kind":"CronJob","name":"backup"}]},
                "status":{"conditions":[{"type":"Failed","status":"True",
                    "message":"BackoffLimitExceeded","lastTransitionTime":at}]}})
        };
        let s = snap(json!([
            deployment(1, 1),
            pod("web-5d9-old", ("ReplicaSet", "web-5d9"), failed),
            {"kind":"CronJob","metadata":{"name":"backup","namespace":"app"},
                "status":{"lastSuccessfulTime":"2026-12-08T11:00:00Z"}},
            job("backup-1", "2026-12-08T10:00:00Z"),
            job("backup-2", "2026-12-08T12:00:00Z"),
        ]));
        assert_eq!(
            titles(&s),
            vec![
                ("Job/app/backup-2".into(), "Job failed", State::Failing),
                (
                    "Deployment/app/web".into(),
                    "Old failed pods",
                    State::Warning
                ),
            ]
        );
    }

    #[test]
    fn workloads_without_pods_say_why() {
        let mut d = deployment(0, 1);
        d["status"]["conditions"] = json!([{"type":"ReplicaFailure","status":"True",
            "message":"exceeded quota: compute"}]);
        let s = snap(json!([d]));
        let p = find(&s, &Relations::new(&s), NOW);
        assert_eq!(p.list[0].title, "Can't create pods");
        assert!(p.list[0].detail.contains("quota"));
    }
}
