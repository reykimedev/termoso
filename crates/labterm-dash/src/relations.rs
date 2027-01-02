//! Which object belongs to which: pod to workload and node, job to cron job, event to all of
//! them. Every row names its objects as references, so a client can open any of them and show
//! just the rows that belong to it.
//!
//! ReplicaSets are not read. A Deployment's ReplicaSet is the Deployment's name plus a hash, so
//! the Deployment is found by cutting the last part off.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::kube::{Snapshot, key, name, namespace, s};

/// `Kind/namespace/name`, or `Kind/name` for a cluster-wide object.
pub fn object_ref(kind: &str, ns: &str, name: &str) -> String {
    if ns.is_empty() {
        format!("{kind}/{name}")
    } else {
        format!("{kind}/{ns}/{name}")
    }
}

/// `Deployment web` from `Deployment/app/web`.
pub fn label(object: &str) -> String {
    let kind = object.split('/').next().unwrap_or("");
    let name = object.rsplit('/').next().unwrap_or("");
    format!("{kind} {name}")
}

fn owner(v: &Value) -> Option<(&str, &str)> {
    let refs = v.get("metadata")?.get("ownerReferences")?.as_array()?;
    let o = refs
        .iter()
        .find(|o| o.get("controller").and_then(Value::as_bool) == Some(true))
        .or_else(|| refs.first())?;
    Some((s(o, &["kind"])?, s(o, &["name"])?))
}

/// The owners and nodes of everything in a snapshot.
pub(crate) struct Relations {
    deployments: HashSet<String>,
    /// `namespace/job` to the name of its CronJob.
    cron_of_job: HashMap<String, String>,
    /// `namespace/pod` to its controllers, nearest first.
    pod_owners: HashMap<String, Vec<String>>,
    pod_node: HashMap<String, String>,
}

impl Relations {
    pub fn new(snap: &Snapshot) -> Self {
        let mut r = Relations {
            deployments: snap.deployments.iter().map(key).collect(),
            cron_of_job: snap
                .jobs
                .iter()
                .filter_map(|j| match owner(j) {
                    Some(("CronJob", cron)) => Some((key(j), cron.to_owned())),
                    _ => None,
                })
                .collect(),
            pod_owners: HashMap::new(),
            pod_node: HashMap::new(),
        };
        for p in &snap.pods {
            if let Some((kind, nm)) = owner(p) {
                let owners = r.controllers(kind, &namespace(p), nm);
                r.pod_owners.insert(key(p), owners);
            }
            if let Some(node) = s(p, &["spec", "nodeName"]) {
                r.pod_node.insert(key(p), node.to_owned());
            }
        }
        r
    }

    /// An object that controls pods, as the workloads a user knows, nearest first.
    fn controllers(&self, kind: &str, ns: &str, name: &str) -> Vec<String> {
        match kind {
            "ReplicaSet" => match name.rsplit_once('-') {
                Some((dep, _)) if self.deployments.contains(&format!("{ns}/{dep}")) => {
                    vec![object_ref("Deployment", ns, dep)]
                }
                _ => vec![object_ref("ReplicaSet", ns, name)],
            },
            "Job" => {
                let mut out = vec![object_ref("Job", ns, name)];
                if let Some(c) = self.cron_of_job.get(&format!("{ns}/{name}")) {
                    out.push(object_ref("CronJob", ns, c));
                }
                out
            }
            // A static pod's owner is its node.
            "Node" => Vec::new(),
            _ => vec![object_ref(kind, ns, name)],
        }
    }

    /// The pod's workload (Deployment, StatefulSet, Job, ...), if it has one.
    pub fn workload(&self, pod_key: &str) -> Option<&str> {
        self.pod_owners
            .get(pod_key)
            .and_then(|o| o.first())
            .map(String::as_str)
    }

    /// What a pod belongs to: workloads, node, namespace.
    pub fn of_pod(&self, pod: &Value) -> Vec<String> {
        self.parents("Pod", &namespace(pod), &name(pod))
    }

    /// What any object belongs to, without the object itself.
    pub fn parents(&self, kind: &str, ns: &str, name: &str) -> Vec<String> {
        let mut out = match kind {
            "Pod" => {
                let k = format!("{ns}/{name}");
                let mut o = self.pod_owners.get(&k).cloned().unwrap_or_default();
                if let Some(n) = self.pod_node.get(&k) {
                    o.push(object_ref("Node", "", n));
                }
                o
            }
            "ReplicaSet" | "Job" => {
                let own = object_ref(kind, ns, name);
                let mut o = self.controllers(kind, ns, name);
                o.retain(|x| *x != own);
                o
            }
            _ => Vec::new(),
        };
        if !ns.is_empty() {
            out.push(object_ref("Namespace", "", ns));
        }
        out
    }
}
