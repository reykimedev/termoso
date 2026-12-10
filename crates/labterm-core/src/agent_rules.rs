//! A rule-based [`AgentPolicy`] for headless agents (`labterm keyd`): which
//! callers may use which key, for which hosts, how often, and an audit
//! record for every use. Design: `docs/KEYD.md`, step K2.
//!
//! Deny by default. A key without a rule never signs. A rule only narrows
//! what the vault allows: hosts come from the collection's `known_host`
//! pins ([`RulePolicy::set_pins`]), and a host list in the rule can only
//! pick some of them.
//!
//! The rules are plain serde structs, so the `[[key]]` tables of
//! `/etc/labterm/keyd.toml` deserialize straight into [`KeyRule`]:
//!
//! ```toml
//! [[key]]
//! item = "automation-ecdsa-p384"
//! units = ["ansible-pull.service"]
//! uids = ["sv-ansible"]
//! hosts = "pins"
//! unbound = false
//! max_signs_per_minute = 120
//! ```

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use russh::keys::PublicKey;
use russh::keys::ssh_key::public::KeyData;
use serde::Deserialize;

use crate::agent_server::{
    AgentEvent, AgentPolicy, Peer, Refusal, ServedKey, SignPurpose, SignRequest,
};
use crate::error::{CoreError, Result};

/// Signatures per minute when a rule sets no limit.
pub const DEFAULT_SIGNS_PER_MINUTE: u32 = 60;
const WINDOW: Duration = Duration::from_secs(60);

/// What one vault key may do. Field names match `keyd.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyRule {
    /// Vault item label of the key ([`ServedKey::label`]).
    pub item: String,
    /// systemd units whose processes may use the key.
    #[serde(default)]
    pub units: Vec<String>,
    /// Users (name or number) who may use the key. A caller passes when its
    /// unit is in `units` or its uid is in `uids`; with both empty nobody
    /// does. Only system units count (see
    /// [`crate::agent_server::unit_from_cgroup`]).
    #[serde(default)]
    pub uids: Vec<UserSpec>,
    /// Hosts the key may sign in to.
    #[serde(default)]
    pub hosts: Hosts,
    /// Allow signing that is not an SSH sign-in (`git` commit signing,
    /// `ssh-keygen -Y sign`). Off by default. A sign-in always needs a
    /// session binding (OpenSSH 8.9+), so `hosts` holds for every sign-in;
    /// clients that don't send `session-bind@openssh.com` can't sign in.
    #[serde(default)]
    pub unbound: bool,
    /// Rate limit; [`DEFAULT_SIGNS_PER_MINUTE`] when not set. `0` stops the
    /// key without removing the rule.
    #[serde(default)]
    pub max_signs_per_minute: Option<u32>,
}

/// A user in a rule: a name looked up in `/etc/passwd`, or a uid.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum UserSpec {
    /// Numeric uid.
    Id(u32),
    /// User name.
    Name(String),
}

/// Hosts a key may sign in to. Forwarded requests are refused whatever
/// this says.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "HostsRaw")]
pub enum Hosts {
    /// Any host whose key is pinned in the collection (`hosts = "pins"`).
    #[default]
    Pins,
    /// Only these `SHA256:` fingerprints, each of which must also be pinned
    /// (`hosts = ["SHA256:..."]`).
    Only(Vec<String>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HostsRaw {
    Word(String),
    List(Vec<String>),
}

impl TryFrom<HostsRaw> for Hosts {
    type Error = String;

    fn try_from(raw: HostsRaw) -> std::result::Result<Self, String> {
        match raw {
            HostsRaw::Word(w) if w == "pins" => Ok(Self::Pins),
            HostsRaw::Word(w) => Err(format!(
                "hosts must be \"pins\" or a list of SHA256 fingerprints, not {w:?}"
            )),
            HostsRaw::List(list) => {
                if let Some(bad) = list.iter().find(|f| !f.starts_with("SHA256:")) {
                    return Err(format!("host fingerprint {bad:?} is not SHA256:..."));
                }
                Ok(Self::Only(list))
            }
        }
    }
}

/// One audit record. Values never appear here, only names and fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// `list`, `bind`, `sign`, `refuse`, `read` or `read_refused`.
    pub event: AuditEvent,
    /// Vault item label (or secret name), for `sign`, `refuse` and the reads.
    pub item: Option<String>,
    /// systemd unit of the caller.
    pub unit: Option<String>,
    /// uid of the caller.
    pub uid: Option<u32>,
    /// Executable name of the caller.
    pub exe: Option<String>,
    /// pid of the caller.
    pub pid: Option<u32>,
    /// `SHA256:` fingerprint of the bound host key.
    pub host_key: Option<String>,
    /// `ok`, `denied:<reason>`, or for `list` the number of keys.
    pub result: String,
}

/// Kinds of audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEvent {
    /// Keys listed.
    List,
    /// Session bind accepted or refused.
    Bind,
    /// A signature was made.
    Sign,
    /// A signature was refused.
    Refuse,
    /// A secret value was handed out (keyd, step K3).
    Read,
    /// A secret was asked for and refused.
    ReadRefused,
    /// An age file key was unwrapped with a vault identity (keyd, step K5).
    Unwrap,
    /// An age unwrap was asked for and refused.
    UnwrapRefused,
}

impl AuditEvent {
    /// Lower-case name (`sign`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Bind => "bind",
            Self::Sign => "sign",
            Self::Refuse => "refuse",
            Self::Read => "read",
            Self::ReadRefused => "read_refused",
            Self::Unwrap => "unwrap",
            Self::UnwrapRefused => "unwrap_refused",
        }
    }

    /// Fixed journald `MESSAGE_ID` (128-bit, hex) for this kind, so a log
    /// query or alert rule can match it.
    pub fn message_id(self) -> &'static str {
        match self {
            Self::List => "c2dae59e82cd4ad1a3a7a37288abbe9b",
            Self::Bind => "2da0ff4f170f4f96bb308341d81d9fcb",
            Self::Sign => "ec6d65b3aa3a4eadbdac4efeaf2607c5",
            Self::Refuse => "4af297427a8f4436a4706a8026e08add",
            Self::Read => "ef32eccd2f6f47bfbcc6ae451a6ba6f7",
            Self::ReadRefused => "7cc438f2ff7b43399d74967b41e5df75",
            Self::Unwrap => "7421a2d8b1844cf9bb9e724da9aa3790",
            Self::UnwrapRefused => "6773e32cf52f4dd38d683c705a23e247",
        }
    }
}

/// Where audit records go.
pub trait AuditSink: Send + Sync + 'static {
    /// Write one record. An error before a signature stops the signature.
    fn record(&self, record: &AuditRecord) -> Result<()>;
}

/// Writes audit records as `tracing` events with `audit = true`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingSink;

impl AuditSink for TracingSink {
    fn record(&self, r: &AuditRecord) -> Result<()> {
        tracing::info!(
            audit = true,
            event = r.event.as_str(),
            item = r.item.as_deref(),
            unit = r.unit.as_deref(),
            uid = r.uid,
            exe = r.exe.as_deref(),
            pid = r.pid,
            host_key = r.host_key.as_deref(),
            result = %r.result,
            "ssh agent"
        );
        Ok(())
    }
}

/// Writes audit records to the systemd journal over its native socket, as
/// structured entries (`LABTERM_ITEM=...`).
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct JournaldSink {
    socket: std::os::unix::net::UnixDatagram,
    path: std::path::PathBuf,
    identifier: String,
}

#[cfg(target_os = "linux")]
impl JournaldSink {
    /// The journal's socket on every systemd host.
    pub const SOCKET: &'static str = "/run/systemd/journal/socket";

    /// Sink that logs as `SYSLOG_IDENTIFIER=identifier` to [`Self::SOCKET`].
    pub fn new(identifier: impl Into<String>) -> Result<Self> {
        Self::at(Self::SOCKET, identifier)
    }

    /// Same, to another socket path (tests).
    pub fn at(path: impl Into<std::path::PathBuf>, identifier: impl Into<String>) -> Result<Self> {
        let socket = std::os::unix::net::UnixDatagram::unbound()?;
        // A full journal must not hang the agent; a write that times out
        // fails the audit and so refuses the signature.
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        Ok(Self {
            socket,
            path: path.into(),
            identifier: identifier.into(),
        })
    }
}

#[cfg(target_os = "linux")]
impl AuditSink for JournaldSink {
    fn record(&self, r: &AuditRecord) -> Result<()> {
        let datagram = journal_entry(&self.identifier, r);
        self.socket.send_to(&datagram, &self.path)?;
        Ok(())
    }
}

/// Encode a record in the journal's native protocol. Every value goes in
/// the length-prefixed form, so a newline in a unit or exe name can't start
/// a field of its own.
pub fn journal_entry(identifier: &str, r: &AuditRecord) -> Vec<u8> {
    let what = match r.event {
        AuditEvent::Read | AuditEvent::ReadRefused => "keyd secret",
        AuditEvent::Unwrap | AuditEvent::UnwrapRefused => "keyd age",
        _ => "ssh agent",
    };
    let message = match &r.item {
        Some(item) => format!("{what} {} {item}: {}", r.event.as_str(), r.result),
        None => format!("{what} {}: {}", r.event.as_str(), r.result),
    };
    let refused = matches!(
        r.event,
        AuditEvent::Refuse | AuditEvent::ReadRefused | AuditEvent::UnwrapRefused
    );
    let priority = if refused || r.result.starts_with("denied") {
        "4"
    } else {
        "6"
    };
    let mut fields: Vec<(&str, String)> = vec![
        ("MESSAGE", message),
        ("MESSAGE_ID", r.event.message_id().to_string()),
        ("PRIORITY", priority.to_string()),
        ("SYSLOG_IDENTIFIER", identifier.to_string()),
        ("LABTERM_EVENT", r.event.as_str().to_string()),
        ("LABTERM_RESULT", r.result.clone()),
    ];
    let optional = [
        ("LABTERM_ITEM", r.item.clone()),
        ("LABTERM_UNIT", r.unit.clone()),
        ("LABTERM_UID", r.uid.map(|u| u.to_string())),
        ("LABTERM_EXE", r.exe.clone()),
        ("LABTERM_PID", r.pid.map(|p| p.to_string())),
        ("LABTERM_HOSTKEY", r.host_key.clone()),
    ];
    fields.extend(optional.into_iter().filter_map(|(k, v)| v.map(|v| (k, v))));
    let mut out = Vec::new();
    for (key, value) in fields {
        out.extend_from_slice(key.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(&(value.len() as u64).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}

struct Rule {
    item: String,
    units: Vec<String>,
    uids: Vec<u32>,
    hosts: Hosts,
    unbound: bool,
    per_minute: u32,
}

/// The policy: rules, the collection's host pins, rate counters and an
/// audit sink.
pub struct RulePolicy {
    rules: Vec<Rule>,
    pins: RwLock<Vec<KeyData>>,
    recent: Mutex<HashMap<String, VecDeque<Instant>>>,
    sink: Arc<dyn AuditSink>,
}

impl std::fmt::Debug for RulePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RulePolicy")
            .field("rules", &self.rules.len())
            .finish()
    }
}

impl RulePolicy {
    /// Build from rules, looking user names up in `/etc/passwd`.
    pub fn new(rules: Vec<KeyRule>, sink: Arc<dyn AuditSink>) -> Result<Self> {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        Self::with_passwd(rules, &passwd, sink)
    }

    /// Build from rules with user names looked up in `passwd` (the text of
    /// an `/etc/passwd` file). A name that is not there is an error, not a
    /// rule that silently matches nobody.
    pub fn with_passwd(
        rules: Vec<KeyRule>,
        passwd: &str,
        sink: Arc<dyn AuditSink>,
    ) -> Result<Self> {
        let mut out: Vec<Rule> = Vec::with_capacity(rules.len());
        for r in rules {
            if out.iter().any(|o| o.item == r.item) {
                return Err(CoreError::Invalid(format!(
                    "two rules for key {:?}",
                    r.item
                )));
            }
            let uids = r
                .uids
                .iter()
                .map(|u| match u {
                    UserSpec::Id(id) => Ok(*id),
                    UserSpec::Name(name) => uid_of(passwd, name)
                        .ok_or_else(|| CoreError::Invalid(format!("unknown user {name:?}"))),
                })
                .collect::<Result<Vec<_>>>()?;
            out.push(Rule {
                item: r.item,
                units: r.units,
                uids,
                hosts: r.hosts,
                unbound: r.unbound,
                per_minute: r.max_signs_per_minute.unwrap_or(DEFAULT_SIGNS_PER_MINUTE),
            });
        }
        Ok(Self {
            rules: out,
            pins: RwLock::default(),
            recent: Mutex::default(),
            sink,
        })
    }

    /// Replace the host keys pinned in the collection. keyd calls this after
    /// every sync; until then no key can sign in anywhere.
    pub fn set_pins(&self, pins: Vec<PublicKey>) {
        let pins = pins.into_iter().map(|k| k.key_data().clone()).collect();
        *self.pins.write().unwrap_or_else(|e| e.into_inner()) = pins;
    }

    fn decide(&self, request: &SignRequest<'_>) -> std::result::Result<(), Refusal> {
        let rule = self
            .rules
            .iter()
            .find(|r| r.item == request.key.label)
            .ok_or(Refusal::Policy)?;
        if !caller_allowed(rule, request.peer) {
            return Err(Refusal::Caller);
        }
        if request.forwarded() {
            return Err(Refusal::Forwarded);
        }
        match (request.bound_host(), &request.purpose) {
            (Some(host), _) if !self.host_allowed(rule, host) => return Err(Refusal::Host),
            (Some(_), _) => {}
            (None, SignPurpose::UserAuth { .. }) => return Err(Refusal::Unbound),
            (None, SignPurpose::Other) if !rule.unbound => return Err(Refusal::Unbound),
            (None, SignPurpose::Other) => {}
        }
        self.take_rate(rule)
    }

    fn host_allowed(&self, rule: &Rule, host: &PublicKey) -> bool {
        let pinned = self
            .pins
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|p| p == host.key_data());
        pinned
            && match &rule.hosts {
                Hosts::Pins => true,
                Hosts::Only(list) => list.contains(&crate::hostkey::fingerprint(host)),
            }
    }

    fn take_rate(&self, rule: &Rule) -> std::result::Result<(), Refusal> {
        let now = Instant::now();
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        let times = recent.entry(rule.item.clone()).or_default();
        while times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= WINDOW)
        {
            times.pop_front();
        }
        if times.len() >= rule.per_minute as usize {
            return Err(Refusal::Rate);
        }
        times.push_back(now);
        Ok(())
    }

    fn write(&self, record: AuditRecord) -> Result<()> {
        self.sink.record(&record).inspect_err(|e| {
            tracing::error!(error = %e, event = record.event.as_str(), "agent audit record lost");
        })
    }
}

fn caller_allowed(rule: &Rule, peer: &Peer) -> bool {
    let by_unit = peer
        .unit
        .as_ref()
        .is_some_and(|u| rule.units.iter().any(|r| r == u));
    let by_uid = peer.uid.is_some_and(|u| rule.uids.contains(&u));
    by_unit || by_uid
}

/// uid of `name` in the text of an `/etc/passwd` file.
pub fn uid_of(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut parts = line.split(':');
        (parts.next()? == name).then_some(())?;
        parts.nth(1)?.parse().ok()
    })
}

fn record(event: AuditEvent, peer: &Peer, result: String) -> AuditRecord {
    AuditRecord {
        event,
        item: None,
        unit: peer.unit.clone(),
        uid: peer.uid,
        exe: peer.process.clone(),
        pid: peer.pid,
        host_key: None,
        result,
    }
}

fn sign_record(request: &SignRequest<'_>, result: String) -> AuditRecord {
    AuditRecord {
        item: Some(request.key.label.clone()),
        host_key: request
            .bindings
            .last()
            .map(|b| crate::hostkey::fingerprint(&b.host_key)),
        ..record(
            if result == "ok" {
                AuditEvent::Sign
            } else {
                AuditEvent::Refuse
            },
            request.peer,
            result,
        )
    }
}

impl AgentPolicy for RulePolicy {
    fn allow_sign(
        &self,
        _key: &ServedKey,
        _peer: &Peer,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        // Only reached by callers that skip `check_sign`; without the
        // binding there is nothing to decide on.
        Box::pin(async { false })
    }

    fn check_sign<'a>(
        &'a self,
        request: &'a SignRequest<'a>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::result::Result<(), Refusal>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.decide(request)?;
            // The record is written before the key signs: no record, no
            // signature.
            self.write(sign_record(request, "ok".into()))
                .map_err(|_| Refusal::Audit)
        })
    }

    fn audit(&self, event: &AgentEvent<'_>) {
        let rec = match event {
            AgentEvent::List { peer, count } => record(AuditEvent::List, peer, count.to_string()),
            AgentEvent::Bind {
                peer,
                host_key,
                forwarded,
                ok,
            } => AuditRecord {
                host_key: host_key.map(crate::hostkey::fingerprint),
                ..record(
                    AuditEvent::Bind,
                    peer,
                    match (ok, forwarded) {
                        (true, false) => "ok".into(),
                        (true, true) => "ok:forwarded".into(),
                        (false, _) => Refusal::Binding.as_str().into(),
                    },
                )
            },
            AgentEvent::Refused { request, why } => sign_record(request, why.as_str().into()),
        };
        // Best effort: the request is refused (or only listed public keys)
        // whether or not this record makes it.
        let _ = self.write(rec);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_keyd_toml_tables() {
        let rule: KeyRule = serde_json::from_value(serde_json::json!({
            "item": "automation-ecdsa-p384",
            "units": ["ansible-pull.service"],
            "uids": ["sv-ansible", 1001],
            "hosts": "pins",
            "max_signs_per_minute": 120
        }))
        .unwrap();
        assert_eq!(rule.hosts, Hosts::Pins);
        assert_eq!(
            rule.uids,
            vec![UserSpec::Name("sv-ansible".into()), UserSpec::Id(1001)]
        );
        assert!(!rule.unbound);
        let only: KeyRule = serde_json::from_value(serde_json::json!({
            "item": "k", "hosts": ["SHA256:abc"]
        }))
        .unwrap();
        assert_eq!(only.hosts, Hosts::Only(vec!["SHA256:abc".into()]));
        for bad in [
            serde_json::json!({"item": "k", "hosts": "any"}),
            serde_json::json!({"item": "k", "hosts": ["MD5:aa"]}),
            serde_json::json!({"item": "k", "typo": true}),
        ] {
            assert!(serde_json::from_value::<KeyRule>(bad).is_err());
        }
    }

    #[test]
    fn resolves_user_names() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nsv-ansible:x:1001:1001::/home/sv-ansible:/bin/sh\n";
        assert_eq!(uid_of(passwd, "sv-ansible"), Some(1001));
        assert_eq!(uid_of(passwd, "root"), Some(0));
        assert_eq!(uid_of(passwd, "sv"), None);
        let rule = KeyRule {
            item: "k".into(),
            units: vec![],
            uids: vec![UserSpec::Name("nobody-here".into())],
            hosts: Hosts::Pins,
            unbound: false,
            max_signs_per_minute: None,
        };
        assert!(
            RulePolicy::with_passwd(vec![rule.clone()], passwd, Arc::new(TracingSink)).is_err()
        );
        assert!(
            RulePolicy::with_passwd(vec![rule.clone(), rule], passwd, Arc::new(TracingSink))
                .is_err(),
            "duplicate rules"
        );
    }

    #[test]
    fn journal_entry_is_length_prefixed() {
        let r = AuditRecord {
            event: AuditEvent::Refuse,
            item: Some("k".into()),
            unit: Some("evil\nPRIORITY=0.service".into()),
            uid: Some(1001),
            exe: None,
            pid: Some(7),
            host_key: None,
            result: "denied:host".into(),
        };
        let bytes = journal_entry("labterm-keyd", &r);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("MESSAGE_ID\n"));
        assert!(text.contains("4af297427a8f4436a4706a8026e08add"));
        // The newline inside the unit name stays inside its value.
        let unit = b"LABTERM_UNIT\n";
        let at = bytes.windows(unit.len()).position(|w| w == unit).unwrap() + unit.len();
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        assert_eq!(&bytes[at + 8..at + 8 + len], b"evil\nPRIORITY=0.service");
        assert!(!text.contains("LABTERM_EXE"));
    }
}
