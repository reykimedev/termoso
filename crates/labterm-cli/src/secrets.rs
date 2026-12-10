//! Secrets for automation hosts (`docs/KEYD.md`, section 3, step K3).
//!
//! keyd hands the value of a vault `secret` item to:
//!
//! - **a systemd unit** through `LoadCredential=<name>:/run/labterm/keyd/cred.sock`.
//!   systemd connects as root from an abstract socket named
//!   `\0<random>/unit/<unit>/<name>`, and puts what keyd writes into the
//!   unit's private `$CREDENTIALS_DIRECTORY`. keyd trusts only root callers
//!   here, and takes the unit and the secret name from that address.
//! - **`labterm secret get <name>`** through `secret.sock`: one JSON line in,
//!   one JSON line out. The caller is checked by uid or system unit, as for
//!   SSH keys.
//!
//! Both go through [`SecretPolicy`]: deny by default (a secret without a
//! `[[secret]]` rule is never handed out), the deny file, a rate limit per
//! secret, and an audit record written before the value leaves keyd. Values
//! are never logged and are wiped from memory when dropped.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use labterm_core::agent_rules::{AuditEvent, AuditRecord, AuditSink, UserSpec, uid_of};
use labterm_core::agent_server::Peer;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Reads per minute of one secret when its rule sets no limit.
pub const DEFAULT_READS_PER_MINUTE: u32 = 60;
/// Days before `expires_on` from which keyd warns.
pub const EXPIRY_WARNING_DAYS: i64 = 14;
/// Longest secret name.
pub const MAX_NAME_LEN: usize = 128;
/// Longest request line on `secret.sock`.
const MAX_REQUEST: usize = 512;
/// How long a caller may take to ask or to read the answer.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const WINDOW: Duration = Duration::from_secs(60);

/// One `[[secret]]` table of `keyd.toml`: who may have one secret.
///
/// ```toml
/// [[secret]]
/// item = "gitsync-token"          # the secret's name in the vault
/// units = ["gitsync.service"]     # LoadCredential= and `secret get` from that unit
/// uids = []                       # `labterm secret get` callers
/// max_reads_per_minute = 10
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRule {
    /// Name of the vault `secret` item.
    pub item: String,
    /// systemd units (below `/system.slice`) that may have it, through
    /// `LoadCredential=` or `labterm secret get`.
    #[serde(default)]
    pub units: Vec<String>,
    /// Users (name or number) whose `labterm secret get` may have it.
    #[serde(default)]
    pub uids: Vec<UserSpec>,
    /// Reads per minute; [`DEFAULT_READS_PER_MINUTE`] when unset.
    #[serde(default)]
    pub max_reads_per_minute: Option<u32>,
}

/// A secret value keyd holds. `Debug` never shows the value.
#[derive(Clone)]
pub struct SecretValue {
    /// Name.
    pub name: String,
    value: Zeroizing<String>,
    /// Last valid day, when the item has one.
    pub expires_on: Option<time::Date>,
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretValue")
            .field("name", &self.name)
            .field("expires_on", &self.expires_on)
            .finish_non_exhaustive()
    }
}

impl SecretValue {
    /// A value. Takes ownership so no copy stays behind.
    pub fn new(name: impl Into<String>, value: String, expires_on: Option<time::Date>) -> Self {
        Self {
            name: name.into(),
            value: Zeroizing::new(value),
            expires_on,
        }
    }

    /// Something derived from the value, without handing the value out.
    pub fn with_value<T>(&self, f: impl FnOnce(&str) -> T) -> T {
        f(&self.value)
    }

    /// Days until it expires (negative once expired), from `today`.
    pub fn days_left(&self, today: time::Date) -> Option<i64> {
        self.expires_on.map(|d| (d - today).whole_days())
    }
}

/// Parse an item's `expires_on` (`YYYY-MM-DD`).
pub fn parse_date(s: &str) -> Option<time::Date> {
    time::Date::parse(
        s.trim(),
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()
}

/// Whether `name` can be a secret name: 1 to [`MAX_NAME_LEN`] bytes of
/// letters, digits, `.`, `_`, `-` and `@`, as systemd allows for a
/// credential name.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// Unit and credential name from the abstract address systemd binds before
/// it connects for `LoadCredential=`: `<random>/unit/<unit>/<name>`.
pub fn credential_request(abstract_name: &[u8]) -> Option<(String, String)> {
    let s = std::str::from_utf8(abstract_name).ok()?;
    let mut parts = s.split('/');
    let (_random, kind, unit, name) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || kind != "unit" || unit.is_empty() || !valid_name(name) {
        return None;
    }
    Some((unit.to_string(), name.to_string()))
}

/// How a caller asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via<'a> {
    /// systemd's `LoadCredential=` for `unit` (from the peer address).
    Credential {
        /// The unit systemd starts.
        unit: &'a str,
    },
    /// `labterm secret get`.
    Socket,
}

struct Rule {
    item: String,
    units: Vec<String>,
    uids: Vec<u32>,
    limit: u32,
}

/// Who may have which secret, and the values keyd holds.
pub struct SecretPolicy {
    rules: Vec<Rule>,
    sink: Arc<dyn AuditSink>,
    deny_file: PathBuf,
    values: RwLock<HashMap<String, SecretValue>>,
    uses: Mutex<HashMap<String, VecDeque<Instant>>>,
    warned: Mutex<HashSet<String>>,
    events: (AuditEvent, AuditEvent),
}

impl std::fmt::Debug for SecretPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPolicy")
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

impl SecretPolicy {
    /// Build from rules, with user names looked up in `/etc/passwd`.
    pub fn new(
        rules: Vec<SecretRule>,
        deny_file: PathBuf,
        sink: Arc<dyn AuditSink>,
    ) -> Result<Self> {
        let passwd = if rules
            .iter()
            .any(|r| r.uids.iter().any(|u| matches!(u, UserSpec::Name(_))))
        {
            std::fs::read_to_string("/etc/passwd")?
        } else {
            String::new()
        };
        Self::with_passwd(rules, &passwd, deny_file, sink)
    }

    /// Build from rules with user names looked up in `passwd` (the text of
    /// an `/etc/passwd` file).
    pub fn with_passwd(
        rules: Vec<SecretRule>,
        passwd: &str,
        deny_file: PathBuf,
        sink: Arc<dyn AuditSink>,
    ) -> Result<Self> {
        let mut out: Vec<Rule> = Vec::with_capacity(rules.len());
        for r in rules {
            if !valid_name(&r.item) {
                return Err(Error::Config(format!("bad secret name {:?}", r.item)));
            }
            if out.iter().any(|o| o.item == r.item) {
                return Err(Error::Config(format!("two rules for secret {:?}", r.item)));
            }
            let uids = r
                .uids
                .iter()
                .map(|u| match u {
                    UserSpec::Id(id) => Ok(*id),
                    UserSpec::Name(name) => uid_of(passwd, name)
                        .ok_or_else(|| Error::Config(format!("unknown user {name:?}"))),
                })
                .collect::<Result<Vec<_>>>()?;
            out.push(Rule {
                item: r.item,
                units: r.units,
                uids,
                limit: r.max_reads_per_minute.unwrap_or(DEFAULT_READS_PER_MINUTE),
            });
        }
        Ok(Self {
            rules: out,
            sink,
            deny_file,
            values: RwLock::default(),
            uses: Mutex::default(),
            warned: Mutex::default(),
            events: (AuditEvent::Read, AuditEvent::ReadRefused),
        })
    }

    /// Audit handouts as age unwraps (`[[age]]` rules) instead of secret
    /// reads.
    pub fn for_age(mut self) -> Self {
        self.events = (AuditEvent::Unwrap, AuditEvent::UnwrapRefused);
        self
    }

    /// Whether a rule names `name`.
    pub fn has_rule(&self, name: &str) -> bool {
        self.rules.iter().any(|r| r.item == name)
    }

    /// Names with a rule.
    pub fn rule_names(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.item.as_str())
    }

    /// Replace the values keyd holds. Values without a rule are dropped.
    pub fn set_values(&self, values: Vec<SecretValue>) {
        let map = values
            .into_iter()
            .filter(|v| self.has_rule(&v.name))
            .map(|v| (v.name.clone(), v))
            .collect();
        *self.values.write().unwrap_or_else(|e| e.into_inner()) = map;
    }

    /// Name and expiry of every value held, sorted by name.
    pub fn held(&self) -> Vec<(String, Option<time::Date>)> {
        let values = self.values.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<_> = values
            .values()
            .map(|v| (v.name.clone(), v.expires_on))
            .collect();
        out.sort();
        out
    }

    /// Log a warning once per run for each secret that expires within
    /// [`EXPIRY_WARNING_DAYS`] of `today`.
    pub fn warn_expiring(&self, today: time::Date) {
        let values = self.values.read().unwrap_or_else(|e| e.into_inner());
        let mut warned = self.warned.lock().unwrap_or_else(|e| e.into_inner());
        for v in values.values() {
            if let Some(days) = v.days_left(today)
                && days <= EXPIRY_WARNING_DAYS
                && warned.insert(v.name.clone())
            {
                tracing::warn!(secret = %v.name, days_left = days, "keyd secret expires soon");
            }
        }
    }

    fn denied(&self) -> bool {
        !matches!(self.deny_file.try_exists(), Ok(false))
    }

    /// The value of `name` for this caller, or why not. The audit record is
    /// written before the value is returned; if it can't be, the read is
    /// refused.
    pub fn read(
        &self,
        peer: &Peer,
        via: Via<'_>,
        name: &str,
    ) -> std::result::Result<Zeroizing<String>, String> {
        let unit = match via {
            Via::Credential { unit } => Some(unit.to_string()),
            Via::Socket => peer.unit.clone(),
        };
        let audit = |event: AuditEvent, result: String| AuditRecord {
            event,
            item: Some(name.to_string()),
            unit: unit.clone(),
            uid: peer.uid,
            exe: peer.process.clone(),
            pid: peer.pid,
            host_key: None,
            result,
        };
        let refuse = |reason: &str| {
            let _ = self
                .sink
                .record(&audit(self.events.1, format!("denied:{reason}")));
            Err(format!("refused: {reason}"))
        };
        if self.denied() {
            return refuse("deny-file");
        }
        let Some(rule) = self.rules.iter().find(|r| r.item == name) else {
            return refuse("no-rule");
        };
        let allowed = match via {
            // Only systemd (root) binds the address the unit comes from.
            Via::Credential { unit } => peer.uid == Some(0) && rule.units.iter().any(|u| u == unit),
            Via::Socket => {
                peer.unit
                    .as_ref()
                    .is_some_and(|u| rule.units.iter().any(|r| r == u))
                    || peer.uid.is_some_and(|u| rule.uids.contains(&u))
            }
        };
        if !allowed {
            return refuse("caller");
        }
        let values = self.values.read().unwrap_or_else(|e| e.into_inner());
        let Some(value) = values.get(name) else {
            return refuse("not-in-vault");
        };
        {
            let mut uses = self.uses.lock().unwrap_or_else(|e| e.into_inner());
            let q = uses.entry(name.to_string()).or_default();
            let now = Instant::now();
            while q.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
                q.pop_front();
            }
            if q.len() >= rule.limit as usize {
                drop(uses);
                return refuse("rate-limit");
            }
            q.push_back(now);
        }
        if let Err(e) = self.sink.record(&audit(self.events.0, "ok".into())) {
            tracing::warn!(error = %e, "audit failed; refusing the read");
            return Err("refused: audit failed".into());
        }
        Ok(value.value.clone())
    }
}

/// A request on `secret.sock`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetRequest {
    /// Secret name.
    pub name: String,
}

/// The answer on `secret.sock`: a value or an error.
#[derive(Serialize, Deserialize)]
pub struct GetResponse {
    /// The value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Why there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The two secret sockets. Dropping it stops them and removes the files.
#[derive(Debug)]
pub struct SecretServer {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    paths: Vec<PathBuf>,
}

impl Drop for SecretServer {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Bind a Unix socket at `path` with `mode`, replacing a stale socket but
/// never another kind of file.
#[cfg(unix)]
pub(crate) fn bind_socket(path: &Path, mode: u32) -> Result<tokio::net::UnixListener> {
    bind(path, mode)
}

#[cfg(unix)]
fn bind(path: &Path, mode: u32) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(Error::Config(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        Err(_) => {}
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Bound under a temporary name and moved into place once its mode is
    // set, so nobody can connect while it still has the umask's mode.
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let listener = tokio::net::UnixListener::bind(&tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(listener)
}

impl SecretServer {
    /// Listen on `cred_path` (mode 0600: only root, which is systemd) and
    /// `get_path` (`get_mode`, shared with the callers' group).
    #[cfg(unix)]
    pub fn bind(
        cred_path: &Path,
        get_path: &Path,
        get_mode: u32,
        policy: Arc<SecretPolicy>,
    ) -> Result<Self> {
        if get_mode & 0o007 != 0 {
            return Err(Error::Config(
                "secret socket must not be open to other users".into(),
            ));
        }
        let cred = bind(cred_path, 0o600)?;
        let get = bind(get_path, get_mode)?;
        let p = policy.clone();
        let cred_task = tokio::spawn(async move {
            loop {
                match cred.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(serve_credential(stream, p.clone()));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "credential socket accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        let get_task = tokio::spawn(async move {
            loop {
                match get.accept().await {
                    Ok((stream, _)) => {
                        tokio::spawn(serve_get(stream, policy.clone()));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "secret socket accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(Self {
            tasks: vec![cred_task, get_task],
            paths: vec![cred_path.to_path_buf(), get_path.to_path_buf()],
        })
    }
}

#[cfg(unix)]
async fn serve_credential(mut stream: tokio::net::UnixStream, policy: Arc<SecretPolicy>) {
    use tokio::io::AsyncWriteExt;
    let peer = labterm_core::agent_server::unix_peer(&stream);
    let request = stream
        .peer_addr()
        .ok()
        .and_then(|a| a.as_abstract_name().and_then(credential_request));
    let Some((unit, name)) = request else {
        tracing::warn!(uid = ?peer.uid, "credential request without a systemd address; closing");
        return;
    };
    // Refused: close without data, so systemd fails the unit's start.
    if let Ok(value) = policy.read(&peer, Via::Credential { unit: &unit }, &name) {
        let _ = tokio::time::timeout(IO_TIMEOUT, async {
            stream.write_all(value.as_bytes()).await?;
            stream.shutdown().await
        })
        .await;
    }
}

#[cfg(unix)]
async fn serve_get(stream: tokio::net::UnixStream, policy: Arc<SecretPolicy>) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let peer = labterm_core::agent_server::unix_peer(&stream);
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read.take(MAX_REQUEST as u64));
    let got = tokio::time::timeout(IO_TIMEOUT, reader.read_line(&mut line)).await;
    let response = match (got, serde_json::from_str::<GetRequest>(line.trim_end())) {
        (Ok(Ok(_)), Ok(req)) if valid_name(&req.name) => {
            match policy.read(&peer, Via::Socket, &req.name) {
                Ok(value) => GetResponse {
                    value: Some(value.to_string()),
                    error: None,
                },
                Err(e) => GetResponse {
                    value: None,
                    error: Some(e),
                },
            }
        }
        _ => GetResponse {
            value: None,
            error: Some("bad request".into()),
        },
    };
    let mut out = Zeroizing::new(serde_json::to_vec(&response).unwrap_or_default());
    if let Some(v) = response.value {
        drop(Zeroizing::new(v));
    }
    out.push(b'\n');
    let _ = tokio::time::timeout(IO_TIMEOUT, async {
        write.write_all(&out).await?;
        write.shutdown().await
    })
    .await;
}

/// `labterm secret get`: ask keyd on `socket` for `name`.
#[cfg(unix)]
pub async fn get(socket: &Path, name: &str) -> Result<Zeroizing<String>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if !valid_name(name) {
        return Err(Error::Secret(format!("bad secret name {name:?}")));
    }
    let io = async {
        let mut stream = tokio::net::UnixStream::connect(socket).await?;
        let mut req =
            serde_json::to_vec(&GetRequest { name: name.into() }).map_err(std::io::Error::other)?;
        req.push(b'\n');
        stream.write_all(&req).await?;
        let mut buf = Zeroizing::new(Vec::new());
        stream.read_to_end(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(IO_TIMEOUT, io)
        .await
        .map_err(|_| Error::Secret("keyd did not answer".into()))?
        .map_err(|e| Error::Secret(format!("cannot reach keyd at {}: {e}", socket.display())))?;
    let resp: GetResponse = serde_json::from_slice(&buf)
        .map_err(|_| Error::Secret("malformed answer from keyd".into()))?;
    match (resp.value, resp.error) {
        (Some(v), _) => Ok(Zeroizing::new(v)),
        (None, Some(e)) => Err(Error::Secret(e)),
        (None, None) => Err(Error::Secret("empty answer from keyd".into())),
    }
}

#[cfg(test)]
mod tests {
    use labterm_core::agent_rules::TracingSink;

    use super::*;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<AuditRecord>>);
    impl AuditSink for Recorder {
        fn record(&self, r: &AuditRecord) -> labterm_core::error::Result<()> {
            self.0.lock().unwrap().push(r.clone());
            Ok(())
        }
    }

    struct Broken;
    impl AuditSink for Broken {
        fn record(&self, _: &AuditRecord) -> labterm_core::error::Result<()> {
            Err(labterm_core::error::CoreError::Invalid(
                "journal gone".into(),
            ))
        }
    }

    fn rule(item: &str) -> SecretRule {
        SecretRule {
            item: item.into(),
            units: vec!["gitsync.service".into()],
            uids: vec![UserSpec::Id(1001)],
            max_reads_per_minute: Some(2),
        }
    }

    fn peer(uid: u32, unit: Option<&str>) -> Peer {
        Peer {
            pid: Some(42),
            process: Some("x".into()),
            uid: Some(uid),
            unit: unit.map(String::from),
        }
    }

    fn policy(dir: &Path, sink: Arc<dyn AuditSink>) -> SecretPolicy {
        let p = SecretPolicy::with_passwd(vec![rule("gitsync-token")], "", dir.join("deny"), sink)
            .unwrap();
        p.set_values(vec![
            SecretValue::new("gitsync-token", "s3cret".into(), None),
            SecretValue::new("other", "nope".into(), None),
        ]);
        p
    }

    #[test]
    fn parses_systemd_credential_addresses() {
        assert_eq!(
            credential_request(b"6e0b9c3a1f2d4e5a/unit/gitsync.service/gitsync-token"),
            Some(("gitsync.service".into(), "gitsync-token".into()))
        );
        assert_eq!(credential_request(b"x/unit/gitsync.service/a/b"), None);
        assert_eq!(credential_request(b"x/user/gitsync.service/a"), None);
        assert_eq!(credential_request(b"x/unit//a"), None);
        assert_eq!(credential_request(b"x/unit/a.service/bad name"), None);
        assert_eq!(credential_request(b"\xff/unit/a/b"), None);
        assert!(!valid_name("") && !valid_name("../x") && valid_name("a.b_c-d@e"));
    }

    #[test]
    fn hands_out_only_what_a_rule_allows() {
        let dir = tempfile::tempdir().unwrap();
        let rec = Arc::new(Recorder::default());
        let p = policy(dir.path(), rec.clone());
        assert_eq!(p.held().len(), 1, "values without a rule are dropped");

        // systemd for the right unit, and the rule's uid on the socket.
        let cred = Via::Credential {
            unit: "gitsync.service",
        };
        assert_eq!(
            p.read(&peer(0, None), cred, "gitsync-token")
                .unwrap()
                .as_str(),
            "s3cret"
        );
        assert!(
            p.read(&peer(1001, None), Via::Socket, "gitsync-token")
                .is_ok()
        );
        // Rate limit: two per minute.
        assert_eq!(
            p.read(&peer(1001, None), Via::Socket, "gitsync-token")
                .unwrap_err(),
            "refused: rate-limit"
        );

        let p = policy(dir.path(), rec.clone());
        // Not root on the credential socket, wrong unit, other users, no rule.
        assert!(p.read(&peer(1001, None), cred, "gitsync-token").is_err());
        let wrong = Via::Credential {
            unit: "evil.service",
        };
        assert!(p.read(&peer(0, None), wrong, "gitsync-token").is_err());
        assert!(
            p.read(
                &peer(1002, Some("evil.service")),
                Via::Socket,
                "gitsync-token"
            )
            .is_err()
        );
        assert!(
            p.read(&peer(0, None), Via::Socket, "gitsync-token")
                .is_err(),
            "root needs a rule too"
        );
        assert!(p.read(&peer(1001, None), Via::Socket, "other").is_err());
        // The unit's own processes may use the socket.
        assert!(
            p.read(
                &peer(1002, Some("gitsync.service")),
                Via::Socket,
                "gitsync-token"
            )
            .is_ok()
        );

        // Deny file: nothing, at once.
        std::fs::write(dir.path().join("deny"), "").unwrap();
        assert_eq!(
            p.read(&peer(0, None), cred, "gitsync-token").unwrap_err(),
            "refused: deny-file"
        );

        let log = rec.0.lock().unwrap();
        assert!(
            log.iter().any(
                |r| r.event == AuditEvent::Read && r.unit.as_deref() == Some("gitsync.service")
            )
        );
        assert!(
            log.iter()
                .any(|r| r.event == AuditEvent::ReadRefused && r.result == "denied:caller")
        );
        assert!(log.iter().all(|r| !r.result.contains("s3cret")));
    }

    #[test]
    fn audit_failure_refuses_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = policy(dir.path(), Arc::new(Broken));
        assert!(
            p.read(&peer(1001, None), Via::Socket, "gitsync-token")
                .is_err()
        );
    }

    #[test]
    fn rules_are_checked() {
        let d = PathBuf::from("/nonexistent");
        let sink: Arc<dyn AuditSink> = Arc::new(TracingSink);
        assert!(
            SecretPolicy::with_passwd(vec![rule("a"), rule("a")], "", d.clone(), sink.clone())
                .is_err()
        );
        assert!(SecretPolicy::with_passwd(vec![rule("a b")], "", d.clone(), sink.clone()).is_err());
        let mut r = rule("a");
        r.uids = vec![UserSpec::Name("sv-sync".into())];
        assert!(SecretPolicy::with_passwd(vec![r.clone()], "", d.clone(), sink.clone()).is_err());
        assert!(
            SecretPolicy::with_passwd(vec![r], "sv-sync:x:1005:1005::/:/bin/sh\n", d, sink).is_ok()
        );
    }

    #[test]
    fn expiry_and_debug() {
        let v = SecretValue::new("t", "s3cret".into(), parse_date("2026-12-20"));
        assert_eq!(v.days_left(parse_date("2026-12-10").unwrap()), Some(10));
        assert!(!format!("{v:?}").contains("s3cret"));
        assert_eq!(parse_date("20.12.2026"), None);
    }

    #[tokio::test]
    async fn secret_get_over_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let p = SecretPolicy::with_passwd(
            vec![SecretRule {
                item: "tok".into(),
                units: vec![],
                uids: vec![UserSpec::Id(unsafe_uid())],
                max_reads_per_minute: None,
            }],
            "",
            dir.path().join("deny"),
            Arc::new(TracingSink),
        )
        .unwrap();
        p.set_values(vec![SecretValue::new("tok", "line1\nline2".into(), None)]);
        let cred = dir.path().join("cred.sock");
        let sock = dir.path().join("secret.sock");
        let server = SecretServer::bind(&cred, &sock, 0o660, Arc::new(p)).unwrap();
        assert_eq!(get(&sock, "tok").await.unwrap().as_str(), "line1\nline2");
        assert_eq!(
            get(&sock, "nope").await.unwrap_err().to_string(),
            "secret: refused: no-rule"
        );
        assert!(get(&sock, "../x").await.is_err());

        // The credential socket wants a systemd address: a plain connect gets nothing.
        use tokio::io::AsyncReadExt;
        let mut s = tokio::net::UnixStream::connect(&cred).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty());

        drop(server);
        assert!(!sock.exists() && !cred.exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn credential_socket_answers_a_systemd_style_root_caller() {
        // Bind an abstract address the way systemd does, then connect.
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let me = unsafe_uid();
        let p = SecretPolicy::with_passwd(
            vec![rule("gitsync-token")],
            "",
            dir.path().join("deny"),
            Arc::new(TracingSink),
        )
        .unwrap();
        p.set_values(vec![SecretValue::new(
            "gitsync-token",
            "s3cret".into(),
            None,
        )]);
        let cred = dir.path().join("cred.sock");
        let _server =
            SecretServer::bind(&cred, &dir.path().join("s.sock"), 0o660, Arc::new(p)).unwrap();
        let path = cred.clone();
        let got = tokio::task::spawn_blocking(move || {
            let name = format!(
                "{:016x}/unit/gitsync.service/gitsync-token",
                rand::random::<u64>()
            );
            let mut s = connect_from(name.as_bytes(), &path);
            let mut buf = String::new();
            s.read_to_string(&mut buf).unwrap();
            buf
        })
        .await
        .unwrap();
        if me == 0 {
            assert_eq!(got, "s3cret");
        } else {
            assert!(got.is_empty(), "only root (systemd) gets credentials");
        }
    }

    /// A Unix stream socket bound to the abstract `addr` and connected to
    /// `path`, as systemd makes for `LoadCredential=`. std can't bind a client
    /// socket, so this uses libc.
    #[cfg(target_os = "linux")]
    fn connect_from(addr: &[u8], path: &Path) -> std::os::unix::net::UnixStream {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;
        fn sockaddr(bytes: &[u8], abstract_name: bool) -> (libc::sockaddr_un, libc::socklen_t) {
            let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let off = usize::from(abstract_name);
            for (i, b) in bytes.iter().enumerate() {
                sa.sun_path[off + i] = *b as libc::c_char;
            }
            let len = std::mem::size_of::<libc::sa_family_t>()
                + off
                + bytes.len()
                + usize::from(!abstract_name);
            (sa, len as libc::socklen_t)
        }
        unsafe {
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            assert!(fd >= 0);
            let (local, llen) = sockaddr(addr, true);
            assert_eq!(libc::bind(fd, (&raw const local).cast(), llen), 0);
            let (remote, rlen) = sockaddr(path.as_os_str().as_bytes(), false);
            assert_eq!(libc::connect(fd, (&raw const remote).cast(), rlen), 0);
            std::os::unix::net::UnixStream::from_raw_fd(fd)
        }
    }

    fn unsafe_uid() -> u32 {
        unsafe { libc::getuid() }
    }
}
