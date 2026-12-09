//! What `labterm-keys` decides for one login: verify the server's answer
//! (or the cached one) against the pinned log, and write the
//! `authorized_keys` lines, with the agent shell forced on agent users.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use labterm_crypto::loginlog::{
    Answer, Checkpoint, Deny, KeyList, LoginEntry, LoginState, Pin, UnixUser, authorized_keys,
};
use labterm_proto::login::HostKeysResponse;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::config::{AgentConfig, Config};

/// The last good answer and the newest head this host has verified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cache {
    /// Pinned log head; a later answer must contain it unchanged.
    pub pin: Pin,
    /// The answer, as the server sent it.
    pub answer: HostKeysResponse,
    /// When it was fetched (Unix seconds).
    pub fetched_at: u64,
    /// Newest key list version seen per account.
    #[serde(default)]
    pub seen_versions: BTreeMap<String, u64>,
}

impl Cache {
    /// `<state_dir>/cache.json`.
    pub fn path(cfg: &Config) -> PathBuf {
        cfg.state_dir.join("cache.json")
    }

    /// Read the cache, if there is a readable one.
    pub fn load(path: &Path) -> Option<Self> {
        let text = std::fs::read(path).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// Write the cache atomically, readable by the owner and its group (the
    /// agent shell reads it to find ticket signers).
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = path
            .parent()
            .ok_or_else(|| Error::Io("no state dir".into()))?;
        let tmp = dir.join(format!(".cache.{}.tmp", std::process::id()));
        let json = serde_json::to_vec(self).map_err(|e| Error::Io(e.to_string()))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&tmp)
            .map_err(|e| Error::Io(format!("{}: {e}", tmp.display())))?;
        let written = f.write_all(&json).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io(e.to_string()));
        }
        Ok(())
    }
}

/// A verified answer.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The log state.
    pub state: LoginState,
    /// The answer's key lists, by account id.
    pub key_lists: BTreeMap<String, KeyList>,
    /// Live keys.
    pub live: BTreeSet<String>,
    /// Updated newest versions (only lists that verify count).
    pub seen_versions: BTreeMap<String, u64>,
    /// Time of the newest valid manager checkpoint (Unix seconds).
    pub checkpoint_at: u64,
}

/// Whether an answer is still good enough for agent users: fetched within
/// `max_answer_age` and with a manager checkpoint within
/// `max_checkpoint_age`. The second bound limits how long a server (or a
/// blocked network) can hold back an agent's revocation.
pub fn agent_fresh(a: &AgentConfig, v: &Verified, answered_at: u64, now: u64) -> bool {
    answered_at.saturating_add(a.max_answer_age) >= now
        && v.checkpoint_at.saturating_add(a.max_checkpoint_age) >= now
}

/// Check an answer against `pin`: replay the log, require a recent manager
/// checkpoint, and keep the key lists it carries.
pub fn verify(
    cfg: &Config,
    pin: &Pin,
    answer: &HostKeysResponse,
    seen: &BTreeMap<String, u64>,
    now: u64,
) -> Result<Verified, Error> {
    let entries: Vec<LoginEntry> = answer
        .entries
        .iter()
        .map(|v| serde_json::from_value(v.clone()))
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Answer("malformed log entry".into()))?;
    let state = LoginState::replay(pin, &entries).map_err(|e| Error::Answer(e.to_string()))?;
    // A checkpoint that doesn't parse is skipped, like one that doesn't verify.
    let checkpoints: Vec<Checkpoint> = answer
        .checkpoints
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    let checkpoint_at = state
        .freshness(&checkpoints, now, cfg.max_checkpoint_age)
        .map_err(|e| Error::Answer(e.to_string()))?;

    let mut key_lists = BTreeMap::new();
    let mut seen_versions = seen.clone();
    for v in &answer.key_lists {
        let Ok(list) = serde_json::from_value::<KeyList>(v.clone()) else {
            continue;
        };
        let Some(m) = state.member(&list.user_id) else {
            continue;
        };
        if list.verify(&list.user_id, &m.identity, now).is_ok() {
            let e = seen_versions.entry(list.user_id.clone()).or_insert(0);
            *e = (*e).max(list.version);
        }
        key_lists.insert(list.user_id.clone(), list);
    }
    Ok(Verified {
        state,
        key_lists,
        live: answer.live.iter().cloned().collect(),
        seen_versions,
        checkpoint_at,
    })
}

/// The lines for `user`. `answered_at` is when the answer was fetched;
/// agent users get nothing once it is older than their limit.
///
/// `agent_group` says whether the Unix user is in the local
/// [`AGENT_GROUP`](crate::passwd::AGENT_GROUP). A user in that group but
/// without a mode in `agent.users` gets no lines at all: dropping a user from
/// the config (or the whole `[agent]` table) must never turn an agent login,
/// which may have sudo, into an unrestricted one.
#[allow(clippy::too_many_arguments)]
pub fn lines_for(
    cfg: &Config,
    v: &Verified,
    seen_before: &BTreeMap<String, u64>,
    user: UnixUser<'_>,
    agent_group: bool,
    deny: &Deny,
    answered_at: u64,
    now: u64,
) -> Vec<String> {
    let agent = cfg
        .agent
        .as_ref()
        .filter(|a| a.users.contains_key(user.name));
    if agent_group && agent.is_none() {
        return Vec::new();
    }
    if let Some(a) = agent
        && !agent_fresh(a, v, answered_at, now)
    {
        return Vec::new();
    }
    // An agent user is never someone's own or admin login.
    let user = if agent.is_some() {
        UnixUser {
            name: user.name,
            personal_ok: false,
        }
    } else {
        user
    };
    let mut key_lists = v.key_lists.clone();
    // Agent accounts only ever get agent users, whatever a grant says.
    if agent.is_none()
        && let Some(a) = &cfg.agent
    {
        key_lists.retain(|id, _| !a.accounts.contains(id));
    }
    let answer = Answer {
        key_lists,
        live: v.live.clone(),
        seen_versions: seen_before.clone(),
    };
    let lines = authorized_keys(&v.state, &cfg.host_id, user, &answer, deny, now);
    match agent {
        None => lines,
        Some(a) => {
            let shell = a.shell.to_string_lossy();
            lines.iter().map(|l| force_command(l, &shell)).collect()
        }
    }
}

/// Put `restrict` and the forced command in front of a line's own options.
/// `restrict` turns off forwarding, PTYs and `~/.ssh/rc`.
fn force_command(line: &str, shell: &str) -> String {
    let forced = format!("restrict,command=\"{shell}\"");
    let has_options = !["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|p| line.starts_with(p));
    if has_options {
        format!("{forced},{line}")
    } else {
        format!("{forced} {line}")
    }
}

/// Parse the local deny file: `SHA256:` fingerprints and account ids, one a
/// line, `#` comments.
pub fn parse_deny(text: &str) -> Deny {
    let mut d = Deny::default();
    for line in text.lines() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with("SHA256:") {
            d.fingerprints.insert(l.to_owned());
        } else {
            d.users.insert(l.to_owned());
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_command_goes_first() {
        assert_eq!(
            force_command("ssh-ed25519 AAAA labterm:bob", "/usr/local/bin/s"),
            "restrict,command=\"/usr/local/bin/s\" ssh-ed25519 AAAA labterm:bob"
        );
        assert_eq!(
            force_command(
                "expiry-time=\"20270101000000Z\" ssh-ed25519 AAAA labterm:bob",
                "/usr/local/bin/s"
            ),
            "restrict,command=\"/usr/local/bin/s\",expiry-time=\"20270101000000Z\" ssh-ed25519 AAAA labterm:bob"
        );
    }

    #[test]
    fn deny_file_parses() {
        let d = parse_deny("# lost laptop\nSHA256:abc\nbob # left\n\n");
        assert!(d.fingerprints.contains("SHA256:abc"));
        assert!(d.users.contains("bob"));
        assert_eq!(d.users.len(), 1);
    }
}
