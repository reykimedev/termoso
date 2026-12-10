//! `/etc/labterm/host.toml`: written by the host's admin from the setup
//! snippet. Nothing here comes from the server or the SSH client.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use labterm_crypto::encoding::unb64_array;
use labterm_crypto::loginlog::{DEFAULT_MAX_CHECKPOINT_AGE, Pin, valid_login_name};
use labterm_crypto::memberlog::LogHead;
use serde::Deserialize;

use crate::Error;

/// Where both tools read their config. A fixed path, never an environment
/// variable: the agent shell runs with variables the SSH client may set.
pub const CONFIG_PATH: &str = "/etc/labterm/host.toml";

/// Default for how old the last good server answer may be before agent
/// users are refused (the design's 24 hours).
pub const DEFAULT_AGENT_ANSWER_AGE: u64 = 24 * 3600;

/// What an agent Unix user may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Only scripts in `checks_dir`, run directly without a shell.
    Checks,
    /// Any command, as this unprivileged user.
    Read,
    /// Only commands with a valid signed ticket, run through sudo.
    Write,
}

/// The `[agent]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// The forced command `labterm-keys` puts on agent users' keys.
    #[serde(default = "d_shell")]
    pub shell: PathBuf,
    /// Agent Unix users and their mode, e.g. `agent = "read"`,
    /// `agent-adm = "write"`.
    pub users: BTreeMap<String, Mode>,
    /// Allowlisted check scripts for `checks` users.
    #[serde(default = "d_checks")]
    pub checks_dir: PathBuf,
    /// Account ids whose tickets `write` users accept. Their identities come
    /// from the signed login log, never from here.
    #[serde(default)]
    pub ticket_signers: Vec<String>,
    /// Account ids of AI agents. Their keys are dropped for every Unix user
    /// that is not in `users`, whatever a grant says.
    #[serde(default)]
    pub accounts: Vec<String>,
    /// Seconds a cached server answer stays good for agent users.
    #[serde(default = "d_agent_age")]
    pub max_answer_age: u64,
    /// Seconds the newest manager checkpoint may be old for agent users and
    /// tickets. Bounds how long a server can hold back a revocation.
    #[serde(default = "d_agent_age")]
    pub max_checkpoint_age: u64,
    /// Where used ticket nonces are kept (writable by the write users).
    #[serde(default = "d_nonce")]
    pub nonce_dir: PathBuf,
    /// `sudo` for write users.
    #[serde(default = "d_sudo")]
    pub sudo: PathBuf,
}

/// The whole file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Labterm server, `https://…`.
    pub server: String,
    /// Vault whose login log this host follows.
    pub vault_id: String,
    /// This host's enrolled id.
    pub host_id: String,
    /// Base64 hash of the log's first entry, from the manager's setup
    /// snippet (the trust anchor; never taken from the server).
    pub genesis: String,
    /// The host token from `labterm-keys enroll`.
    #[serde(default = "d_token")]
    pub token_file: PathBuf,
    /// Cache of the last good answer and the pinned log head.
    #[serde(default = "d_state")]
    pub state_dir: PathBuf,
    /// Local deny file: account ids and `SHA256:` fingerprints, one a line.
    #[serde(default = "d_deny")]
    pub deny_file: PathBuf,
    /// Seconds the newest manager checkpoint may be old.
    #[serde(default = "d_cp_age")]
    pub max_checkpoint_age: u64,
    /// AI agent users, if any.
    #[serde(default)]
    pub agent: Option<AgentConfig>,
}

fn d_shell() -> PathBuf {
    "/usr/local/bin/labterm-agent-shell".into()
}
fn d_checks() -> PathBuf {
    "/usr/local/lib/labterm-checks".into()
}
fn d_agent_age() -> u64 {
    DEFAULT_AGENT_ANSWER_AGE
}
fn d_nonce() -> PathBuf {
    "/var/lib/labterm-agent/nonces".into()
}
fn d_sudo() -> PathBuf {
    "/usr/bin/sudo".into()
}
fn d_token() -> PathBuf {
    "/etc/labterm/host.token".into()
}
fn d_state() -> PathBuf {
    "/var/lib/labterm".into()
}
fn d_deny() -> PathBuf {
    "/etc/labterm/deny".into()
}
fn d_cp_age() -> u64 {
    DEFAULT_MAX_CHECKPOINT_AGE
}

/// An absolute path that can sit inside a quoted `command="…"` option.
fn safe_path(p: &Path) -> bool {
    let Some(s) = p.to_str() else {
        return false;
    };
    p.is_absolute()
        && !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        && !s.split('/').any(|part| part == "..")
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Whether a file or folder may steer root-level decisions: owned by root,
/// not writable by group or others, and not a symlink.
pub fn root_owned(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p)
        .is_ok_and(|m| owned_safely(m.uid(), m.mode(), m.file_type().is_symlink(), 0))
}

/// The rule behind [`root_owned`], for any owner.
pub fn owned_safely(uid: u32, mode: u32, symlink: bool, owner: u32) -> bool {
    !symlink && uid == owner && mode & 0o022 == 0
}

impl Config {
    /// Read and check a config file that must be owned by root and not
    /// writable by anyone else (the file and its folder).
    pub fn load_trusted(path: &Path) -> Result<Self, Error> {
        let dir = path.parent().unwrap_or(Path::new("/"));
        if !root_owned(path) || !root_owned(dir) {
            return Err(Error::Config(format!(
                "{} and its folder must be owned by root and not writable by others",
                path.display()
            )));
        }
        Self::load(path)
    }

    /// Read and check a config file.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Parse and check config text.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let c: Config = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<(), Error> {
        let bad = |m: &str| Err(Error::Config(m.to_owned()));
        let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"];
        if !(self.server.starts_with("https://")
            || local.iter().any(|l| {
                self.server == *l
                    || self.server.starts_with(&format!("{l}:"))
                    || self.server.starts_with(&format!("{l}/"))
            }))
        {
            return bad("server must be an https:// URL");
        }
        if !valid_id(&self.vault_id) || !valid_id(&self.host_id) {
            return bad("vault_id and host_id must be ids");
        }
        self.genesis_hash()?;
        if self.max_checkpoint_age == 0 || self.max_checkpoint_age > DEFAULT_MAX_CHECKPOINT_AGE {
            return bad("max_checkpoint_age must be 1 to 604800 seconds");
        }
        if let Some(a) = &self.agent {
            if !safe_path(&a.shell) || !safe_path(&a.sudo) {
                return bad("agent.shell and agent.sudo must be plain absolute paths");
            }
            if !safe_path(&a.checks_dir) || !safe_path(&a.nonce_dir) {
                return bad("agent.checks_dir and agent.nonce_dir must be plain absolute paths");
            }
            if a.users.is_empty() {
                return bad("agent.users is empty");
            }
            for name in a.users.keys() {
                if !valid_login_name(name) || name == "root" {
                    return bad("agent.users has an invalid Unix user");
                }
            }
            let writes = a.users.values().any(|m| *m == Mode::Write);
            if writes && a.ticket_signers.is_empty() {
                return bad("a write user needs agent.ticket_signers");
            }
            if !a.ticket_signers.iter().all(|s| valid_id(s)) {
                return bad("agent.ticket_signers must be account ids");
            }
            if !a.accounts.iter().all(|s| valid_id(s)) {
                return bad("agent.accounts must be account ids");
            }
            if a.max_answer_age == 0 || a.max_answer_age > DEFAULT_AGENT_ANSWER_AGE {
                return bad("agent.max_answer_age must be 1 to 86400 seconds");
            }
            if a.max_checkpoint_age == 0 || a.max_checkpoint_age > DEFAULT_AGENT_ANSWER_AGE {
                return bad("agent.max_checkpoint_age must be 1 to 86400 seconds");
            }
        }
        Ok(())
    }

    /// The pinned first entry's hash.
    pub fn genesis_hash(&self) -> Result<[u8; 32], Error> {
        unb64_array::<32>(&self.genesis)
            .map_err(|_| Error::Config("genesis must be a base64 SHA-256 hash".into()))
    }

    /// The pin a host starts from before it has seen any answer.
    pub fn initial_pin(&self) -> Result<Pin, Error> {
        let genesis = self.genesis_hash()?;
        Ok(Pin {
            vault_id: self.vault_id.clone(),
            genesis,
            head: LogHead {
                seq: 0,
                hash: genesis,
            },
        })
    }

    /// The agent mode of a Unix user, if it is an agent user.
    pub fn agent_mode(&self, user: &str) -> Option<Mode> {
        self.agent.as_ref()?.users.get(user).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
server = "https://sync.example.com"
vault_id = "vault-1"
host_id = "host-1"
genesis = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#;

    #[test]
    fn minimal_config_has_safe_defaults() {
        let c = Config::parse(BASE).unwrap();
        assert_eq!(c.state_dir, PathBuf::from("/var/lib/labterm"));
        assert!(c.agent.is_none());
        assert_eq!(c.agent_mode("agent"), None);
        assert_eq!(c.initial_pin().unwrap().head.seq, 0);
    }

    #[test]
    fn agent_users_parse_with_modes() {
        let c = Config::parse(&format!(
            "{BASE}\n[agent]\nusers = {{ agent = \"read\", agent-adm = \"write\" }}\nticket_signers = [\"mike\"]\n"
        ))
        .unwrap();
        assert_eq!(c.agent_mode("agent"), Some(Mode::Read));
        assert_eq!(c.agent_mode("agent-adm"), Some(Mode::Write));
        assert_eq!(c.agent_mode("mke"), None);
    }

    #[test]
    fn only_root_owned_unwritable_files_are_trusted() {
        assert!(owned_safely(0, 0o100644, false, 0));
        assert!(owned_safely(0, 0o40755, false, 0));
        assert!(!owned_safely(1000, 0o100644, false, 0));
        assert!(!owned_safely(0, 0o100664, false, 0));
        assert!(!owned_safely(0, 0o100646, false, 0));
        assert!(!owned_safely(0, 0o120777, true, 0));
    }

    #[test]
    fn unsafe_settings_are_refused() {
        let http = BASE.replace("https://sync.example.com", "http://sync.example.com");
        assert!(Config::parse(&http).is_err());
        let local = BASE.replace("https://sync.example.com", "http://localhost:8080");
        assert!(Config::parse(&local).is_ok());
        let sneaky = BASE.replace("https://sync.example.com", "http://localhost.example.com");
        assert!(Config::parse(&sneaky).is_err());
        let no_signers = format!("{BASE}\n[agent]\nusers = {{ agent-adm = \"write\" }}\n");
        assert!(Config::parse(&no_signers).is_err());
        let quote =
            format!("{BASE}\n[agent]\nshell = \"/bin/x\\\" ,y\"\nusers = {{ agent = \"read\" }}\n");
        assert!(Config::parse(&quote).is_err());
        let root = format!("{BASE}\n[agent]\nusers = {{ root = \"read\" }}\n");
        assert!(Config::parse(&root).is_err());
        let unknown = format!("{BASE}\nextra = 1\n");
        assert!(Config::parse(&unknown).is_err());
        let agent_cp = format!(
            "{BASE}\n[agent]\nusers = {{ agent = \"read\" }}\nmax_checkpoint_age = 86401\n"
        );
        assert!(Config::parse(&agent_cp).is_err());
        let long_age = format!("{BASE}\nmax_checkpoint_age = 9999999\n");
        assert!(Config::parse(&long_age).is_err());
    }
}
