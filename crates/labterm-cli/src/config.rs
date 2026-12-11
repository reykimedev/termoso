//! `/etc/labterm/keyd.toml`: written by the host's admin. It only narrows
//! what the vault allows; nothing in it comes from the server.
//!
//! ```toml
//! [keyd]
//! runtime_dir = "/run/labterm/keyd"   # agent.sock and status.json
//! socket_mode = 0o660                 # callers share the labterm-keyd group
//!
//! [[key]]
//! item = "automation-ecdsa-p384"
//! units = ["ansible-pull.service"]
//! uids = ["sv-ansible"]
//! hosts = "pins"
//! max_signs_per_minute = 120
//!
//! [[secret]]
//! item = "gitsync-token"
//! units = ["gitsync.service"]
//!
//! [[age]]
//! item = "sops-age"
//! uids = ["sv-ansible"]
//! ```

use std::path::{Path, PathBuf};

use labterm_core::agent_rules::KeyRule;

use crate::secrets::SecretRule;
use serde::Deserialize;

use crate::error::{Error, Result};

/// Where keyd reads its config unless `--config` says otherwise.
pub const CONFIG_PATH: &str = "/etc/labterm/keyd.toml";

/// The `[keyd]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeydSection {
    /// Directory for `agent.sock` and `status.json`. systemd's
    /// `RuntimeDirectory=labterm/keyd` makes it.
    #[serde(default = "d_runtime")]
    pub runtime_dir: PathBuf,
    /// File mode of the agent socket. Never open to other users.
    #[serde(default = "d_mode")]
    pub socket_mode: u32,
    /// Directory for the enrolment and vault mirror (tmpfiles.d makes it,
    /// owned by keyd; not `StateDirectory=`, which would chown the sealed files).
    #[serde(default = "d_state")]
    pub state_dir: PathBuf,
    /// While this file exists keyd serves no keys (the local kill switch).
    #[serde(default = "d_deny")]
    pub deny_file: PathBuf,
    /// Seconds between refreshes of keys, pins and the deny file.
    #[serde(default = "d_refresh")]
    pub refresh_seconds: u64,
}

impl Default for KeydSection {
    fn default() -> Self {
        Self {
            runtime_dir: d_runtime(),
            socket_mode: d_mode(),
            state_dir: d_state(),
            deny_file: d_deny(),
            refresh_seconds: d_refresh(),
        }
    }
}

fn d_runtime() -> PathBuf {
    "/run/labterm/keyd".into()
}
fn d_mode() -> u32 {
    0o660
}
fn d_state() -> PathBuf {
    "/var/lib/labterm/keyd".into()
}
fn d_deny() -> PathBuf {
    "/etc/labterm/keyd.deny".into()
}
fn d_refresh() -> u64 {
    60
}

/// The whole file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Daemon settings.
    #[serde(default)]
    pub keyd: KeydSection,
    /// One table per vault key keyd may serve. A key without one is never
    /// offered.
    #[serde(default)]
    pub key: Vec<KeyRule>,
    /// One table per vault secret keyd may hand out. A secret without one
    /// is never handed out.
    #[serde(default)]
    pub secret: Vec<SecretRule>,
    /// One table per age identity (a `secret` item holding
    /// `AGE-SECRET-KEY-...`) keyd may unwrap with. The identity itself is
    /// never handed out, so an item can't also have a `[[secret]]` rule.
    #[serde(default)]
    pub age: Vec<SecretRule>,
}

impl Config {
    /// Path of the agent socket.
    pub fn agent_socket(&self) -> PathBuf {
        self.keyd.runtime_dir.join("agent.sock")
    }

    /// Path of the socket systemd's `LoadCredential=` reads secrets from.
    pub fn credential_socket(&self) -> PathBuf {
        self.keyd.runtime_dir.join("cred.sock")
    }

    /// Path of the socket `age-plugin-labterm` asks.
    pub fn age_socket(&self) -> PathBuf {
        self.keyd.runtime_dir.join("age.sock")
    }

    /// Path of the socket `labterm secret get` asks.
    pub fn secret_socket(&self) -> PathBuf {
        self.keyd.runtime_dir.join("secret.sock")
    }

    /// Path of the status file.
    pub fn status_file(&self) -> PathBuf {
        self.keyd.runtime_dir.join("status.json")
    }
}

/// Parse a config file's text.
pub fn parse(text: &str) -> Result<Config> {
    let cfg: Config = toml::from_str(text).map_err(|e| Error::Config(e.to_string()))?;
    if cfg.keyd.socket_mode & !0o777 != 0 || cfg.keyd.socket_mode & 0o007 != 0 {
        return Err(Error::Config(format!(
            "socket_mode {:o} must not give other users access",
            cfg.keyd.socket_mode
        )));
    }
    if cfg.keyd.refresh_seconds == 0 {
        return Err(Error::Config("refresh_seconds must be at least 1".into()));
    }
    if let Some(r) = cfg
        .age
        .iter()
        .find(|a| cfg.secret.iter().any(|s| s.item == a.item))
    {
        return Err(Error::Config(format!(
            "{:?} has both a [[secret]] and an [[age]] rule: an age identity is never handed out",
            r.item
        )));
    }
    Ok(cfg)
}

/// Read and parse `path`. With `require_root`, the file must belong to root
/// and be writable by nobody else: the policy is only as strong as whoever
/// can edit it.
pub fn load(path: &Path, require_root: bool) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("cannot read {}: {e}", path.display())))?;
    if require_root {
        check_owner(path)?;
    }
    parse(&text)
}

#[cfg(unix)]
fn check_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(Error::Config(format!(
            "{} must be owned by root and not writable by group or others",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::agent_rules::{Hosts, UserSpec};

    #[test]
    fn parses_the_design_example() {
        let cfg = parse(
            r#"
            [keyd]
            socket_mode = 0o660

            [[key]]
            item = "automation-ecdsa-p384"
            units = ["ansible-pull.service", "labdex-runner.service"]
            uids = ["sv-ansible"]
            hosts = "pins"
            unbound = false
            max_signs_per_minute = 120

            [[secret]]
            item = "gitsync-token"
            units = ["gitsync.service"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.secret.len(), 1);
        assert_eq!(cfg.secret[0].units, vec!["gitsync.service".to_string()]);
        assert_eq!(
            cfg.credential_socket(),
            PathBuf::from("/run/labterm/keyd/cred.sock")
        );
        assert_eq!(cfg.keyd.runtime_dir, PathBuf::from("/run/labterm/keyd"));
        assert_eq!(cfg.key.len(), 1);
        assert_eq!(cfg.key[0].hosts, Hosts::Pins);
        assert_eq!(cfg.key[0].uids, vec![UserSpec::Name("sv-ansible".into())]);
        assert_eq!(cfg.key[0].max_signs_per_minute, Some(120));
        assert_eq!(
            cfg.agent_socket(),
            PathBuf::from("/run/labterm/keyd/agent.sock")
        );
    }

    #[test]
    fn refuses_unsafe_or_unknown_settings() {
        assert!(parse("[keyd]\nsocket_mode = 0o666\n").is_err());
        assert!(parse("[keyd]\nsocket_mode = 0o4660\n").is_err());
        assert!(parse("[keyd]\nrefresh_seconds = 0\n").is_err());
        assert!(parse("[keyd]\nlisten = \"0.0.0.0:22\"\n").is_err());
        assert!(parse("[[key]]\nitem = \"k\"\nhosts = \"any\"\n").is_err());
        assert!(parse("[[secret]]\nitem = \"s\"\nhosts = \"pins\"\n").is_err());
        assert!(parse("").unwrap().key.is_empty());
        let both = "[[secret]]\nitem = \"a\"\n[[age]]\nitem = \"a\"\n";
        assert!(parse(both).is_err());
        let age = parse("[[age]]\nitem = \"sops-age\"\nuids = [1000]\n").unwrap();
        assert_eq!(age.age[0].item, "sops-age");
        assert_eq!(
            age.age_socket(),
            PathBuf::from("/run/labterm/keyd/age.sock")
        );
    }

    /// The example the package ships parses as it is, and with every
    /// rule switched on.
    #[test]
    fn packaged_example_parses() {
        let text = include_str!("../dist/keyd.toml.example");
        let cfg = parse(text).unwrap();
        assert_eq!(cfg.keyd, KeydSection::default());
        assert!(cfg.key.is_empty() && cfg.secret.is_empty() && cfg.age.is_empty());

        let on: String = text
            .lines()
            .map(|l| match l.strip_prefix('#') {
                Some(rest) if rest.starts_with("[[") || rest.contains(" = ") => rest,
                _ => l,
            })
            .flat_map(|l| [l, "\n"])
            .collect();
        let cfg = parse(&on).unwrap();
        assert_eq!(cfg.keyd, KeydSection::default());
        assert_eq!((cfg.key.len(), cfg.secret.len(), cfg.age.len()), (1, 1, 1));
    }

    #[cfg(unix)]
    #[test]
    fn load_checks_the_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyd.toml");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load(&path, false).is_ok());
        let root = std::fs::metadata(&path).unwrap().uid() == 0;
        assert_eq!(load(&path, true).is_ok(), root);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load(&path, true).is_err(), "group-writable");
    }
}
