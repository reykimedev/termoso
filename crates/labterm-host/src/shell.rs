//! `labterm-agent-shell`: the forced command on agent users' keys. It
//! decides from the user's mode what the session's command may do:
//!
//! * `checks`: run one allowlisted script from `checks_dir`, no shell;
//! * `read`: run the command with `/bin/sh` as this unprivileged user;
//! * `write`: run it with `sudo`, only with a ticket that a configured signer
//!   signed for this exact command, host and user, once.
//!
//! An interactive login (no command) is always refused.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use labterm_crypto::loginlog::{LoginState, SshKey};
use labterm_crypto::ticket::{CommandTicket, MAX_COMMAND_LEN, TicketCheck};

use crate::Error;
use crate::config::{AgentConfig, Config, Mode};

/// The word a write command starts with: `labterm-ticket <b64url json> <command>`.
pub const TICKET_PREFIX: &str = "labterm-ticket ";
/// Longest encoded ticket.
const MAX_TICKET_LEN: usize = 4096;

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// A check script, without a shell.
    Check {
        /// The script.
        program: PathBuf,
        /// Its arguments.
        args: Vec<String>,
    },
    /// `/bin/sh -c <command>` as this user.
    Read {
        /// The command.
        command: String,
    },
    /// `sudo -n -- /bin/sh -c <command>`, once the ticket checks out.
    Write {
        /// The command.
        command: String,
        /// The ticket that must cover it.
        ticket: Box<CommandTicket>,
    },
}

fn valid_check_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn valid_check_arg(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b',' | b':' | b'=' | b'@' | b'/' | b'+' | b'-'
                )
        })
}

/// Decide what a session's command may do. `original` is
/// `SSH_ORIGINAL_COMMAND`.
pub fn plan(agent: &AgentConfig, mode: Mode, original: Option<&str>) -> Result<Plan, Error> {
    let refuse = |m: &str| Err(Error::Refused(m.to_owned()));
    let Some(cmd) = original.filter(|c| !c.trim().is_empty()) else {
        return refuse("interactive logins are not allowed for agent users");
    };
    if cmd.len() > MAX_COMMAND_LEN + MAX_TICKET_LEN + TICKET_PREFIX.len() + 1 {
        return refuse("command too long");
    }
    match mode {
        Mode::Checks => {
            let mut words = cmd.split_whitespace();
            let name = words.next().unwrap_or("");
            if !valid_check_name(name) {
                return refuse("not an allowlisted check");
            }
            let args: Vec<String> = words.map(str::to_owned).collect();
            if args.len() > 32 || !args.iter().all(|a| valid_check_arg(a)) {
                return refuse("check arguments may only hold plain words");
            }
            Ok(Plan::Check {
                program: agent.checks_dir.join(name),
                args,
            })
        }
        Mode::Read => {
            if cmd.len() > MAX_COMMAND_LEN {
                return refuse("command too long");
            }
            Ok(Plan::Read {
                command: cmd.to_owned(),
            })
        }
        Mode::Write => {
            let Some(rest) = cmd.strip_prefix(TICKET_PREFIX) else {
                return refuse("write commands need a signed ticket");
            };
            let Some((encoded, command)) = rest.split_once(' ') else {
                return refuse("malformed ticket");
            };
            if encoded.len() > MAX_TICKET_LEN || command.is_empty() {
                return refuse("malformed ticket");
            }
            let json = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| Error::Refused("malformed ticket".into()))?;
            let ticket: CommandTicket = serde_json::from_slice(&json)
                .map_err(|_| Error::Refused("malformed ticket".into()))?;
            Ok(Plan::Write {
                command: command.to_owned(),
                ticket: Box::new(ticket),
            })
        }
    }
}

/// The fingerprint of the one public key the session logged in with, from
/// the text of sshd's `ExposeAuthInfo` file (`publickey <type> <base64>`
/// lines). Anything else, or more than one key, gives `None`.
pub fn auth_info_key(text: &str) -> Option<String> {
    let mut keys = text.lines().filter_map(|l| l.strip_prefix("publickey "));
    let key = keys.next()?;
    if keys.next().is_some() {
        return None;
    }
    SshKey::parse(key.trim_end()).ok().map(|k| k.fingerprint())
}

/// Check a write plan's ticket: a configured signer, whose identity the
/// verified login log pins, signed it for this host, user, command and the
/// key the session logged in with.
pub fn check_ticket(
    cfg: &Config,
    state: &LoginState,
    unix_user: &str,
    key: &str,
    command: &str,
    ticket: &CommandTicket,
    now: u64,
) -> Result<(), Error> {
    let agent = cfg
        .agent
        .as_ref()
        .ok_or_else(|| Error::Refused("no agent config".into()))?;
    if !agent.ticket_signers.contains(&ticket.signer) {
        return Err(Error::Refused("ticket signer may not approve here".into()));
    }
    let member = state
        .member(&ticket.signer)
        .ok_or_else(|| Error::Refused("ticket signer is not in the login log".into()))?;
    ticket
        .verify(
            &member.identity,
            TicketCheck {
                vault_id: &cfg.vault_id,
                host_id: &cfg.host_id,
                unix_user,
                command,
                key,
                now,
            },
        )
        .map_err(|e| Error::Refused(e.to_string()))
}

/// Mark a ticket's nonce used. Fails if it was used before. Each nonce is a
/// file created exclusively, so two sessions can't both win; files older
/// than an hour (well past any ticket's life) are swept.
pub fn spend_nonce(dir: &Path, nonce: &[u8; 16]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let name: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(&name))
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Refused("ticket was already used".into())
            } else {
                Error::Io(format!("{}: {e}", dir.display()))
            }
        })?;
    sweep(dir);
    Ok(())
}

fn sweep(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    for e in rd.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t < cutoff);
        let ours = e
            .file_name()
            .to_str()
            .is_some_and(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()));
        if old && ours {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn agent() -> AgentConfig {
        AgentConfig {
            shell: "/usr/local/bin/labterm-agent-shell".into(),
            users: BTreeMap::new(),
            checks_dir: "/usr/local/lib/labterm-checks".into(),
            ticket_signers: vec!["mike".into()],
            accounts: vec![],
            max_answer_age: 3600,
            max_checkpoint_age: 3600,
            nonce_dir: "/tmp".into(),
            sudo: "/usr/bin/sudo".into(),
        }
    }

    #[test]
    fn interactive_logins_are_refused_in_every_mode() {
        for m in [Mode::Checks, Mode::Read, Mode::Write] {
            assert!(plan(&agent(), m, None).is_err());
            assert!(plan(&agent(), m, Some("   ")).is_err());
        }
    }

    #[test]
    fn checks_run_only_plain_scripts_from_the_dir() {
        assert_eq!(
            plan(&agent(), Mode::Checks, Some("disk-usage /var --top=5")).unwrap(),
            Plan::Check {
                program: "/usr/local/lib/labterm-checks/disk-usage".into(),
                args: vec!["/var".into(), "--top=5".into()],
            }
        );
        for bad in [
            "../bin/sh",
            "/bin/sh",
            "disk-usage; rm -rf /",
            "disk-usage $(id)",
            "disk-usage `id`",
            "Disk",
            "disk-usage 'a b'",
            "disk-usage a|b",
        ] {
            assert!(plan(&agent(), Mode::Checks, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn read_runs_the_command_as_given() {
        assert_eq!(
            plan(&agent(), Mode::Read, Some("journalctl -u nginx | tail")).unwrap(),
            Plan::Read {
                command: "journalctl -u nginx | tail".into()
            }
        );
    }

    #[test]
    fn write_needs_a_ticket_prefix() {
        assert!(plan(&agent(), Mode::Write, Some("systemctl restart nginx")).is_err());
        assert!(plan(&agent(), Mode::Write, Some("labterm-ticket !!! id")).is_err());
        assert!(plan(&agent(), Mode::Write, Some("labterm-ticket abc")).is_err());
    }

    #[test]
    fn auth_info_names_exactly_one_key() {
        let k = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJ";
        let fp = SshKey::parse(k).unwrap().fingerprint();
        assert_eq!(auth_info_key(&format!("publickey {k}\n")), Some(fp));
        assert_eq!(auth_info_key(""), None);
        assert_eq!(auth_info_key("password\n"), None);
        assert_eq!(
            auth_info_key(&format!("publickey {k}\npublickey {k}\n")),
            None
        );
        assert_eq!(auth_info_key("publickey ssh-ed25519 !!!\n"), None);
    }

    #[test]
    fn a_nonce_is_spent_once() {
        let dir = tempfile::tempdir().unwrap();
        spend_nonce(dir.path(), &[1; 16]).unwrap();
        assert!(matches!(
            spend_nonce(dir.path(), &[1; 16]),
            Err(Error::Refused(_))
        ));
        spend_nonce(dir.path(), &[2; 16]).unwrap();
    }
}
