//! Command tickets: a person's signed approval for one agent write on one
//! host.
//!
//! An AI agent (Claude in the Agent tab, a headless runner) may log in as an
//! agent admin user such as `agent-adm`, but the host runs nothing there
//! without a ticket. The approver's device signs the exact action, the host
//! checks the signature against the identity the vault's login log pinned
//! for that person, and each ticket runs once. A stolen agent key or a
//! prompt-injected model therefore can't act as root on its own.
//!
//! The action is a [`TicketAction`] so later forms (an API call by method,
//! path and body hash) sign under the same rules without a new format.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::CryptoError;
use crate::canon::Canon;
use crate::encoding::serde_b64_array;
use crate::signing::{AccountIdentity, AccountSigner, SIGNATURE_LEN};

const SIGN_LABEL: &str = "labterm/v1/agent-command-ticket";

/// Longest a ticket may be valid for.
pub const MAX_TICKET_LIFETIME: u64 = 300;
/// Clock skew tolerated at both ends of a ticket.
pub const TICKET_CLOCK_SKEW: u64 = 60;
/// Longest command a session may send (read mode included).
pub const MAX_COMMAND_LEN: usize = 64 * 1024;
/// Longest command a ticket may cover: short enough for a person to read
/// all of it on the approval card.
pub const MAX_TICKET_COMMAND_LEN: usize = 8 * 1024;

const MAX_ID: usize = 64;

fn err(msg: &'static str) -> CryptoError {
    CryptoError::Ticket(msg)
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// A command a person can read in full: not empty, at most
/// [`MAX_TICKET_COMMAND_LEN`], and no control characters but newline and
/// tab (no carriage returns or terminal escapes that hide text).
pub fn valid_ticket_command(command: &str) -> bool {
    !command.is_empty()
        && command.len() <= MAX_TICKET_COMMAND_LEN
        && !command
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
}

/// An OpenSSH `SHA256:` key fingerprint.
fn valid_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// SHA-256 of a shell command exactly as the host receives it.
pub fn command_hash(command: &str) -> [u8; 32] {
    Sha256::digest(command.as_bytes()).into()
}

/// What the ticket allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TicketAction {
    /// Run this exact shell command.
    Shell {
        /// [`command_hash`] of the command.
        #[serde(with = "serde_b64_array")]
        sha256: [u8; 32],
    },
}

impl TicketAction {
    fn encode(&self, c: &mut Canon) {
        match self {
            TicketAction::Shell { sha256 } => {
                c.u8(1).fixed(sha256);
            }
        }
    }
}

/// One approved agent action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandTicket {
    /// The vault whose login log pins the approver.
    pub vault_id: String,
    /// Enrolled host id.
    pub host_id: String,
    /// Unix user the action runs as (`agent-adm`).
    pub unix_user: String,
    /// The agent and runner that asked, for the logs: `<agent>/<runner>`
    /// (`claude/desktop-1`) or just `<agent>`.
    pub agent: String,
    /// `SHA256:` fingerprint of the runner's SSH key: only a session that
    /// logged in with this key may use the ticket.
    pub key: String,
    /// What is allowed.
    pub action: TicketAction,
    /// Random; each ticket runs once.
    #[serde(with = "serde_b64_array")]
    pub nonce: [u8; 16],
    /// Unix seconds.
    pub not_before: u64,
    /// Unix seconds; at most [`MAX_TICKET_LIFETIME`] after `not_before`.
    pub not_after: u64,
    /// The approver's account id.
    pub signer: String,
    /// Ed25519 signature over [`CommandTicket::signed_bytes`].
    #[serde(with = "serde_b64_array")]
    pub signature: [u8; SIGNATURE_LEN],
}

/// What the host checks a ticket against.
#[derive(Debug, Clone, Copy)]
pub struct TicketCheck<'a> {
    /// The host's vault.
    pub vault_id: &'a str,
    /// The host's enrolled id.
    pub host_id: &'a str,
    /// The Unix user running the shell.
    pub unix_user: &'a str,
    /// The command the session asked for.
    pub command: &'a str,
    /// Fingerprint of the key the session logged in with.
    pub key: &'a str,
    /// Now, Unix seconds.
    pub now: u64,
}

impl CommandTicket {
    /// Sign a ticket for one shell command.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_shell(
        vault_id: &str,
        host_id: &str,
        unix_user: &str,
        agent: &str,
        key: &str,
        command: &str,
        nonce: [u8; 16],
        not_before: u64,
        lifetime: u64,
        signer_id: &str,
        signer: &AccountSigner,
    ) -> Result<Self, CryptoError> {
        if !valid_ticket_command(command) {
            return Err(err("invalid command"));
        }
        let mut t = Self {
            vault_id: vault_id.to_owned(),
            host_id: host_id.to_owned(),
            unix_user: unix_user.to_owned(),
            agent: agent.to_owned(),
            key: key.to_owned(),
            action: TicketAction::Shell {
                sha256: command_hash(command),
            },
            nonce,
            not_before,
            not_after: not_before.saturating_add(lifetime),
            signer: signer_id.to_owned(),
            signature: [0; SIGNATURE_LEN],
        };
        t.validate()?;
        t.signature = signer.sign(&t.signed_bytes());
        Ok(t)
    }

    /// Every field but the signature, encoded canonically.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut c = Canon::new(SIGN_LABEL);
        c.str(&self.vault_id)
            .str(&self.host_id)
            .str(&self.unix_user)
            .str(&self.agent)
            .str(&self.key);
        self.action.encode(&mut c);
        c.fixed(&self.nonce)
            .u64(self.not_before)
            .u64(self.not_after)
            .str(&self.signer);
        c.finish()
    }

    fn validate(&self) -> Result<(), CryptoError> {
        for id in [&self.vault_id, &self.host_id, &self.signer] {
            if !valid_id(id) {
                return Err(err("invalid id"));
            }
        }
        // `<agent>/<runner>`: two ids.
        if !self.agent.split('/').all(valid_id) || self.agent.matches('/').count() > 1 {
            return Err(err("invalid agent"));
        }
        if !valid_fingerprint(&self.key) {
            return Err(err("invalid key fingerprint"));
        }
        if !crate::loginlog::valid_login_name(&self.unix_user) {
            return Err(err("invalid Unix user"));
        }
        if self.not_after <= self.not_before
            || self.not_after - self.not_before > MAX_TICKET_LIFETIME
        {
            return Err(err("invalid lifetime"));
        }
        Ok(())
    }

    /// Check the ticket for `check`, signed by `identity`. The caller makes
    /// sure the identity is the one the vault's login log pinned for
    /// [`CommandTicket::signer`], that the signer may approve, and that the
    /// nonce hasn't run before.
    pub fn verify(
        &self,
        identity: &AccountIdentity,
        check: TicketCheck<'_>,
    ) -> Result<(), CryptoError> {
        self.validate()?;
        identity.verify(&self.signed_bytes(), &self.signature)?;
        if self.vault_id != check.vault_id || self.host_id != check.host_id {
            return Err(err("ticket is for another host"));
        }
        if self.unix_user != check.unix_user {
            return Err(err("ticket is for another Unix user"));
        }
        if self.key != check.key {
            return Err(err("ticket is for another key"));
        }
        if check.now.saturating_add(TICKET_CLOCK_SKEW) < self.not_before
            || check.now >= self.not_after.saturating_add(TICKET_CLOCK_SKEW)
        {
            return Err(err("ticket is not valid now"));
        }
        match &self.action {
            TicketAction::Shell { sha256 } => {
                if !valid_ticket_command(check.command) || command_hash(check.command) != *sha256 {
                    return Err(err("ticket is for another command"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;

    const NOW: u64 = 1_800_000_000;
    const KEY: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER_KEY: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn signer() -> AccountSigner {
        AccountSigner::derive(&KeyPair::generate()).unwrap()
    }

    fn ticket(s: &AccountSigner, cmd: &str) -> CommandTicket {
        CommandTicket::sign_shell(
            "vault-1",
            "host-1",
            "agent-adm",
            "claude/desktop-1",
            KEY,
            cmd,
            [7; 16],
            NOW,
            MAX_TICKET_LIFETIME,
            "mike",
            s,
        )
        .unwrap()
    }

    fn check(cmd: &str) -> TicketCheck<'_> {
        TicketCheck {
            vault_id: "vault-1",
            host_id: "host-1",
            unix_user: "agent-adm",
            command: cmd,
            key: KEY,
            now: NOW + 10,
        }
    }

    #[test]
    fn a_signed_ticket_verifies_and_round_trips() {
        let s = signer();
        let t = ticket(&s, "systemctl restart nginx");
        t.verify(s.identity(), check("systemctl restart nginx"))
            .unwrap();
        let json = serde_json::to_string(&t).unwrap();
        let back: CommandTicket = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
        back.verify(s.identity(), check("systemctl restart nginx"))
            .unwrap();
    }

    #[test]
    fn another_command_host_user_or_signer_is_refused() {
        let s = signer();
        let t = ticket(&s, "systemctl restart nginx");
        assert!(
            t.verify(s.identity(), check("systemctl restart nginx; rm -rf /"))
                .is_err()
        );
        assert!(
            t.verify(s.identity(), check("systemctl restart nginx "))
                .is_err()
        );
        let mut c = check("systemctl restart nginx");
        c.host_id = "host-2";
        assert!(t.verify(s.identity(), c).is_err());
        let mut c = check("systemctl restart nginx");
        c.unix_user = "root";
        assert!(t.verify(s.identity(), c).is_err());
        let mut c = check("systemctl restart nginx");
        c.key = OTHER_KEY;
        assert!(t.verify(s.identity(), c).is_err());
        let mut c = check("systemctl restart nginx");
        c.vault_id = "vault-2";
        assert!(t.verify(s.identity(), c).is_err());
        assert!(
            t.verify(signer().identity(), check("systemctl restart nginx"))
                .is_err()
        );
    }

    #[test]
    fn tampering_with_any_field_breaks_the_signature() {
        let s = signer();
        let t = ticket(&s, "id");
        let mut u = t.clone();
        u.not_after += 1;
        assert!(u.verify(s.identity(), check("id")).is_err());
        let mut u = t.clone();
        u.agent = "other/runner".into();
        assert!(u.verify(s.identity(), check("id")).is_err());
        let mut u = t.clone();
        u.key = OTHER_KEY.into();
        assert!(u.verify(s.identity(), check("id")).is_err());
        let mut u = t.clone();
        u.nonce = [8; 16];
        assert!(u.verify(s.identity(), check("id")).is_err());
        let mut u = t;
        u.signer = "eve".into();
        assert!(u.verify(s.identity(), check("id")).is_err());
    }

    #[test]
    fn expired_early_or_long_tickets_are_refused() {
        let s = signer();
        let t = ticket(&s, "id");
        let mut c = check("id");
        c.now = NOW + MAX_TICKET_LIFETIME + TICKET_CLOCK_SKEW;
        assert!(t.verify(s.identity(), c).is_err());
        c.now = NOW - TICKET_CLOCK_SKEW - 1;
        assert!(t.verify(s.identity(), c).is_err());
        c.now = NOW - TICKET_CLOCK_SKEW + 1;
        t.verify(s.identity(), c).unwrap();
        let long = CommandTicket::sign_shell(
            "vault-1",
            "host-1",
            "agent-adm",
            "claude/desktop-1",
            KEY,
            "id",
            [7; 16],
            NOW,
            MAX_TICKET_LIFETIME + 1,
            "mike",
            &s,
        );
        assert!(long.is_err());
    }

    #[test]
    fn commands_must_be_readable_and_short() {
        let s = signer();
        for bad in [
            "",
            "ls\rrm -rf /",
            "echo \u{1b}[2Khidden",
            "a\0b",
            &"x".repeat(MAX_TICKET_COMMAND_LEN + 1),
        ] {
            assert!(
                CommandTicket::sign_shell(
                    "vault-1",
                    "host-1",
                    "agent-adm",
                    "claude/desktop-1",
                    KEY,
                    bad,
                    [7; 16],
                    NOW,
                    60,
                    "mike",
                    &s,
                )
                .is_err(),
                "{bad:?}"
            );
        }
        let multi = "cat <<'EOF' > /etc/motd\n\thello\nEOF";
        let t = ticket(&s, multi);
        t.verify(s.identity(), check(multi)).unwrap();
        assert!(!valid_fingerprint("SHA256:short"));
        assert!(!valid_fingerprint(
            "MD5:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
    }
}
