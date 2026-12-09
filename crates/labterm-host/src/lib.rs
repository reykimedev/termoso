//! Host side of Labterm login grants and AI agent access.
//!
//! * `labterm-keys` is sshd's `AuthorizedKeysCommand`: it asks the Labterm
//!   server who may log in, verifies every signed fact itself against the
//!   pinned login log, caches the last good answer and fails closed when it
//!   is too old. Agent users' keys get `restrict` and the agent shell as a
//!   forced command.
//! * `labterm-agent-shell` is that forced command: checks, read commands as
//!   an unprivileged user, and root commands only with a signed ticket.
//!
//! Design: issue #348. Setup: `docs/AGENT_HOST_ACCESS.md`.

pub mod config;
pub mod keys;
pub mod passwd;
pub mod shell;
pub mod syslog;

/// Errors of both tools.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Bad or unreadable config.
    #[error("config: {0}")]
    Config(String),
    /// The server's answer (or the cache) didn't verify.
    #[error("answer: {0}")]
    Answer(String),
    /// Network trouble.
    #[error("server: {0}")]
    Server(String),
    /// File trouble.
    #[error("io: {0}")]
    Io(String),
    /// The agent shell refused the command.
    #[error("refused: {0}")]
    Refused(String),
}

/// Unix seconds now.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
