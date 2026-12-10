//! Errors of the `labterm` tool.

/// Anything that stops keyd or a subcommand.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `keyd.toml` is missing, unsafe or invalid.
    #[error("config: {0}")]
    Config(String),
    /// A file or socket could not be used.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The agent or policy refused to start.
    #[error("{0}")]
    Core(#[from] labterm_core::error::CoreError),
    /// The enrolment file is missing, malformed or doesn't match the vault.
    #[error("enrolment: {0}")]
    Enrolment(String),
    /// The server or the vault answered something keyd can't use.
    #[error("vault: {0}")]
    Vault(String),
    /// A secret could not be had.
    #[error("secret: {0}")]
    Secret(String),
    /// keyd is not running, or its status file is unreadable.
    #[error("status: {0}")]
    Status(String),
}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
