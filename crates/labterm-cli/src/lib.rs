//! `labterm` on automation hosts.
//!
//! `labterm keyd` keeps an automation host's SSH keys in a Labterm vault and
//! serves them through an SSH agent socket under a local policy
//! (`/etc/labterm/keyd.toml`), with a journald line for every use. The keys
//! never leave the process; callers only get signatures. Design:
//! `docs/KEYD.md`.
//!
//! This crate is step K1 of that design. Enrolment and the vault sync that
//! fills [`keyd::KeySource`] come in the next part; until then keyd starts,
//! serves no keys and says so in `labterm keyd status`.

pub mod config;
pub mod error;
pub mod keyd;
pub mod status;

pub use error::{Error, Result};
