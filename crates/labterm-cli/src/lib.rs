//! `labterm` on automation hosts.
//!
//! `labterm keyd` keeps an automation host's SSH keys in a Labterm vault and
//! serves them through an SSH agent socket under a local policy
//! (`/etc/labterm/keyd.toml`), with a journald line for every use. The keys
//! never leave the process; callers only get signatures. Design:
//! `docs/KEYD.md`.
//!
//! keyd is a headless device that reads one suite 2 team vault: the cabinet
//! makes its ML-KEM-1024 key pair, seals the vault key to it and hands out a
//! one-time enrolment file ([`enrol`]). keyd then pulls that vault, pins its
//! key and serves its SSH keys and host pins ([`vault`]).

pub mod age;
pub mod config;
pub mod enrol;
pub mod error;
pub mod keyd;
pub mod recovery;
pub mod seal;
pub mod secrets;
pub mod status;
pub mod vault;

pub use error::{Error, Result};
