//! The plugin ABI shared by every plugin host.
//!
//! A plugin is a core WebAssembly module with no WASI and only two imports (`env.host_random`,
//! `env.host_log`). It cannot do anything by itself: each call returns either a result or one
//! [`Effect`] it wants performed, and the host performs it only after [`check::Policy::check`]
//! has accepted it. The same checks run in the native host (`sshplug-host`, wasmtime) and in the
//! browser, so this crate has no I/O and builds for `wasm32-unknown-unknown`.
//!
//! Design and threat model: `docs/PLUGINS.md`.

pub mod check;
pub mod manifest;
pub mod message;
pub mod package;

pub use check::{CheckedEffect, Grants, Policy, Refusal};
pub use manifest::{EffectKind, Hook, Manifest, ManifestError};
pub use message::{Effect, EffectResult, GuestInput, GuestOutput, Request};
pub use package::{PackageError, TrustedPublishers, VerifiedPackage, verify_package};

/// ABI version this crate speaks. A manifest with another `abi` is refused.
pub const ABI_VERSION: u32 = 1;

/// Largest message, in either direction, that crosses the ABI boundary.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Module exports every plugin must have.
pub mod exports {
    /// The plugin's linear memory.
    pub const MEMORY: &str = "memory";
    /// `plugin_alloc(len: i32) -> i32`: a buffer of `len` bytes the host writes a message into.
    pub const ALLOC: &str = "plugin_alloc";
    /// `plugin_call(ptr: i32, len: i32) -> i64`: handle the [`crate::GuestInput`] JSON at
    /// `ptr..ptr+len` and return the [`crate::GuestOutput`] JSON as `(ptr << 32) | len`.
    pub const CALL: &str = "plugin_call";
}

/// Host functions a plugin may import, all from module `env`. Anything else fails to load.
pub mod imports {
    /// Import module name.
    pub const MODULE: &str = "env";
    /// `host_random(ptr: i32, len: i32)`: fill `len` bytes with secure randomness (len <= 1024).
    pub const RANDOM: &str = "host_random";
    /// `host_log(level: i32, ptr: i32, len: i32)`: a UTF-8 log line (0 debug, 1 info, 2 warn).
    pub const LOG: &str = "host_log";
    /// Most bytes one `host_random` call fills.
    pub const MAX_RANDOM: u32 = 1024;
    /// Longest log line kept; the rest is cut.
    pub const MAX_LOG: u32 = 1024;
}
