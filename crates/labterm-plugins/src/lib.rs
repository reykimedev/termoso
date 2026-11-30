//! Plugins compiled into the apps.
//!
//! Each is built from `plugins/<name>` for `wasm32-unknown-unknown` when this crate builds (see
//! `build.rs`), and its manifest names the hash of exactly that wasm. The app loads them with
//! [`sshplug_abi::VerifiedPackage::bundled`]: no publisher signature, because the app's own
//! release signature covers them.

use sshplug_abi::package::{PackageError, VerifiedPackage};

/// A bundled plugin.
#[derive(Debug, Clone, Copy)]
pub struct Bundled {
    /// `manifest.toml`, with the wasm hash filled in.
    pub manifest: &'static str,
    /// `plugin.wasm`.
    pub wasm: &'static [u8],
}

impl Bundled {
    /// The package, ready for `sshplug_host::Host::load`.
    pub fn package(&self) -> Result<VerifiedPackage, PackageError> {
        VerifiedPackage::bundled(self.manifest, self.wasm.to_vec())
    }
}

/// OpenPubkey SSH: the opkssh sign-in (`plugins/opkssh`).
pub const OPKSSH: Bundled = Bundled {
    manifest: include_str!(concat!(env!("OUT_DIR"), "/opkssh.manifest.toml")),
    wasm: include_bytes!(concat!(env!("OUT_DIR"), "/opkssh.wasm")),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opkssh_is_a_valid_package() {
        let p = OPKSSH.package().unwrap();
        assert_eq!(p.manifest.id, "dev.labdex.opkssh");
        assert!(p.wasm.starts_with(b"\0asm"));
    }
}
