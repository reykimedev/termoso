//! `status.json` in keyd's runtime directory: what keyd serves right now,
//! for `labterm keyd status`. Public data only (labels, fingerprints,
//! counts), never a value.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// One key keyd offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedKeyStatus {
    /// Vault item label.
    pub item: String,
    /// Key algorithm (`ecdsa-sha2-nistp384`).
    pub algorithm: String,
    /// `SHA256:` fingerprint.
    pub fingerprint: String,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// keyd's version.
    pub version: String,
    /// Whether keyd has a vault to read keys from.
    pub enrolled: bool,
    /// Whether the deny file stopped it.
    pub denied: bool,
    /// Agent socket path.
    pub socket: String,
    /// Keys offered.
    pub keys: Vec<ServedKeyStatus>,
    /// Rules in `keyd.toml` whose key the vault does not hold.
    pub missing: Vec<String>,
    /// Number of pinned host keys.
    pub pins: usize,
    /// Last refresh, RFC 3339.
    pub updated_at: String,
    /// Why the last refresh failed, if it did.
    pub error: Option<String>,
}

impl Status {
    /// Human-readable lines for `labterm keyd status`.
    pub fn render(&self) -> String {
        let state = match (self.denied, self.enrolled, &self.error) {
            (true, _, _) => "stopped by the deny file",
            (_, false, _) => "running, not enrolled",
            (_, true, Some(_)) => "running, last refresh failed",
            (_, true, None) => "running",
        };
        let mut out = format!(
            "labterm keyd {}: {state}\nsocket: {}\nupdated: {}\npinned hosts: {}\n",
            self.version, self.socket, self.updated_at, self.pins
        );
        if let Some(e) = &self.error {
            out.push_str(&format!("error: {e}\n"));
        }
        if self.keys.is_empty() {
            out.push_str("keys: none\n");
        } else {
            out.push_str("keys:\n");
            for k in &self.keys {
                out.push_str(&format!(
                    "  {}  {}  {}\n",
                    k.item, k.algorithm, k.fingerprint
                ));
            }
        }
        for m in &self.missing {
            out.push_str(&format!("not in the vault: {m}\n"));
        }
        out
    }
}

/// Write `status` to `path` atomically (temp file and rename), mode 0644.
pub fn write(path: &Path, status: &Status) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec_pretty(status).map_err(std::io::Error::other)?,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read the status file keyd wrote.
pub fn read(path: &Path) -> Result<Status> {
    let raw = std::fs::read(path).map_err(|e| {
        Error::Status(format!(
            "cannot read {} ({e}); is labterm-keyd running?",
            path.display()
        ))
    })?;
    serde_json::from_slice(&raw).map_err(|e| Error::Status(format!("malformed status: {e}")))
}
