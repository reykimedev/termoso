//! "Import keys from host" for the keychain: connect to a saved host with its
//! current credentials, read the private keys in `~/.ssh` there
//! ([`labterm_client::host_keys::SCAN_COMMAND`]), and import the ones the user
//! picks. The private text stays in this process between the two calls (held
//! for [`SCAN_TTL`] at most, dropped on import, discard and vault lock); the
//! webview only gets public data.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use labterm_client::host_keys::{
    self, HostKeyCandidate, HostKeyImportResult, HostKeyPick, RemoteKeyFile,
};
use serde::Serialize;
use tauri::{AppHandle, Runtime, State};
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions;
use crate::state::AppState;

/// How long scanned keys wait for the user to pick.
pub const SCAN_TTL: Duration = Duration::from_secs(10 * 60);

struct Scan {
    at: Instant,
    vault_id: Uuid,
    files: Vec<RemoteKeyFile>,
}

fn scans() -> &'static Mutex<HashMap<Uuid, Scan>> {
    static SCANS: std::sync::OnceLock<Mutex<HashMap<Uuid, Scan>>> = std::sync::OnceLock::new();
    SCANS.get_or_init(Mutex::default)
}

fn with_scans<T>(f: impl FnOnce(&mut HashMap<Uuid, Scan>) -> T) -> T {
    let mut map = scans().lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, s| s.at.elapsed() < SCAN_TTL);
    f(&mut map)
}

/// Forget every pending scan (vault lock).
pub fn clear_all() {
    with_scans(HashMap::clear);
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyScan {
    /// Handle for [`key_host_import`] / [`key_host_scan_discard`].
    pub scan_id: Uuid,
    pub host_label: String,
    /// `user@host:port` that was read.
    pub target: String,
    pub keys: Vec<HostKeyCandidate>,
}

/// Connect to `host_id` and list the private keys in its `~/.ssh`. Prompts
/// (password, host key) are routed under a throw-away session id; the
/// transport is closed as soon as the command returns.
#[tauri::command]
pub async fn key_host_scan<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    host_id: Uuid,
    vault_id: Uuid,
) -> Result<HostKeyScan> {
    let conn = sessions::connect_host(&app, Uuid::new_v4(), host_id, None).await?;
    let out = conn.client.exec(host_keys::SCAN_COMMAND, None).await;
    let (host_label, target) = (conn.label.clone(), conn.display.clone());
    conn.close().await;
    let out = out?;
    let files = host_keys::scan_outcome(out.exit_code, &out.stdout, &out.stderr)?;
    let keys = host_keys::candidates(&*state.store()?, vault_id, &files)?;
    let scan_id = Uuid::new_v4();
    if !files.is_empty() {
        with_scans(|m| {
            m.insert(
                scan_id,
                Scan {
                    at: Instant::now(),
                    vault_id,
                    files,
                },
            )
        });
    }
    Ok(HostKeyScan {
        scan_id,
        host_label,
        target,
        keys,
    })
}

/// Import the picked keys of a scan into the vault it was made for, then
/// drop the scan.
#[tauri::command]
pub async fn key_host_import(
    state: State<'_, AppState>,
    scan_id: Uuid,
    picks: Vec<HostKeyPick>,
) -> Result<HostKeyImportResult> {
    let scan = with_scans(|m| m.remove(&scan_id))
        .ok_or_else(|| DesktopError::invalid("the scan has expired; scan the host again"))?;
    Ok(host_keys::import_picked(
        &*state.store()?,
        scan.vault_id,
        &scan.files,
        &picks,
    ))
}

/// The user closed the dialog without importing.
#[tauri::command]
pub fn key_host_scan_discard(scan_id: Uuid) {
    with_scans(|m| m.remove(&scan_id));
}
