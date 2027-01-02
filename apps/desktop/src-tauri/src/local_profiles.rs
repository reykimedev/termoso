//! Local shell profiles on the desktop: the list the UI shows and the
//! profile a local terminal starts with. The profile rules themselves are in
//! `labterm_core::local_profiles`; this file adds the settings they are
//! stored in and a cache of what detection found.

use std::sync::Mutex;

use labterm_core::local_profiles::{self, LocalProfile, Saved};
use serde::Serialize;
use tauri::State;

use crate::error::{DesktopError, Result};
use crate::state::{AppState, Settings};

/// Detected profiles from the last scan. Scanning runs `wsl.exe` on
/// Windows, which can take seconds while WSL starts, so opening a tab uses
/// the last result and only the settings page asks for a fresh scan.
static DETECTED: Mutex<Option<Vec<LocalProfile>>> = Mutex::new(None);

fn detected(refresh: bool) -> Vec<LocalProfile> {
    let mut cache = DETECTED.lock().unwrap_or_else(|p| p.into_inner());
    if refresh || cache.is_none() {
        *cache = Some(local_profiles::detect());
    }
    cache.clone().unwrap_or_default()
}

/// What the UI gets: every profile in menu order and the default's id.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalProfiles {
    pub profiles: Vec<LocalProfile>,
    /// Empty only when there is no profile at all.
    pub default_id: String,
}

/// Saved profiles merged with the ones found on this machine.
pub fn list(settings: &Settings, refresh: bool) -> LocalProfiles {
    let profiles = local_profiles::merge(
        Saved {
            profiles: &settings.local_profiles,
            legacy_command: &settings.local_shell,
        },
        &detected(refresh),
    );
    let default_id =
        local_profiles::default_id(&profiles, &settings.default_local_profile).unwrap_or_default();
    LocalProfiles {
        profiles,
        default_id,
    }
}

/// A starting directory as typed: `~` and `%VAR%` / `$VAR` are expanded.
pub fn expand_cwd(cwd: &str) -> std::path::PathBuf {
    let home = crate::sessions::dirs_home();
    let mut out = String::new();
    let rest = if let Some(rest) = cwd.strip_prefix('~')
        && (rest.is_empty() || rest.starts_with(['/', '\\']))
        && let Some(home) = &home
    {
        out.push_str(&home.to_string_lossy());
        rest
    } else {
        cwd
    };
    out.push_str(&expand_vars(rest, |name| std::env::var(name).ok()));
    out.into()
}

/// `%NAME%` (Windows style) and `$NAME` / `${NAME}`; unknown names stay as typed.
fn expand_vars(s: &str, var: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let tail = &s[i + c.len_utf8()..];
        let name_len = |t: &str| {
            t.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(t.len())
        };
        let (name, used) = match c {
            '%' => match tail.find('%') {
                Some(end) if end > 0 && name_len(tail) == end => (&tail[..end], end + 1),
                _ => ("", 0),
            },
            '$' if tail.starts_with('{') => match tail.find('}') {
                Some(end) if end > 1 => (&tail[1..end], end + 1),
                _ => ("", 0),
            },
            '$' => {
                let n = name_len(tail);
                (&tail[..n], n)
            }
            _ => ("", 0),
        };
        match (name.is_empty(), var(name)) {
            (false, Some(value)) => {
                out.push_str(&value);
                for _ in 0..tail[..used].chars().count() {
                    chars.next();
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Local shell profiles for menus and settings. `refresh` scans the machine
/// again (new or removed WSL distros); menus pass `false`.
#[tauri::command]
pub async fn local_profiles(
    state: State<'_, AppState>,
    refresh: Option<bool>,
) -> Result<LocalProfiles> {
    let settings = state.settings()?;
    tokio::task::spawn_blocking(move || list(&settings, refresh.unwrap_or(false)))
        .await
        .map_err(|e| DesktopError::new("internal", e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cwd_expands_home_and_variables() {
        let home = crate::sessions::dirs_home().expect("home");
        assert_eq!(expand_cwd("~"), home);
        assert_eq!(expand_cwd("~/src"), home.join("src"));
        let var = |name: &str| (name == "DIR").then(|| "/srv/x".to_string());
        assert_eq!(expand_vars("%DIR%/a", var), "/srv/x/a");
        assert_eq!(expand_vars("$DIR/a", var), "/srv/x/a");
        assert_eq!(expand_vars("${DIR}", var), "/srv/x");
        assert_eq!(expand_vars("%NOPE%/a", var), "%NOPE%/a");
        assert_eq!(expand_vars("50% and 60%", var), "50% and 60%");
    }

    #[test]
    fn list_puts_the_old_setting_first_as_default() {
        let settings = Settings {
            local_shell: "/bin/sh -l".into(),
            ..Settings::default()
        };
        let list = list(&settings, false);
        assert_eq!(list.profiles[0].id, local_profiles::LEGACY_ID);
        assert_eq!(list.default_id, local_profiles::LEGACY_ID);
    }
}
