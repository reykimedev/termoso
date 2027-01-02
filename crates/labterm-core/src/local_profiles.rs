//! Local shell profiles: named ways to start a local terminal (Command
//! Prompt, PowerShell, a WSL distro, Git Bash, zsh, ...), like the profiles
//! of Windows Terminal.
//!
//! There are two kinds. *Detected* profiles are found on this machine each
//! time the list is built: a new WSL distro shows up by itself and an
//! uninstalled one goes away. They can be renamed, restyled or hidden, but
//! their command stays what detection found and they cannot be deleted.
//! *Custom* profiles are the user's own.
//!
//! Profiles are kept per device in the app settings and never synced: program
//! paths and WSL distros differ from one computer to the next.

use serde::{Deserialize, Serialize};

/// Id prefix of detected profiles; custom profiles use a UUID.
pub const DETECTED_PREFIX: &str = "detected:";
/// Id of the custom profile made from the old single "local shell" setting.
pub const LEGACY_ID: &str = "custom:local-shell";

/// Most profiles a device keeps.
pub const MAX_PROFILES: usize = 64;
const MAX_NAME: usize = 64;
const MAX_COMMAND: usize = 512;
const MAX_CWD: usize = 1024;
const MAX_ENV: usize = 32;
const MAX_ENV_ENTRY: usize = 1024;
const MAX_ID: usize = 256;
const MAX_STYLE: usize = 200_000;

/// One way to start a local shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct LocalProfile {
    /// `detected:<what>` for detected profiles, a UUID for custom ones.
    pub id: String,
    /// Shown in menus and as the tab title until the shell sets its own.
    pub name: String,
    /// Program and arguments as one line, see [`command_argv`]. Empty = the
    /// platform default shell.
    pub command: String,
    /// Starting directory; empty = the home directory.
    pub cwd: String,
    /// Extra environment, one `KEY=value` per entry.
    pub env: Vec<String>,
    /// Icon id from the host icon gallery, or a custom icon; `None` = picked
    /// from `os_hint`.
    pub icon: Option<String>,
    /// Tile colour (`#rrggbb`); `None` = the icon's own.
    pub color: Option<String>,
    /// Kept out of menus and shortcuts.
    pub hidden: bool,
    /// Found on this machine (see the module docs).
    pub detected: bool,
    /// What the automatic icon is picked from: `windows`, `ubuntu`, ...
    pub os_hint: Option<String>,
}

impl LocalProfile {
    fn detected(what: &str, name: &str, command: String, os_hint: Option<&str>) -> Self {
        LocalProfile {
            id: format!("{DETECTED_PREFIX}{what}"),
            name: name.to_string(),
            command,
            detected: true,
            os_hint: os_hint.map(str::to_string),
            ..Default::default()
        }
    }

    /// Program and arguments to start.
    pub fn argv(&self) -> Vec<String> {
        command_argv(&self.command)
    }

    /// `env` as pairs; entries without `=` or with an empty key are skipped.
    pub fn env_pairs(&self) -> Vec<(String, String)> {
        self.env
            .iter()
            .filter_map(|e| {
                let (k, v) = e.split_once('=')?;
                let k = k.trim();
                (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
            })
            .collect()
    }
}

/// Profiles a device stores, as they come from the settings.
#[derive(Debug, Clone, Copy)]
pub struct Saved<'a> {
    /// The stored list, in the user's order.
    pub profiles: &'a [LocalProfile],
    /// The old single "local shell" command line, moved into a custom
    /// profile the first time the list is built.
    pub legacy_command: &'a str,
}

/// The list to show and use: the saved profiles in their order, with
/// detected ones refreshed from `detected` (or left out when they are gone
/// from this machine), then newly detected ones at the end.
pub fn merge(saved: Saved<'_>, detected: &[LocalProfile]) -> Vec<LocalProfile> {
    let mut out: Vec<LocalProfile> = Vec::new();
    let legacy = saved.legacy_command.trim();
    if !legacy.is_empty() && !saved.profiles.iter().any(|p| p.command.trim() == legacy) {
        out.push(LocalProfile {
            id: LEGACY_ID.into(),
            name: shell_name(&command_argv(legacy)).unwrap_or_else(|| "Shell".into()),
            command: legacy.to_string(),
            ..Default::default()
        });
    }
    for p in saved.profiles {
        if out.iter().any(|o| o.id == p.id) {
            continue;
        }
        if !p.id.starts_with(DETECTED_PREFIX) {
            out.push(LocalProfile {
                detected: false,
                ..p.clone()
            });
        } else if let Some(found) = detected.iter().find(|d| d.id == p.id) {
            // The user's name, look, directory and environment; what to run
            // and the icon hint from this machine.
            out.push(LocalProfile {
                command: found.command.clone(),
                os_hint: found.os_hint.clone(),
                detected: true,
                ..p.clone()
            });
        }
    }
    for d in detected {
        if !out.iter().any(|o| o.id == d.id) {
            out.push(d.clone());
        }
    }
    out
}

/// The default profile's id when the stored one is empty or gone: the
/// legacy profile when there is one (it was the default before profiles),
/// else the first visible profile.
pub fn default_id(profiles: &[LocalProfile], stored: &str) -> Option<String> {
    let stored = stored.trim();
    if !stored.is_empty() && profiles.iter().any(|p| p.id == stored) {
        return Some(stored.to_string());
    }
    profiles
        .iter()
        .find(|p| p.id == LEGACY_ID)
        .or_else(|| profiles.iter().find(|p| !p.hidden))
        .or_else(|| profiles.first())
        .map(|p| p.id.clone())
}

/// The profile to open for `id`: that one if it exists, else the default.
/// Opening a hidden profile by id is allowed (a restored tab keeps its shell).
pub fn resolve<'a>(
    profiles: &'a [LocalProfile],
    id: Option<&str>,
    stored_default: &str,
) -> Option<&'a LocalProfile> {
    if let Some(p) = id.and_then(|id| profiles.iter().find(|p| p.id == id)) {
        return Some(p);
    }
    let default = default_id(profiles, stored_default)?;
    profiles.iter().find(|p| p.id == default)
}

/// Check a list before it is stored.
pub fn validate(profiles: &[LocalProfile]) -> Result<(), String> {
    if profiles.len() > MAX_PROFILES {
        return Err(format!("at most {MAX_PROFILES} local shell profiles"));
    }
    let bad = |s: &str| s.contains(['\0', '\n', '\r']);
    for (i, p) in profiles.iter().enumerate() {
        let what = || format!("local shell profile {}", i + 1);
        if p.id.trim().is_empty() || p.id.len() > MAX_ID || bad(&p.id) {
            return Err(format!("{} has an invalid id", what()));
        }
        if profiles[..i].iter().any(|o| o.id == p.id) {
            return Err(format!("{} has the same id as another", what()));
        }
        if p.name.trim().is_empty() || p.name.chars().count() > MAX_NAME || bad(&p.name) {
            return Err(format!(
                "{} needs a name of at most {MAX_NAME} characters",
                what()
            ));
        }
        if p.command.len() > MAX_COMMAND || bad(&p.command) {
            return Err(format!("{} has an invalid command", what()));
        }
        if p.cwd.len() > MAX_CWD || bad(&p.cwd) {
            return Err(format!("{} has an invalid starting directory", what()));
        }
        if p.env.len() > MAX_ENV
            || p.env.iter().any(|e| {
                e.len() > MAX_ENV_ENTRY
                    || bad(e)
                    || e.split_once('=').is_none_or(|(k, _)| k.trim().is_empty())
            })
        {
            return Err(format!(
                "{}: environment takes up to {MAX_ENV} KEY=value lines",
                what()
            ));
        }
        let style_ok = |s: &Option<String>| s.as_ref().is_none_or(|s| s.len() <= MAX_STYLE);
        if !style_ok(&p.icon) || !style_ok(&p.color) || !style_ok(&p.os_hint) {
            return Err(format!("{} has an invalid icon or colour", what()));
        }
    }
    Ok(())
}

/// Split a command line into argv: a program path plus optional arguments
/// (`wsl.exe -d Ubuntu`); empty = platform default. A bare path that exists
/// on disk is taken whole, so `C:\Program Files\...\pwsh.exe` picked from a
/// list works without quoting; otherwise double quotes group words and `\"`
/// escapes a quote.
pub fn command_argv(command: &str) -> Vec<String> {
    let command = command.trim();
    if command.is_empty() {
        return Vec::new();
    }
    if std::path::Path::new(command).is_file() {
        return vec![command.to_string()];
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut has_token = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                has_token = true;
            }
            '\\' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            c if c.is_whitespace() && !quoted => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        out.push(cur);
    }
    out
}

/// Base name of the program in `argv` (`pwsh`, `zsh`), or of the platform
/// default shell when `argv` is empty.
pub fn shell_name(argv: &[String]) -> Option<String> {
    match argv.first() {
        None => crate::pty::default_shell_name(),
        Some(program) => program
            .rsplit(['/', '\\'])
            .next()
            .map(|n| n.strip_suffix(".exe").unwrap_or(n))
            .filter(|n| !n.is_empty())
            .map(str::to_string),
    }
}

/// Profiles found on this machine, in menu order. Runs `wsl.exe` on Windows,
/// which can take a few seconds while WSL starts: call it off the UI thread.
pub fn detect() -> Vec<LocalProfile> {
    if cfg!(windows) {
        detect_windows()
    } else {
        detect_unix()
    }
}

fn detect_windows() -> Vec<LocalProfile> {
    let mut out = Vec::new();
    if let Some(ps) = find_program("powershell.exe", &[]) {
        out.push(LocalProfile::detected(
            "powershell",
            "Windows PowerShell",
            format!("{} -NoLogo", quote(&ps)),
            Some("windows"),
        ));
    }
    let program_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let pwsh_default = format!(r"{program_files}\PowerShell\7\pwsh.exe");
    if let Some(pwsh) = find_program("pwsh.exe", &[&pwsh_default]) {
        out.push(LocalProfile::detected(
            "pwsh",
            "PowerShell",
            format!("{} -NoLogo", quote(&pwsh)),
            Some("windows"),
        ));
    }
    let comspec = std::env::var("COMSPEC").ok().filter(|c| !c.is_empty());
    if let Some(cmd) = comspec.or_else(|| find_program("cmd.exe", &[])) {
        out.push(LocalProfile::detected(
            "cmd",
            "Command Prompt",
            quote(&cmd),
            Some("windows"),
        ));
    }
    out.extend(wsl_profiles(&wsl_distros()));
    let git_bash = format!(r"{program_files}\Git\bin\bash.exe");
    if std::path::Path::new(&git_bash).is_file() {
        out.push(LocalProfile::detected(
            "git-bash",
            "Git Bash",
            format!("{} --login -i", quote(&git_bash)),
            None,
        ));
    }
    out
}

/// One profile per WSL distro, in the order `wsl.exe -l` lists them (the
/// default distro first). Docker Desktop's own distros are not shells.
pub fn wsl_profiles(distros: &[String]) -> Vec<LocalProfile> {
    distros
        .iter()
        .filter(|d| !d.to_ascii_lowercase().starts_with("docker-desktop"))
        .map(|d| {
            // `--cd ~` opens in the Linux home instead of the Windows folder
            // the app was started from.
            LocalProfile::detected(
                &format!("wsl:{d}"),
                d,
                format!("wsl.exe -d {} --cd ~", quote(d)),
                Some(d),
            )
        })
        .collect()
}

fn detect_unix() -> Vec<LocalProfile> {
    let mut paths: Vec<String> = Vec::new();
    if let Ok(shell) = std::env::var("SHELL")
        && !shell.trim().is_empty()
    {
        paths.push(shell);
    }
    if let Ok(list) = std::fs::read_to_string("/etc/shells") {
        paths.extend(etc_shells(&list));
    }
    let mut seen: Vec<std::path::PathBuf> = Vec::new();
    let mut out = Vec::new();
    for path in paths {
        // /bin/bash and /usr/bin/bash are one shell on merged-/usr systems.
        let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone().into());
        if seen.contains(&real) || !real.is_file() {
            continue;
        }
        seen.push(real);
        let name = shell_name(std::slice::from_ref(&path)).unwrap_or_else(|| path.clone());
        out.push(LocalProfile::detected(
            &format!("shell:{path}"),
            &name,
            quote(&path),
            None,
        ));
    }
    out
}

/// Shell paths listed in `/etc/shells`, without comments.
fn etc_shells(list: &str) -> Vec<String> {
    list.lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .map(str::to_string)
        .collect()
}

/// `value` as one word of a command line (see [`command_argv`]).
fn quote(value: &str) -> String {
    if value.is_empty() || value.contains(char::is_whitespace) || value.contains('"') {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

/// A program on `PATH`, else the first of `fallbacks` that exists.
fn find_program(name: &str, fallbacks: &[&str]) -> Option<String> {
    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    });
    on_path
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| {
            fallbacks
                .iter()
                .find(|f| std::path::Path::new(f).is_file())
                .map(|f| f.to_string())
        })
}

/// Installed WSL distributions; empty when WSL is absent.
fn wsl_distros() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let mut cmd = std::process::Command::new("wsl.exe");
    cmd.args(["-l", "-q"]);
    #[cfg(windows)]
    {
        // A GUI app's child gets its own console window unless told not to.
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    match cmd.output() {
        Ok(output) if output.status.success() => parse_wsl_list(&output.stdout),
        _ => Vec::new(),
    }
}

/// `wsl.exe -l -q` prints UTF-16LE, one distro per line.
pub fn parse_wsl_list(stdout: &[u8]) -> Vec<String> {
    let units: Vec<u16> = stdout
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
        .lines()
        .map(|l| l.trim_matches(['\r', '\0', ' ', '\u{feff}']).to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom(id: &str, name: &str, command: &str) -> LocalProfile {
        LocalProfile {
            id: id.into(),
            name: name.into(),
            command: command.into(),
            ..Default::default()
        }
    }

    fn found(id: &str, name: &str, command: &str) -> LocalProfile {
        LocalProfile {
            id: format!("{DETECTED_PREFIX}{id}"),
            name: name.into(),
            command: command.into(),
            detected: true,
            ..Default::default()
        }
    }

    #[test]
    fn command_line_splits_into_argv() {
        assert!(command_argv("").is_empty());
        assert_eq!(command_argv("  /bin/zsh "), ["/bin/zsh"]);
        assert_eq!(
            command_argv("wsl.exe -d Ubuntu"),
            ["wsl.exe", "-d", "Ubuntu"]
        );
        assert_eq!(
            command_argv(r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#),
            [r"C:\Program Files\PowerShell\7\pwsh.exe", "-NoLogo"]
        );
        assert_eq!(
            command_argv(r#"sh -c "echo \"hi\"""#),
            ["sh", "-c", r#"echo "hi""#]
        );
    }

    #[test]
    fn existing_path_with_spaces_is_one_program() {
        let dir = std::env::temp_dir().join(format!("labterm shell {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("my shell");
        std::fs::write(&exe, b"").unwrap();
        let command = exe.to_string_lossy().into_owned();
        assert_eq!(command_argv(&command), std::slice::from_ref(&command));
        assert_eq!(
            shell_name(&command_argv(&command)).as_deref(),
            Some("my shell")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shell_name_drops_folder_and_exe() {
        assert_eq!(
            shell_name(&command_argv("/usr/bin/fish")).as_deref(),
            Some("fish")
        );
        assert_eq!(
            shell_name(&command_argv(r#""C:\Program Files\PowerShell\7\pwsh.exe""#)).as_deref(),
            Some("pwsh")
        );
    }

    #[test]
    fn quoted_words_round_trip_through_argv() {
        for word in [
            "wsl.exe",
            r"C:\Program Files\Git\bin\bash.exe",
            "Ubuntu 24.04",
            r#"a"b"#,
        ] {
            assert_eq!(command_argv(&format!("{} -x", quote(word))), [word, "-x"]);
        }
    }

    #[test]
    fn wsl_list_is_utf16_and_skips_docker_distros() {
        let text = "Ubuntu-24.04\r\ndocker-desktop\r\nDebian\r\n\r\n";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let distros = parse_wsl_list(&bytes);
        assert_eq!(distros, ["Ubuntu-24.04", "docker-desktop", "Debian"]);
        let profiles = wsl_profiles(&distros);
        let ids: Vec<&str> = profiles.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["detected:wsl:Ubuntu-24.04", "detected:wsl:Debian"]);
        assert_eq!(
            profiles[0].argv(),
            ["wsl.exe", "-d", "Ubuntu-24.04", "--cd", "~"]
        );
        assert_eq!(profiles[0].os_hint.as_deref(), Some("Ubuntu-24.04"));
    }

    #[test]
    fn etc_shells_skips_comments_and_blank_lines() {
        let list = "# /etc/shells\n/bin/sh\n\n  /usr/bin/zsh \nnot-a-path\n";
        assert_eq!(etc_shells(list), ["/bin/sh", "/usr/bin/zsh"]);
    }

    #[test]
    fn merge_keeps_saved_order_and_user_edits_of_detected_profiles() {
        let mut renamed = found("cmd", "cmd", "old-cmd.exe");
        renamed.hidden = true;
        renamed.color = Some("#336699".into());
        let saved = [
            custom("c1", "Admin box", "ssh admin"),
            renamed,
            found("wsl:Gone", "Gone", "wsl.exe -d Gone"),
        ];
        let detected = [
            found("powershell", "Windows PowerShell", "powershell.exe -NoLogo"),
            found("cmd", "Command Prompt", r"C:\Windows\system32\cmd.exe"),
        ];
        let list = merge(
            Saved {
                profiles: &saved,
                legacy_command: "",
            },
            &detected,
        );
        let ids: Vec<&str> = list.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["c1", "detected:cmd", "detected:powershell"]);
        // The user's name, colour and hidden flag stay; the command is this machine's.
        assert_eq!(list[1].name, "cmd");
        assert!(list[1].hidden);
        assert_eq!(list[1].color.as_deref(), Some("#336699"));
        assert_eq!(list[1].command, r"C:\Windows\system32\cmd.exe");
    }

    #[test]
    fn old_setting_becomes_the_default_custom_profile() {
        let detected = [found("powershell", "Windows PowerShell", "powershell.exe")];
        let list = merge(
            Saved {
                profiles: &[],
                legacy_command: r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#,
            },
            &detected,
        );
        assert_eq!(list[0].id, LEGACY_ID);
        assert_eq!(list[0].name, "pwsh");
        assert!(!list[0].detected);
        assert_eq!(default_id(&list, "").as_deref(), Some(LEGACY_ID));
        // Once stored, the old setting is not added a second time.
        let again = merge(
            Saved {
                profiles: &list,
                legacy_command: r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#,
            },
            &detected,
        );
        assert_eq!(again, list);
    }

    #[test]
    fn resolve_falls_back_to_the_default_then_the_first_visible() {
        let mut hidden = custom("a", "A", "a");
        hidden.hidden = true;
        let list = [hidden, custom("b", "B", "b"), custom("c", "C", "c")];
        assert_eq!(resolve(&list, Some("c"), "b").unwrap().id, "c");
        assert_eq!(resolve(&list, Some("a"), "b").unwrap().id, "a");
        assert_eq!(resolve(&list, Some("gone"), "c").unwrap().id, "c");
        assert_eq!(resolve(&list, None, "gone").unwrap().id, "b");
        assert!(resolve(&[], None, "").is_none());
    }

    #[test]
    fn env_lines_become_pairs() {
        let mut p = custom("a", "A", "a");
        p.env = vec![
            "LANG=de_CH.UTF-8".into(),
            "EMPTY=".into(),
            "nope".into(),
            "=x".into(),
        ];
        assert_eq!(
            p.env_pairs(),
            [
                ("LANG".to_string(), "de_CH.UTF-8".to_string()),
                ("EMPTY".to_string(), String::new())
            ]
        );
    }

    #[test]
    fn validate_refuses_bad_lists() {
        assert!(validate(&[custom("a", "A", "a")]).is_ok());
        assert!(validate(&[custom("a", "A", "a"), custom("a", "B", "b")]).is_err());
        assert!(validate(&[custom("a", " ", "a")]).is_err());
        assert!(validate(&[custom("a", "A", "a\nb")]).is_err());
        let mut env = custom("a", "A", "a");
        env.env = vec!["novalue".into()];
        assert!(validate(&[env]).is_err());
        let many: Vec<LocalProfile> = (0..=MAX_PROFILES)
            .map(|i| custom(&i.to_string(), "A", "a"))
            .collect();
        assert!(validate(&many).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_detection_has_no_duplicate_shells() {
        let list = detect();
        let mut real: Vec<std::path::PathBuf> = list
            .iter()
            .map(|p| std::fs::canonicalize(&p.argv()[0]).unwrap())
            .collect();
        let n = real.len();
        real.sort();
        real.dedup();
        assert_eq!(real.len(), n);
        assert!(
            list.iter()
                .all(|p| p.detected && p.id.starts_with(DETECTED_PREFIX))
        );
    }
}
