//! Decides, for every tool call, whether it runs, needs the user's approval, or is refused.
//!
//! The model never acts by itself: the app only carries out calls this gate let through. In this
//! first step reads inside the working folder run freely, every command asks (unless the user
//! allowed that exact command for the session), and a built-in denylist refuses commands that
//! wreck a machine. The denylist is a guard rail, not a sandbox: a determined command line can
//! get around a pattern.
//!
//! Reads outside the working folder, and of files that usually hold secrets (`~/.ssh`, `.env`,
//! `*.pem`, `/etc/shadow`, ...), ask too: text the model reads on the host can tell it to read
//! them, and whatever it reads goes to the model provider.

use std::collections::HashSet;

use serde::Serialize;

use crate::tools::{Call, Kind, Place, resolve};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Ask,
    Deny { reason: String },
}

/// What the user answered on an approval card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Once,
    /// Allow this exact command again without asking, until the tab closes.
    Session,
    Deny,
}

#[derive(Debug, Default)]
pub struct Gate {
    allowed: HashSet<String>,
}

impl Gate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn decide(&self, call: &Call, place: &Place) -> Decision {
        match call {
            Call::RunCommand { command, .. } => {
                if let Some(reason) = denied(command) {
                    Decision::Deny { reason }
                } else if self.allowed.contains(command.trim()) {
                    Decision::Allow
                } else {
                    Decision::Ask
                }
            }
            c => match c.kind() {
                Kind::Read if read_paths(c, place).iter().all(|p| free_read(p, place)) => {
                    Decision::Allow
                }
                Kind::Read | Kind::Command => Decision::Ask,
            },
        }
    }

    /// Remember an answer. Only commands can be allowed for the session.
    pub fn answered(&mut self, call: &Call, answer: Answer) {
        if let (Answer::Session, Call::RunCommand { command, .. }) = (answer, call) {
            self.allowed.insert(command.trim().to_string());
        }
    }
}

/// The absolute paths a read call touches.
fn read_paths(call: &Call, place: &Place) -> Vec<String> {
    let one = |p: &str| vec![normalize(&resolve(place, p))];
    match call {
        Call::ListDir { path } | Call::ReadFile { path, .. } | Call::Search { path, .. } => {
            one(path)
        }
        Call::GitDiff { path, .. } | Call::GitLog { path, .. } => {
            one(path.as_deref().unwrap_or("."))
        }
        Call::GitStatus => one("."),
        Call::RunCommand { .. } => vec![],
    }
}

/// `path` with `.` and `..` worked out (lexically, as the host would for a plain path).
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// A read that needs no answer: inside the working folder and not a likely secret.
fn free_read(path: &str, place: &Place) -> bool {
    let folder = normalize(&place.folder);
    let inside = path == folder || folder == "/" || path.starts_with(&format!("{folder}/"));
    inside && !looks_secret(path)
}

/// Directories and files that usually hold keys, tokens or password hashes.
const SECRET_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    ".labterm",
    ".config/gcloud",
    ".config/gh",
];
const SECRET_FILES: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssh/ssh_host_",
];

/// Whether `path` (absolute, normalized) is a usual place for secrets.
pub fn looks_secret(path: &str) -> bool {
    if SECRET_FILES.iter().any(|f| path.starts_with(f)) {
        return true;
    }
    if SECRET_DIRS
        .iter()
        .any(|d| path.ends_with(&format!("/{d}")) || path.contains(&format!("/{d}/")))
    {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    name == ".env"
        || name.starts_with(".env.")
        || name == ".netrc"
        || name == ".pgpass"
        || name == ".git-credentials"
        || name == "credentials"
        || name.ends_with("_history")
        || (name.starts_with("id_") && !name.ends_with(".pub"))
        || [".pem", ".key", ".p12", ".pfx", ".kdbx", ".age"]
            .iter()
            .any(|e| name.ends_with(e))
}

/// Paths a recursive delete, chmod or chown must never hit.
const SYSTEM_PATHS: &[&str] = &[
    "/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/", "${HOME}", "/bin", "/boot", "/dev", "/etc",
    "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var",
];

/// Why `command` is refused, if it is.
pub fn denied(command: &str) -> Option<String> {
    let compact: String = command.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains(":(){") || compact.contains(":|:&") {
        return Some("fork bomb".into());
    }
    for simple in split(command) {
        let words = words(&simple);
        let mut w = words.iter().map(String::as_str).peekable();
        // Wrappers that run what follows.
        while let Some(&first) = w.peek() {
            if matches!(
                first,
                "sudo" | "doas" | "env" | "nohup" | "nice" | "time" | "command" | "exec"
            ) || first.starts_with('-')
                || first.contains('=') && !first.starts_with('/')
            {
                w.next();
            } else {
                break;
            }
        }
        let Some(cmd) = w.next() else { continue };
        let cmd = cmd.rsplit('/').next().unwrap_or(cmd);
        let args: Vec<&str> = w.collect();
        let flags: String = args
            .iter()
            .filter(|a| a.starts_with('-') && !a.starts_with("--"))
            .map(|a| &a[1..])
            .collect();
        let long = |f: &str| args.contains(&f);
        let hits_system = || args.iter().any(|a| SYSTEM_PATHS.contains(a));
        match cmd {
            "rm" if (flags.contains('r') || flags.contains('R') || long("--recursive"))
                && hits_system() =>
            {
                return Some("recursive delete of a system or home directory".into());
            }
            "rm" if long("--no-preserve-root") => {
                return Some("rm --no-preserve-root".into());
            }
            "chmod" | "chown" | "chgrp"
                if (flags.contains('R') || long("--recursive")) && hits_system() =>
            {
                return Some(format!("recursive {cmd} of a system directory"));
            }
            c if c.starts_with("mkfs") || c == "wipefs" || c == "fdisk" || c == "sfdisk" => {
                return Some("formats or repartitions a disk".into());
            }
            "dd" if args.iter().any(|a| a.starts_with("of=/dev/")) => {
                return Some("writes straight to a device".into());
            }
            "shutdown" | "reboot" | "poweroff" | "halt" => {
                return Some("shuts down or restarts the host".into());
            }
            "init" | "telinit" if args.first().is_some_and(|a| *a == "0" || *a == "6") => {
                return Some("shuts down or restarts the host".into());
            }
            "systemctl"
                if args.iter().any(|a| {
                    matches!(*a, "poweroff" | "reboot" | "halt" | "kexec" | "emergency")
                }) =>
            {
                return Some("shuts down or restarts the host".into());
            }
            _ => {}
        }
        for pair in words.windows(2) {
            if (pair[0] == ">" || pair[0] == ">>") && is_disk(&pair[1]) {
                return Some("writes straight to a disk".into());
            }
        }
        if words.iter().any(|w| {
            w.strip_prefix(">>")
                .or_else(|| w.strip_prefix('>'))
                .is_some_and(is_disk)
        }) {
            return Some("writes straight to a disk".into());
        }
    }
    None
}

fn is_disk(target: &str) -> bool {
    [
        "/dev/sd",
        "/dev/nvme",
        "/dev/vd",
        "/dev/hd",
        "/dev/xvd",
        "/dev/mmcblk",
        "/dev/disk",
    ]
    .iter()
    .any(|p| target.starts_with(p))
}

/// Simple commands of a command line: split at `;`, `&`, `|`, newlines and inside `$( )` and
/// backticks. Quotes are respected roughly; this only needs to find command names.
fn split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => {
                quote = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                cur.push(c);
            }
            (None, ';' | '&' | '|' | '\n' | '(' | ')' | '`' | '{' | '}') => {
                out.push(std::mem::take(&mut cur));
            }
            (None, c) => cur.push(c),
        }
    }
    out.push(cur);
    out.retain(|s| !s.trim().is_empty());
    out
}

/// Words of a simple command with quotes removed.
fn words(simple: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in simple.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() || any {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            (None, '\\') => {}
            (None, c) => cur.push(c),
        }
    }
    if !cur.is_empty() || any {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place() -> Place {
        Place {
            folder: "/srv/app".into(),
            home: "/home/mke".into(),
        }
    }

    fn read(path: &str) -> Call {
        Call::ReadFile {
            path: path.into(),
            offset: 0,
            limit: 100,
        }
    }

    #[test]
    fn reads_outside_the_folder_or_of_secrets_ask() {
        let g = Gate::new();
        let p = place();
        for path in ["src/main.rs", "./README.md", "/srv/app/Cargo.toml", "."] {
            assert_eq!(g.decide(&read(path), &p), Decision::Allow, "{path}");
        }
        for path in [
            "~/.ssh/id_ed25519",
            "/home/mke/.ssh/config",
            "/etc/shadow",
            "/etc/passwd",
            "../../etc/hosts",
            "/srv/app/../other/x",
            "/srv/apple/x",
            ".env",
            "config/.env.production",
            "certs/server.key",
            "deploy/tls.pem",
            "/srv/app/.ssh/authorized_keys",
            "~/.bash_history",
            "~/.aws/credentials",
        ] {
            assert_eq!(g.decide(&read(path), &p), Decision::Ask, "{path}");
        }
        let search = |path: &str| Call::Search {
            pattern: "x".into(),
            path: path.into(),
            glob: None,
            regex: false,
        };
        assert_eq!(g.decide(&search("."), &p), Decision::Allow);
        assert_eq!(g.decide(&search("/"), &p), Decision::Ask);
        assert_eq!(
            g.decide(&Call::ListDir { path: "~".into() }, &p),
            Decision::Ask
        );
    }

    fn run(c: &str) -> Call {
        Call::RunCommand {
            command: c.into(),
            timeout_secs: 10,
        }
    }

    #[test]
    fn reads_run_commands_ask() {
        let g = Gate::new();
        assert_eq!(
            g.decide(&Call::ListDir { path: ".".into() }, &place()),
            Decision::Allow
        );
        assert_eq!(g.decide(&Call::GitStatus, &place()), Decision::Allow);
        assert_eq!(g.decide(&run("cargo test"), &place()), Decision::Ask);
    }

    #[test]
    fn session_answers_cover_the_same_command_only() {
        let mut g = Gate::new();
        g.answered(&run("cargo test"), Answer::Session);
        assert_eq!(g.decide(&run("cargo test"), &place()), Decision::Allow);
        assert_eq!(g.decide(&run(" cargo test "), &place()), Decision::Allow);
        assert_eq!(g.decide(&run("cargo test; rm x"), &place()), Decision::Ask);
        g.answered(&run("make"), Answer::Once);
        assert_eq!(g.decide(&run("make"), &place()), Decision::Ask);
    }

    #[test]
    fn denylist_refuses_machine_wreckers() {
        for c in [
            "rm -rf /",
            "rm -rf /*",
            "sudo rm -fr ~",
            "cd /tmp && rm -r -f $HOME",
            "rm --recursive --force /etc",
            "echo ok; /bin/rm -Rf '/'",
            "x=$(rm -rf /usr)",
            "rm --no-preserve-root -rf /",
            "mkfs.ext4 /dev/sdb1",
            "sudo wipefs -a /dev/sda",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "sudo shutdown -h now",
            "reboot",
            "systemctl reboot",
            "sudo systemctl poweroff -i",
            "init 0",
            ":(){ :|:& };:",
            "cat x > /dev/sda",
            "echo 1 >/dev/nvme0n1",
            "sudo chmod -R 777 /",
            "chown -R nobody /etc",
        ] {
            assert!(denied(c).is_some(), "{c}");
            assert!(
                matches!(Gate::new().decide(&run(c), &place()), Decision::Deny { .. }),
                "{c}"
            );
        }
    }

    #[test]
    fn denylist_leaves_ordinary_work_alone() {
        for c in [
            "rm -rf target",
            "rm -rf ./build /tmp/x",
            "rm file.txt",
            "chmod -R 755 public",
            "dd if=a.img of=b.img",
            "echo reboot",
            "grep -r shutdown src",
            "systemctl status nginx",
            "cat log > /dev/null",
            "git commit -m 'rm -rf /'",
            "make test && cargo build",
        ] {
            assert!(denied(c).is_none(), "{c}");
        }
    }
}
