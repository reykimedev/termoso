//! Claude Code on a host, terminal mode (docs/CLAUDE_CODE.md, issue #346).
//!
//! Claude Code runs on the host inside tmux, so a session outlives the SSH connection that
//! started it. Labterm only reads which sessions there are, with one read-only script, and
//! types `tmux` or `claude attach` into a terminal to open one. Nothing here does I/O: the apps
//! run [`list_script`] over an exec channel, hand the output to [`parse_list`], and type what
//! [`start_command`] or [`attach_command`] return.
//!
//! The session list comes from `tmux list-sessions` and `claude agents --json --all`, the
//! supported way to read Claude Code's session state from outside. Claude Code's transcript
//! files are an internal format and are never read.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most output [`list_script`] may print; the apps cut the exec channel there.
pub const MAX_OUTPUT: usize = 512 * 1024;
/// How long the apps let [`list_script`] run.
pub const LIST_TIMEOUT_SECS: u64 = 30;
/// Field separator in the tmux rows.
const SEP: &str = "|||";
/// tmux sessions Labterm starts carry this prefix.
pub const SESSION_PREFIX: &str = "labterm-cc-";

/// Why a command could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Quote for a POSIX shell (and fish): one single-quoted word.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The read-only script that reports tmux, Claude Code and their sessions. It changes nothing
/// on the host. Runs under `sh` whatever the login shell is, and looks for `claude` in the
/// usual per-user install folders too, since exec channels often get a short `PATH`.
pub fn list_script() -> String {
    let body = concat!(
        "PATH=\"$HOME/.local/bin:$HOME/.claude/local:$HOME/.npm-global/bin:$PATH\"\n",
        "echo \"@home $HOME\"\n",
        "command -v tmux >/dev/null 2>&1 && echo \"@tmux $(tmux -V 2>/dev/null)\"\n",
        "command -v claude >/dev/null 2>&1 && echo \"@claude $(claude --version 2>/dev/null | head -n 1)\"\n",
        "echo @tmux-sessions\n",
        "tmux list-sessions -F \"#{session_name}|||#{session_created}|||#{session_attached}|||#{pane_pid}|||#{pane_current_path}\" 2>/dev/null\n",
        "echo @agents\n",
        "command -v claude >/dev/null 2>&1 && claude agents --json --all </dev/null 2>/dev/null\n",
        "echo @end\n",
    );
    format!("sh -c {}", quote(body))
}

/// How a session is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// A tmux session; [`attach_command`] attaches to it.
    Tmux,
    /// A Claude Code background session (`claude --bg`, agent view); `claude attach`.
    Background,
    /// Claude Code in a plain terminal somewhere else: listed, but cannot be opened from here.
    Other,
}

/// One Claude Code session on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// The tmux session name, or Claude Code's short id for a background session, or
    /// `pid:<n>` for one Labterm cannot open.
    pub id: String,
    pub kind: SessionKind,
    /// Labterm started it (a `labterm-cc-` tmux session).
    pub ours: bool,
    /// Working directory.
    pub cwd: String,
    /// Start time, Unix milliseconds.
    pub started_ms: Option<i64>,
    /// Terminals attached to the tmux session right now.
    pub attached: u32,
    /// Claude Code's name for the conversation, when it has one.
    pub name: Option<String>,
    /// Claude Code is running in it (a tmux session of ours may have ended its `claude`).
    pub claude: bool,
    /// `working`, `blocked`, `done`, `failed` or `stopped` (background sessions).
    pub state: Option<String>,
    /// `busy`, `waiting` or `idle`, while the process is alive.
    pub status: Option<String>,
    /// What a waiting session waits for (`permission prompt`, `input needed`, …).
    pub waiting_for: Option<String>,
}

impl Session {
    /// The session needs the user: a question, an approval, or a blocked task.
    pub fn needs_you(&self) -> bool {
        self.status.as_deref() == Some("waiting") || self.state.as_deref() == Some("blocked")
    }
}

/// What the host has and runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostState {
    /// The login user's home, for `~/` project paths.
    pub home: Option<String>,
    /// `tmux -V`, when tmux is installed.
    pub tmux: Option<String>,
    /// `claude --version`, when Claude Code is installed.
    pub claude: Option<String>,
    /// Newest first; sessions waiting for the user before the rest.
    pub sessions: Vec<Session>,
}

impl HostState {
    /// Sessions working in `project_path` (or below it).
    pub fn in_project(&self, project_path: &str) -> Vec<Session> {
        let root = expand(project_path, self.home.as_deref());
        self.sessions
            .iter()
            .filter(|s| under(&s.cwd, &root))
            .cloned()
            .collect()
    }
}

fn expand(path: &str, home: Option<&str>) -> String {
    let p = match (path.strip_prefix('~'), home) {
        (Some(rest), Some(h)) if rest.is_empty() || rest.starts_with('/') => format!("{h}{rest}"),
        _ => path.to_owned(),
    };
    let t = p.trim_end_matches('/');
    if t.is_empty() { "/".into() } else { t.into() }
}

fn under(cwd: &str, root: &str) -> bool {
    let cwd = cwd.trim_end_matches('/');
    root == "/" || cwd == root || cwd.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}

struct TmuxRow {
    name: String,
    created_ms: Option<i64>,
    attached: u32,
    pid: Option<i64>,
    cwd: String,
}

fn tmux_row(line: &str) -> Option<TmuxRow> {
    // tmux prints control characters as `_`, so the fields are split on `|||`.
    let mut f = line.splitn(5, SEP);
    let name = f.next()?.to_owned();
    if name.is_empty() {
        return None;
    }
    let created_ms = f.next()?.trim().parse::<i64>().ok().map(|s| s * 1000);
    let attached = f.next()?.trim().parse().unwrap_or(0);
    let pid = f.next()?.trim().parse().ok();
    let cwd = f.next().unwrap_or("").to_owned();
    Some(TmuxRow {
        name,
        created_ms,
        attached,
        pid,
        cwd,
    })
}

fn text(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Read [`list_script`]'s output. Missing tools and unexpected JSON are not errors: the
/// state says what is installed, and entries that cannot be read are skipped.
pub fn parse_list(out: &str) -> HostState {
    let mut st = HostState::default();
    let mut rows = Vec::new();
    let mut agents = String::new();
    let mut section = "";
    for line in out.lines() {
        if let Some(h) = line.strip_prefix("@home ") {
            st.home = Some(h.trim().to_owned()).filter(|h| !h.is_empty());
        } else if let Some(v) = line.strip_prefix("@tmux ") {
            st.tmux = Some(v.trim().to_owned());
        } else if let Some(v) = line.strip_prefix("@claude ") {
            st.claude = Some(v.trim().to_owned());
        } else if line == "@tmux-sessions" {
            section = "tmux";
        } else if line == "@agents" {
            section = "agents";
        } else if line == "@end" {
            section = "";
        } else if section == "tmux" {
            rows.extend(tmux_row(line));
        } else if section == "agents" {
            agents.push_str(line);
            agents.push('\n');
        }
    }
    let entries: Vec<Value> = serde_json::from_str::<Value>(agents.trim())
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut claimed = vec![false; entries.len()];
    let pid_of = |e: &Value| e.get("pid").and_then(Value::as_i64);

    for r in rows {
        let ours = r.name.starts_with(SESSION_PREFIX);
        let by_pid = r
            .pid
            .and_then(|p| entries.iter().position(|e| pid_of(e) == Some(p)));
        // tmux runs `claude` through `sh -c`, which usually execs it under the same pid; when
        // it does not, a session of ours still finds its Claude Code by folder.
        let found = by_pid.or_else(|| {
            ours.then(|| {
                entries.iter().enumerate().position(|(i, e)| {
                    !claimed[i]
                        && text(e, "kind").as_deref() == Some("interactive")
                        && text(e, "cwd").as_deref() == Some(r.cwd.as_str())
                })
            })
            .flatten()
        });
        if !ours && found.is_none() {
            continue; // someone's other tmux session, not Claude Code
        }
        let e = found.map(|i| {
            claimed[i] = true;
            &entries[i]
        });
        st.sessions.push(Session {
            id: r.name,
            kind: SessionKind::Tmux,
            ours,
            cwd: e.and_then(|e| text(e, "cwd")).unwrap_or(r.cwd),
            started_ms: r.created_ms,
            attached: r.attached,
            name: e.and_then(|e| text(e, "name")),
            claude: e.is_some(),
            state: e.and_then(|e| text(e, "state")),
            status: e.and_then(|e| text(e, "status")),
            waiting_for: e.and_then(|e| text(e, "waitingFor")),
        });
    }

    for (i, e) in entries.iter().enumerate() {
        if claimed[i] {
            continue;
        }
        let Some(cwd) = text(e, "cwd") else { continue };
        let background = text(e, "kind").as_deref() == Some("background");
        let short = text(e, "id").filter(|id| valid_agent_id(id));
        let (id, kind) = match (background, short) {
            (true, Some(id)) => (id, SessionKind::Background),
            _ => match pid_of(e) {
                Some(p) => (format!("pid:{p}"), SessionKind::Other),
                None => continue, // an ended interactive session: nothing to show
            },
        };
        st.sessions.push(Session {
            id,
            kind,
            ours: false,
            cwd,
            started_ms: e.get("startedAt").and_then(Value::as_i64),
            attached: 0,
            name: text(e, "name"),
            claude: pid_of(e).is_some(),
            state: text(e, "state"),
            status: text(e, "status"),
            waiting_for: text(e, "waitingFor"),
        });
    }

    st.sessions.sort_by(|a, b| {
        b.needs_you()
            .cmp(&a.needs_you())
            .then_with(|| b.started_ms.cmp(&a.started_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    st
}

fn valid_agent_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// A new tmux session name for a project: the prefix, the label as a slug, and a nonce the
/// app draws at random (`labterm-cc-api-server-3f9a1c`).
pub fn session_name(label: &str, nonce: u32) -> String {
    let mut slug = String::new();
    for c in label.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
        if slug.len() >= 24 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    let slug = if slug.is_empty() { "project" } else { slug };
    format!("{SESSION_PREFIX}{slug}-{:06x}", nonce & 0xff_ffff)
}

/// Checks a project folder: absolute or `~/…`, one line, no control characters.
pub fn check_path(path: &str) -> Result<(), Error> {
    let p = path.trim();
    if p.is_empty() {
        return Err(Error("Enter the project's folder on the host.".into()));
    }
    if !(p.starts_with('/') || p == "~" || p.starts_with("~/")) {
        return Err(Error(
            "The folder must be an absolute path (/srv/app) or start with ~/.".into(),
        ));
    }
    if p.len() > 4096 || p.chars().any(char::is_control) {
        return Err(Error(
            "The folder contains characters a path cannot have.".into(),
        ));
    }
    Ok(())
}

/// The folder as a shell word: `~/x` becomes `"$HOME"/'x'` so the remote shell expands it.
fn path_word(path: &str) -> String {
    let p = path.trim();
    match p.strip_prefix('~') {
        Some("") => "\"$HOME\"".into(),
        Some(rest) => format!("\"$HOME\"{}", quote(rest)),
        None => quote(p),
    }
}

fn check_name(name: &str) -> Result<(), Error> {
    let ok = name.starts_with(SESSION_PREFIX)
        && name.len() <= 80
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(Error(format!("Not a Labterm session name: {name}")))
    }
}

/// What to type into a fresh shell on the host to start Claude Code in `path`, in a tmux
/// session `name` (from [`session_name`]). `-A` attaches instead when it already runs.
pub fn start_command(path: &str, name: &str) -> Result<String, Error> {
    check_path(path)?;
    check_name(name)?;
    Ok(format!(
        "tmux new-session -A -s {} -c {} claude",
        quote(name),
        path_word(path)
    ))
}

/// What to type to open `session`, or `None` when Labterm cannot open it (Claude Code in a
/// plain terminal elsewhere).
pub fn attach_command(session: &Session) -> Option<String> {
    match session.kind {
        // `=` makes tmux match the exact name, not a prefix.
        SessionKind::Tmux => Some(format!(
            "tmux attach-session -t {}",
            quote(&format!("={}", session.id))
        )),
        SessionKind::Background if valid_agent_id(&session.id) => {
            Some(format!("claude attach {}", quote(&session.id)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "@home /home/mike\n\
@tmux tmux 3.4\n\
@claude 2.1.320 (Claude Code)\n\
@tmux-sessions\n\
labterm-cc-api-00ab12|||1765280000|||1|||4242|||/home/mike/src/api\n\
work|||1765270000|||0|||999|||/home/mike\n\
labterm-cc-old-000001|||1765200000|||0|||777|||/srv/old\n\
build|||1765290000|||0|||5151|||/home/mike/src/api/web\n\
@agents\n\
[{\"cwd\":\"/home/mike/src/api\",\"kind\":\"interactive\",\"startedAt\":1765280001000,\"pid\":4242,\"status\":\"waiting\",\"waitingFor\":\"permission prompt\",\"name\":\"Fix login\"},\n\
 {\"cwd\":\"/home/mike/src/api/web\",\"kind\":\"interactive\",\"startedAt\":1765290001000,\"pid\":5151,\"status\":\"busy\"},\n\
 {\"cwd\":\"/home/mike/src/api\",\"kind\":\"background\",\"startedAt\":1765100000000,\"id\":\"k3x9\",\"state\":\"done\"},\n\
 {\"cwd\":\"/etc\",\"kind\":\"interactive\",\"startedAt\":1765000000000,\"pid\":31,\"status\":\"idle\"},\n\
 {\"cwd\":\"/tmp\",\"kind\":\"interactive\",\"startedAt\":1765000000000}]\n\
@end\n";

    #[test]
    fn parses_tools_and_sessions() {
        let st = parse_list(OUT);
        assert_eq!(st.home.as_deref(), Some("/home/mike"));
        assert_eq!(st.tmux.as_deref(), Some("tmux 3.4"));
        assert_eq!(st.claude.as_deref(), Some("2.1.320 (Claude Code)"));
        let ids: Vec<_> = st.sessions.iter().map(|s| s.id.as_str()).collect();
        // waiting first, then newest; "work" is not Claude Code; ended interactive dropped
        assert_eq!(
            ids,
            [
                "labterm-cc-api-00ab12",
                "build",
                "labterm-cc-old-000001",
                "k3x9",
                "pid:31"
            ]
        );
        let s = &st.sessions[0];
        assert!(s.ours && s.claude && s.needs_you());
        assert_eq!(s.name.as_deref(), Some("Fix login"));
        assert_eq!(s.waiting_for.as_deref(), Some("permission prompt"));
        assert_eq!(s.attached, 1);
        assert_eq!(s.started_ms, Some(1_765_280_000_000));
        let b = &st.sessions[1];
        assert!(!b.ours && b.claude && b.kind == SessionKind::Tmux);
        let old = &st.sessions[2];
        assert!(
            old.ours && !old.claude,
            "our tmux session whose claude ended"
        );
        assert_eq!(st.sessions[3].kind, SessionKind::Background);
        assert_eq!(st.sessions[4].kind, SessionKind::Other);
    }

    #[test]
    fn missing_tools_and_bad_json() {
        let st = parse_list("@home /root\n@tmux-sessions\n@agents\nnot json\n@end\n");
        assert_eq!(st.tmux, None);
        assert_eq!(st.claude, None);
        assert!(st.sessions.is_empty());
        assert_eq!(parse_list(""), HostState::default());
    }

    #[test]
    fn matches_our_session_by_folder_when_pid_differs() {
        let out = "@tmux-sessions\nlabterm-cc-x-000001|||1|||0|||10|||/srv/x\n@agents\n\
[{\"cwd\":\"/srv/x\",\"kind\":\"interactive\",\"pid\":11,\"status\":\"idle\"}]\n@end\n";
        let st = parse_list(out);
        assert_eq!(st.sessions.len(), 1);
        assert!(st.sessions[0].claude);
        assert_eq!(st.sessions[0].status.as_deref(), Some("idle"));
    }

    #[test]
    fn filters_by_project_folder() {
        let st = parse_list(OUT);
        let ids = |p: &str| -> Vec<String> { st.in_project(p).into_iter().map(|s| s.id).collect() };
        assert_eq!(ids("~/src/api"), ["labterm-cc-api-00ab12", "build", "k3x9"]);
        assert_eq!(ids("/home/mike/src/api/"), ids("~/src/api"));
        assert_eq!(ids("/home/mike/src/ap"), Vec::<String>::new());
        assert_eq!(ids("/srv/old"), ["labterm-cc-old-000001"]);
        assert_eq!(st.in_project("/").len(), st.sessions.len());
    }

    #[test]
    fn names_and_commands() {
        assert_eq!(
            session_name("API server", 0x3f9a1c),
            "labterm-cc-api-server-3f9a1c"
        );
        assert_eq!(session_name("  !!", 1), "labterm-cc-project-000001");
        assert_eq!(
            session_name("a very long project label indeed", 0xffffffff),
            "labterm-cc-a-very-long-project-labe-ffffff"
        );
        let n = session_name("x", 2);
        assert_eq!(
            start_command("/srv/my app", &n).unwrap(),
            "tmux new-session -A -s 'labterm-cc-x-000002' -c '/srv/my app' claude"
        );
        assert_eq!(
            start_command("~/src/it's", &n).unwrap(),
            r#"tmux new-session -A -s 'labterm-cc-x-000002' -c "$HOME"'/src/it'\''s' claude"#
        );
        assert_eq!(
            start_command("~", &n).unwrap(),
            r#"tmux new-session -A -s 'labterm-cc-x-000002' -c "$HOME" claude"#
        );
        assert!(start_command("src/app", &n).is_err());
        assert!(start_command("/srv/a\nrm -rf /", &n).is_err());
        assert!(start_command("/srv", "work; rm -rf /").is_err());
        assert!(start_command("/srv", "work").is_err());
    }

    #[test]
    fn attach_commands() {
        let st = parse_list(OUT);
        let cmd = |id: &str| attach_command(st.sessions.iter().find(|s| s.id == id).unwrap());
        assert_eq!(
            cmd("labterm-cc-api-00ab12").as_deref(),
            Some("tmux attach-session -t '=labterm-cc-api-00ab12'")
        );
        assert_eq!(cmd("k3x9").as_deref(), Some("claude attach 'k3x9'"));
        assert_eq!(cmd("pid:31"), None);
    }

    #[test]
    fn script_is_one_quoted_sh_word() {
        let s = list_script();
        assert!(s.starts_with("sh -c '") && s.ends_with('\''));
        assert!(!s[7..s.len() - 1].contains('\''), "no nested single quotes");
        assert!(s.contains("claude agents --json --all"));
    }
}
