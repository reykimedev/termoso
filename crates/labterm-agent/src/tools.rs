//! The tools the model may call, how their input is checked, and what the app has to do for each.
//!
//! Every tool runs on the host the Agent tab belongs to, over that host's SSH connection: file
//! reads over SFTP, everything else as a command on an exec channel. The model never gets a
//! shell of its own; it asks, and the app decides (see [`crate::gate`]).

use serde::Serialize;
use serde_json::{Value, json};

/// Largest read of one `read_file` call.
pub const MAX_READ: u64 = 256 * 1024;
/// Default and largest `run_command` time budget.
pub const DEFAULT_TIMEOUT_SECS: u32 = 120;
pub const MAX_TIMEOUT_SECS: u32 = 1800;
/// Output kept from a command, per stream (stdout, stderr).
pub const MAX_OUTPUT: usize = 64 * 1024;
/// Time budget of the read-only helper commands (search, git).
const HELPER_TIMEOUT_SECS: u32 = 30;
/// Longest command or pattern the model may send.
const MAX_COMMAND: usize = 16 * 1024;
const MAX_PATH: usize = 4096;

/// What a tool is, for the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Reads files or state, changes nothing.
    Read,
    /// Runs a command the model wrote.
    Command,
}

/// A checked tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
pub enum Call {
    ListDir {
        path: String,
    },
    ReadFile {
        path: String,
        offset: u64,
        limit: u64,
    },
    Search {
        pattern: String,
        path: String,
        glob: Option<String>,
        regex: bool,
    },
    GitStatus,
    GitDiff {
        path: Option<String>,
        staged: bool,
    },
    GitLog {
        path: Option<String>,
        count: u32,
    },
    RunCommand {
        command: String,
        timeout_secs: u32,
    },
}

/// What the app does to carry a call out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Plan {
    /// List a directory over SFTP.
    List { path: String },
    /// Read `len` bytes at `offset` over SFTP (fewer at the end of the file).
    Read { path: String, offset: u64, len: u64 },
    /// Run `command` on an exec channel without a PTY. Stop it after `timeout_secs`; keep at
    /// most `max_output` bytes of stdout and of stderr.
    Exec {
        command: String,
        timeout_secs: u32,
        max_output: usize,
    },
}

/// Where the tools work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Place {
    /// The folder, absolute.
    pub folder: String,
    /// The login's home directory, absolute; for `~/...`.
    pub home: String,
}

impl Call {
    pub fn kind(&self) -> Kind {
        match self {
            Call::RunCommand { .. } => Kind::Command,
            _ => Kind::Read,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Call::ListDir { .. } => "list_dir",
            Call::ReadFile { .. } => "read_file",
            Call::Search { .. } => "search",
            Call::GitStatus => "git_status",
            Call::GitDiff { .. } => "git_diff",
            Call::GitLog { .. } => "git_log",
            Call::RunCommand { .. } => "run_command",
        }
    }

    /// The call as the app carries it out. Paths are resolved against the folder.
    pub fn plan(&self, place: &Place) -> Plan {
        let cd = format!("cd {} && ", quote(&place.folder));
        let helper = |command: String| Plan::Exec {
            command: format!("{cd}{command}"),
            timeout_secs: HELPER_TIMEOUT_SECS,
            max_output: MAX_OUTPUT,
        };
        match self {
            Call::ListDir { path } => Plan::List {
                path: resolve(place, path),
            },
            Call::ReadFile {
                path,
                offset,
                limit,
            } => Plan::Read {
                path: resolve(place, path),
                offset: *offset,
                len: *limit,
            },
            Call::Search {
                pattern,
                path,
                glob,
                regex,
            } => {
                let mode = if *regex { "-E" } else { "-F" };
                let include = glob
                    .as_ref()
                    .map(|g| format!(" --include={}", quote(g)))
                    .unwrap_or_default();
                helper(format!(
                    "grep -rnI --color=never --exclude-dir=.git --exclude-dir=node_modules \
                     --exclude-dir=.ssh --exclude-dir=.gnupg --exclude=.env --exclude='.env.*' \
                     --exclude='*.pem' --exclude='*.key' --exclude='id_*' \
                     -m 50 {mode}{include} -e {} -- {} 2>/dev/null | head -n 300",
                    quote(pattern),
                    quote(&resolve(place, path)),
                ))
            }
            Call::GitStatus => helper("git --no-pager status --porcelain=v1 -b".into()),
            Call::GitDiff { path, staged } => helper(format!(
                "git --no-pager diff{}{}",
                if *staged { " --cached" } else { "" },
                path.as_ref()
                    .map(|p| format!(" -- {}", quote(p)))
                    .unwrap_or_default()
            )),
            Call::GitLog { path, count } => helper(format!(
                "git --no-pager log --oneline --decorate -n {count}{}",
                path.as_ref()
                    .map(|p| format!(" -- {}", quote(p)))
                    .unwrap_or_default()
            )),
            Call::RunCommand {
                command,
                timeout_secs,
            } => Plan::Exec {
                command: format!("{cd}{command}"),
                timeout_secs: *timeout_secs,
                max_output: MAX_OUTPUT,
            },
        }
    }

    /// One line for the transcript and the approval card.
    pub fn summary(&self) -> String {
        match self {
            Call::ListDir { path } => format!("List {path}"),
            Call::ReadFile { path, .. } => format!("Read {path}"),
            Call::Search { pattern, path, .. } => format!("Search \"{pattern}\" in {path}"),
            Call::GitStatus => "git status".into(),
            Call::GitDiff { path, staged } => format!(
                "git diff{}{}",
                if *staged { " --cached" } else { "" },
                path.as_ref().map(|p| format!(" {p}")).unwrap_or_default()
            ),
            Call::GitLog { .. } => "git log".into(),
            Call::RunCommand { command, .. } => command.clone(),
        }
    }
}

/// The tool definitions sent with every request. Fixed order and text, so the prompt cache holds.
pub fn definitions() -> Value {
    let path = |d: &str| json!({"type": "string", "description": d});
    let tools = json!([
        {
            "name": "list_dir",
            "description": "List a directory on the host: name, type and size of each entry.",
            "input_schema": {
                "type": "object",
                "properties": {"path": path("Directory, relative to the working folder or absolute. Default: the working folder.")},
                "additionalProperties": false
            }
        },
        {
            "name": "read_file",
            "description": "Read a text file on the host. Returns at most 256 KiB per call; use offset and limit (bytes) to read a large file in parts.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": path("File, relative to the working folder or absolute."),
                    "offset": {"type": "integer", "minimum": 0, "description": "Byte offset to start at. Default 0."},
                    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_READ, "description": "Bytes to read. Default and maximum 262144."}
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "search",
            "description": "Search file contents under a directory (grep -rn). Skips binary files, .git and node_modules; at most 300 matching lines.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Text to find. A fixed string unless regex is true."},
                    "path": path("Directory or file to search. Default: the working folder."),
                    "glob": {"type": "string", "description": "Only files whose name matches, like *.rs."},
                    "regex": {"type": "boolean", "description": "Treat pattern as an extended regular expression. Default false."}
                },
                "required": ["pattern"],
                "additionalProperties": false
            }
        },
        {
            "name": "git_status",
            "description": "git status of the working folder (branch and changed files).",
            "input_schema": {"type": "object", "properties": {}, "additionalProperties": false}
        },
        {
            "name": "git_diff",
            "description": "git diff of the working folder: unstaged changes, or staged ones with staged=true.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": path("Limit the diff to this path."),
                    "staged": {"type": "boolean", "description": "Show staged changes. Default false."}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "git_log",
            "description": "Recent commits of the working folder, one line each.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": path("Only commits touching this path."),
                    "count": {"type": "integer", "minimum": 1, "maximum": 200, "description": "How many. Default 20."}
                },
                "additionalProperties": false
            }
        },
        {
            "name": "run_command",
            "description": "Run a shell command on the host in the working folder, without a terminal. The user approves each command before it runs and may deny it. Returns exit code, stdout and stderr (64 KiB each at most). Do not start interactive programs or commands that never end.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "The command line."},
                    "timeout_secs": {"type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECS, "description": "Stop the command after this many seconds. Default 120."}
                },
                "required": ["command"],
                "additionalProperties": false
            }
        }
    ]);
    // Inputs stream as they are generated; `parse` checks them, since the API then doesn't.
    let mut tools = tools;
    if let Some(list) = tools.as_array_mut() {
        for t in list {
            t["eager_input_streaming"] = Value::Bool(true);
        }
    }
    tools
}

/// Check a tool call's input against its schema. The error goes back to the model as is.
pub fn parse(name: &str, input: &Value) -> Result<Call, String> {
    let obj = input
        .as_object()
        .ok_or_else(|| "input must be a JSON object".to_string())?;
    let allowed: &[&str] = match name {
        "list_dir" => &["path"],
        "read_file" => &["path", "offset", "limit"],
        "search" => &["pattern", "path", "glob", "regex"],
        "git_status" => &[],
        "git_diff" => &["path", "staged"],
        "git_log" => &["path", "count"],
        "run_command" => &["command", "timeout_secs"],
        _ => return Err(format!("unknown tool {name:?}")),
    };
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("unknown field {k:?}"));
    }
    let call = match name {
        "list_dir" => Call::ListDir {
            path: opt_path(obj, "path")?.unwrap_or_else(|| ".".into()),
        },
        "read_file" => Call::ReadFile {
            path: req_path(obj, "path")?,
            offset: opt_u64(obj, "offset", 0, u64::MAX)?.unwrap_or(0),
            limit: opt_u64(obj, "limit", 1, MAX_READ)?.unwrap_or(MAX_READ),
        },
        "search" => Call::Search {
            pattern: req_text(obj, "pattern", MAX_COMMAND)?,
            path: opt_path(obj, "path")?.unwrap_or_else(|| ".".into()),
            glob: opt_text(obj, "glob", 256)?,
            regex: opt_bool(obj, "regex")?.unwrap_or(false),
        },
        "git_status" => Call::GitStatus,
        "git_diff" => Call::GitDiff {
            path: opt_path(obj, "path")?,
            staged: opt_bool(obj, "staged")?.unwrap_or(false),
        },
        "git_log" => Call::GitLog {
            path: opt_path(obj, "path")?,
            count: opt_u64(obj, "count", 1, 200)?.unwrap_or(20) as u32,
        },
        "run_command" => Call::RunCommand {
            command: req_text(obj, "command", MAX_COMMAND)?,
            timeout_secs: opt_u64(obj, "timeout_secs", 1, MAX_TIMEOUT_SECS as u64)?
                .unwrap_or(DEFAULT_TIMEOUT_SECS as u64) as u32,
        },
        _ => unreachable!(),
    };
    Ok(call)
}

type Obj = serde_json::Map<String, Value>;

fn opt_text(o: &Obj, k: &str, max: usize) -> Result<Option<String>, String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > max {
                Err(format!("{k} is longer than {max} bytes"))
            } else if s.contains('\0') {
                Err(format!("{k} contains a NUL byte"))
            } else if s.trim().is_empty() {
                Err(format!("{k} is empty"))
            } else {
                Ok(Some(s.clone()))
            }
        }
        Some(_) => Err(format!("{k} must be a string")),
    }
}

fn req_text(o: &Obj, k: &str, max: usize) -> Result<String, String> {
    opt_text(o, k, max)?.ok_or_else(|| format!("{k} is required"))
}

fn opt_path(o: &Obj, k: &str) -> Result<Option<String>, String> {
    let p = opt_text(o, k, MAX_PATH)?;
    if p.as_deref().is_some_and(|p| p.contains('\n')) {
        return Err(format!("{k} contains a line break"));
    }
    Ok(p)
}

fn req_path(o: &Obj, k: &str) -> Result<String, String> {
    opt_path(o, k)?.ok_or_else(|| format!("{k} is required"))
}

fn opt_u64(o: &Obj, k: &str, min: u64, max: u64) -> Result<Option<u64>, String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if (min..=max).contains(&n) => Ok(Some(n)),
            _ => Err(format!("{k} must be a whole number from {min} to {max}")),
        },
    }
}

fn opt_bool(o: &Obj, k: &str) -> Result<Option<bool>, String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{k} must be true or false")),
    }
}

/// `path` relative to the folder, `~` to the home directory; absolute paths stay.
pub fn resolve(place: &Place, path: &str) -> String {
    let path = path.trim();
    if path.is_empty() || path == "." {
        return place.folder.clone();
    }
    if path.starts_with('/') {
        return path.to_string();
    }
    if path == "~" {
        return place.home.clone();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return join(&place.home, rest);
    }
    join(&place.folder, path.strip_prefix("./").unwrap_or(path))
}

fn join(dir: &str, rest: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{rest}")
    } else {
        format!("{dir}/{rest}")
    }
}

/// A folder the user typed (`~/src/app`, `/srv`), made absolute with the home directory.
pub fn folder(home: &str, typed: &str) -> String {
    let typed = typed.trim();
    let place = Place {
        folder: home.to_string(),
        home: home.to_string(),
    };
    let p = resolve(&place, typed);
    if p.len() > 1 {
        p.trim_end_matches('/').to_string()
    } else {
        p
    }
}

/// POSIX single quotes; also understood by bash, zsh and fish.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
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

    #[test]
    fn paths_resolve_against_the_folder() {
        let p = place();
        assert_eq!(resolve(&p, "."), "/srv/app");
        assert_eq!(resolve(&p, ""), "/srv/app");
        assert_eq!(resolve(&p, "src/main.rs"), "/srv/app/src/main.rs");
        assert_eq!(resolve(&p, "./README.md"), "/srv/app/README.md");
        assert_eq!(resolve(&p, "/etc/hosts"), "/etc/hosts");
        assert_eq!(resolve(&p, "~"), "/home/mke");
        assert_eq!(resolve(&p, "~/.bashrc"), "/home/mke/.bashrc");
        assert_eq!(folder("/home/mke", "~/src/app/"), "/home/mke/src/app");
        assert_eq!(folder("/home/mke", ""), "/home/mke");
        assert_eq!(folder("/home/mke", "/"), "/");
    }

    #[test]
    fn quoting_survives_quotes() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("$(rm -rf /)"), "'$(rm -rf /)'");
    }

    #[test]
    fn inputs_are_checked() {
        assert_eq!(
            parse("read_file", &json!({"path": "a.txt"})).unwrap(),
            Call::ReadFile {
                path: "a.txt".into(),
                offset: 0,
                limit: MAX_READ
            }
        );
        assert!(parse("read_file", &json!({})).is_err());
        assert!(parse("read_file", &json!({"path": "a", "limit": 0})).is_err());
        assert!(parse("read_file", &json!({"path": "a", "limit": MAX_READ + 1})).is_err());
        assert!(parse("read_file", &json!({"path": "a\nb"})).is_err());
        assert!(parse("read_file", &json!({"path": "a", "mode": "w"})).is_err());
        assert!(parse("list_dir", &json!("x")).is_err());
        assert!(parse("rm", &json!({})).is_err());
        assert_eq!(
            parse("list_dir", &json!({})).unwrap(),
            Call::ListDir { path: ".".into() }
        );
        assert_eq!(
            parse("run_command", &json!({"command": "make test"})).unwrap(),
            Call::RunCommand {
                command: "make test".into(),
                timeout_secs: DEFAULT_TIMEOUT_SECS
            }
        );
        assert!(parse("run_command", &json!({"command": "  "})).is_err());
        assert!(
            parse(
                "run_command",
                &json!({"command": "x", "timeout_secs": 99999})
            )
            .is_err()
        );
        assert!(parse("run_command", &json!({"command": 5})).is_err());
    }

    #[test]
    fn plans_quote_what_the_model_wrote() {
        let p = place();
        let Plan::Exec { command, .. } = parse(
            "search",
            &json!({"pattern": "it's $(x)", "path": "src", "glob": "*.rs"}),
        )
        .unwrap()
        .plan(&p) else {
            panic!()
        };
        assert!(command.starts_with("cd '/srv/app' && grep "));
        assert!(command.contains(r"-e 'it'\''s $(x)'"));
        assert!(command.contains("--include='*.rs'"));
        assert!(command.contains("-- '/srv/app/src'"));
        assert!(command.contains(" -F "));

        let Plan::Exec {
            command,
            timeout_secs,
            ..
        } = parse(
            "run_command",
            &json!({"command": "ls -la", "timeout_secs": 5}),
        )
        .unwrap()
        .plan(&p)
        else {
            panic!()
        };
        assert_eq!(command, "cd '/srv/app' && ls -la");
        assert_eq!(timeout_secs, 5);

        assert_eq!(
            parse(
                "read_file",
                &json!({"path": "x", "offset": 10, "limit": 20})
            )
            .unwrap()
            .plan(&p),
            Plan::Read {
                path: "/srv/app/x".into(),
                offset: 10,
                len: 20
            }
        );
    }

    #[test]
    fn every_definition_parses_with_its_required_fields() {
        let defs = definitions();
        for d in defs.as_array().unwrap() {
            let name = d["name"].as_str().unwrap();
            assert_eq!(d["eager_input_streaming"], true);
            let mut input = serde_json::Map::new();
            for r in d["input_schema"]["required"]
                .as_array()
                .cloned()
                .unwrap_or_default()
            {
                input.insert(r.as_str().unwrap().into(), json!("x"));
            }
            parse(name, &Value::Object(input)).unwrap();
        }
    }
}
