//! Tool results as the model reads them.

use serde::Deserialize;

/// One directory entry, as the app's SFTP layer reports it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct DirEntry {
    pub name: String,
    /// `dir`, `file`, `link` or anything else.
    pub kind: String,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Entries shown of one directory.
const MAX_ENTRIES: usize = 1000;

pub fn listing(path: &str, mut entries: Vec<DirEntry>) -> String {
    entries.retain(|e| e.name != "." && e.name != "..");
    entries.sort_by(|a, b| (a.kind != "dir", &a.name).cmp(&(b.kind != "dir", &b.name)));
    let total = entries.len();
    let mut out = format!("{path} ({total} entries)\n");
    for e in entries.iter().take(MAX_ENTRIES) {
        match e.kind.as_str() {
            "dir" => out.push_str(&format!("{}/\n", e.name)),
            "link" => out.push_str(&format!("{}@\n", e.name)),
            _ => match e.size {
                Some(s) => out.push_str(&format!("{}  {}\n", e.name, size(s))),
                None => out.push_str(&format!("{}\n", e.name)),
            },
        }
    }
    if total > MAX_ENTRIES {
        out.push_str(&format!("... {} more not shown\n", total - MAX_ENTRIES));
    }
    out
}

fn size(n: u64) -> String {
    match n {
        n if n < 1024 => format!("{n} B"),
        n if n < 1024 * 1024 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{:.1} MiB", n as f64 / 1024.0 / 1024.0),
    }
}

/// A file part read at `offset`; `total` is the file's size when known.
pub fn file(path: &str, offset: u64, data: &[u8], total: Option<u64>) -> String {
    if data.iter().take(8192).any(|&b| b == 0) {
        return format!(
            "{path} looks like a binary file ({} bytes); not shown.",
            total.unwrap_or(data.len() as u64)
        );
    }
    let text = String::from_utf8_lossy(data);
    let end = offset + data.len() as u64;
    let whole = offset == 0 && total.is_none_or(|t| t == end);
    if whole {
        if text.is_empty() {
            format!("{path} is empty.")
        } else {
            text.into_owned()
        }
    } else {
        let of = total.map(|t| format!(" of {t}")).unwrap_or_default();
        format!("[{path}: bytes {offset}-{end}{of}]\n{text}")
    }
}

/// What came back from a command.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct ExecOutput {
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub signal: Option<String>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    /// Output past the limit was dropped.
    #[serde(default)]
    pub truncated: bool,
    /// Stopped after its time budget.
    #[serde(default)]
    pub timed_out: bool,
}

impl ExecOutput {
    /// Build from raw bytes, keeping at most `max` bytes of each stream.
    pub fn from_bytes(
        exit_code: Option<i64>,
        stdout: &[u8],
        stderr: &[u8],
        max: usize,
        timed_out: bool,
    ) -> Self {
        let cut = |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(max)]).into_owned();
        Self {
            exit_code,
            signal: None,
            stdout: cut(stdout),
            stderr: cut(stderr),
            truncated: stdout.len() > max || stderr.len() > max,
            timed_out,
        }
    }

    /// Whether the model should see this as a failure.
    pub fn failed(&self) -> bool {
        self.timed_out || self.exit_code.is_some_and(|c| c != 0) || self.signal.is_some()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        match (&self.exit_code, &self.signal) {
            _ if self.timed_out => out.push_str("Stopped: the command ran out of time.\n"),
            (Some(c), _) => out.push_str(&format!("Exit code {c}\n")),
            (None, Some(s)) => out.push_str(&format!("Killed by signal {s}\n")),
            (None, None) => out.push_str("No exit code (connection closed)\n"),
        }
        if !self.stdout.is_empty() {
            out.push_str("--- stdout ---\n");
            out.push_str(&self.stdout);
            if !self.stdout.ends_with('\n') {
                out.push('\n');
            }
        }
        if !self.stderr.is_empty() {
            out.push_str("--- stderr ---\n");
            out.push_str(&self.stderr);
            if !self.stderr.ends_with('\n') {
                out.push('\n');
            }
        }
        if self.stdout.is_empty() && self.stderr.is_empty() {
            out.push_str("(no output)\n");
        }
        if self.truncated {
            out.push_str("[output cut off at 64 KiB per stream]\n");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_sorts_dirs_first() {
        let l = listing(
            "/srv",
            vec![
                DirEntry {
                    name: "b.txt".into(),
                    kind: "file".into(),
                    size: Some(2048),
                },
                DirEntry {
                    name: "src".into(),
                    kind: "dir".into(),
                    size: None,
                },
                DirEntry {
                    name: "..".into(),
                    kind: "dir".into(),
                    size: None,
                },
            ],
        );
        assert_eq!(l, "/srv (2 entries)\nsrc/\nb.txt  2.0 KiB\n");
    }

    #[test]
    fn files_show_their_range_when_partial() {
        assert_eq!(file("a", 0, b"hi\n", Some(3)), "hi\n");
        assert_eq!(file("a", 0, b"", Some(0)), "a is empty.");
        assert_eq!(file("a", 0, b"he", Some(10)), "[a: bytes 0-2 of 10]\nhe");
        assert!(file("a", 0, b"\x7fELF\0\0", Some(6)).contains("binary"));
    }

    #[test]
    fn exec_output_is_capped_and_rendered() {
        let o = ExecOutput::from_bytes(Some(1), b"abcdef", b"", 3, false);
        assert!(o.truncated && o.failed());
        assert_eq!(
            o.render(),
            "Exit code 1\n--- stdout ---\nabc\n[output cut off at 64 KiB per stream]\n"
        );
        let t = ExecOutput {
            timed_out: true,
            ..Default::default()
        };
        assert!(t.render().starts_with("Stopped"));
        assert!(t.render().contains("(no output)"));
    }
}
