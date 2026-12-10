//! `labterm` binary.
//!
//! ```text
//! labterm keyd [--config PATH]               run the daemon (systemd: labterm-keyd.service)
//! labterm keyd enrol FILE [--config PATH]    store the enrolment file from the cabinet
//! labterm keyd status [--config PATH]        what the running daemon serves
//! labterm secret get NAME [--config PATH]    print a secret keyd hands this caller
//! labterm --version
//! ```
//!
//! Config comes from `/etc/labterm/keyd.toml` (root-owned) or `--config`;
//! nothing from the environment except `RUST_LOG`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use labterm_cli::config::{self, CONFIG_PATH};
use labterm_cli::keyd::{Keyd, NotEnrolled, default_sink};
use labterm_cli::status;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:
  labterm keyd [--config PATH]              run keyd
  labterm keyd enrol FILE [--config PATH]   store the enrolment file from the cabinet
  labterm keyd status [--config PATH]       show what keyd serves
  labterm secret get NAME [--config PATH]   print a secret keyd allows this caller
  labterm --version";

enum Command {
    Run(PathBuf),
    Enrol(PathBuf, PathBuf),
    Status(PathBuf),
    SecretGet(String, PathBuf),
    Version,
    Help,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let mut it = args.iter().map(String::as_str);
    match it.next() {
        None | Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("-V" | "--version") => return Ok(Command::Version),
        Some("keyd") => {}
        Some("secret") => return parse_secret(it),
        Some(other) => return Err(format!("unknown command {other:?}")),
    }
    let mut status = false;
    let mut enrol: Option<PathBuf> = None;
    let mut config = PathBuf::from(CONFIG_PATH);
    while let Some(arg) = it.next() {
        match arg {
            "status" if !status && enrol.is_none() => status = true,
            "enrol" | "enroll" if !status && enrol.is_none() => {
                enrol = Some(it.next().ok_or("enrol needs the enrolment file")?.into());
            }
            "--config" => {
                config = it.next().ok_or("--config needs a path")?.into();
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(match (status, enrol) {
        (true, _) => Command::Status(config),
        (_, Some(file)) => Command::Enrol(file, config),
        _ => Command::Run(config),
    })
}

fn parse_secret<'a>(mut it: impl Iterator<Item = &'a str>) -> Result<Command, String> {
    if it.next() != Some("get") {
        return Err("usage: labterm secret get NAME".into());
    }
    let mut name: Option<String> = None;
    let mut config = PathBuf::from(CONFIG_PATH);
    while let Some(arg) = it.next() {
        match arg {
            "--config" => config = it.next().ok_or("--config needs a path")?.into(),
            "-h" | "--help" => return Ok(Command::Help),
            other if name.is_none() && !other.starts_with('-') => name = Some(other.into()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(Command::SecretGet(
        name.ok_or("secret get needs a name")?,
        config,
    ))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("labterm: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = match command {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Version => {
            println!("labterm {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Status(path) => config::load(&path, false).and_then(|cfg| {
            print!("{}", status::read(&cfg.status_file())?.render());
            Ok(())
        }),
        Command::Enrol(file, path) => enrol(&file, &path),
        Command::SecretGet(name, path) => secret_get(&name, &path).await,
        Command::Run(path) => run(path).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("labterm: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn enrol(file: &std::path::Path, path: &std::path::Path) -> labterm_cli::Result<()> {
    let cfg = config::load(path, true)?;
    let e = labterm_cli::enrol::enrol(file, &cfg.enrolment_file())?;
    println!(
        "enrolled keyd device {} for vault {}; {} deleted.\nRestart keyd: systemctl restart labterm-keyd",
        e.keyd_id,
        e.vault_id,
        file.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn enrol(_file: &std::path::Path, _path: &std::path::Path) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

/// Print the value exactly as stored, with no newline added, so
/// `$(labterm secret get x)` and pipes see the value itself.
#[cfg(unix)]
async fn secret_get(name: &str, path: &std::path::Path) -> labterm_cli::Result<()> {
    use std::io::Write;
    // Callers are not root: the config only tells where the socket is.
    let cfg = config::load(path, false)?;
    let value = labterm_cli::secrets::get(&cfg.secret_socket(), name).await?;
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_bytes())?;
    out.flush()?;
    Ok(())
}

#[cfg(not(unix))]
async fn secret_get(_name: &str, _path: &std::path::Path) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

#[cfg(unix)]
async fn run(path: PathBuf) -> labterm_cli::Result<()> {
    let cfg = config::load(&path, true)?;
    let source: Arc<dyn labterm_cli::keyd::KeySource> =
        match labterm_cli::enrol::load(&cfg.enrolment_file())? {
            Some(e) => labterm_cli::vault::VaultSource::new(e)?,
            None => Arc::new(NotEnrolled),
        };
    let keyd = Keyd::start(cfg, source, default_sink()).await?;
    tracing::info!(socket = keyd.socket(), "labterm keyd running");
    keyd.run_until_stopped().await
}

#[cfg(not(unix))]
async fn run(_path: PathBuf) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_commands() {
        assert!(
            matches!(parse(&args("keyd")), Ok(Command::Run(p)) if p.as_os_str() == CONFIG_PATH)
        );
        assert!(
            matches!(parse(&args("keyd status --config /tmp/k.toml")), Ok(Command::Status(p)) if p.as_os_str() == "/tmp/k.toml")
        );
        assert!(matches!(parse(&args("--version")), Ok(Command::Version)));
        assert!(matches!(parse(&args("")), Ok(Command::Help)));
        assert!(parse(&args("keyd status status")).is_err());
        assert!(parse(&args("keyd --config")).is_err());
        assert!(
            matches!(parse(&args("secret get gitsync-token")), Ok(Command::SecretGet(n, p)) if n == "gitsync-token" && p.as_os_str() == CONFIG_PATH)
        );
        assert!(parse(&args("secret get")).is_err());
        assert!(parse(&args("secret put x")).is_err());
        assert!(parse(&args("secret get a b")).is_err());
        assert!(
            matches!(parse(&args("keyd enrol /tmp/e.json")), Ok(Command::Enrol(f, _)) if f.as_os_str() == "/tmp/e.json")
        );
        assert!(parse(&args("keyd enrol")).is_err());
        assert!(parse(&args("keyd status enrol /tmp/e.json")).is_err());
    }
}
