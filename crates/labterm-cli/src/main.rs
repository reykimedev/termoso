//! `labterm` binary.
//!
//! ```text
//! labterm keyd [--config PATH]          run the daemon (systemd: labterm-keyd.service)
//! labterm keyd status [--config PATH]   what the running daemon serves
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
  labterm keyd [--config PATH]          run keyd
  labterm keyd status [--config PATH]   show what keyd serves
  labterm --version";

enum Command {
    Run(PathBuf),
    Status(PathBuf),
    Version,
    Help,
}

fn parse(args: &[String]) -> Result<Command, String> {
    let mut it = args.iter().map(String::as_str);
    match it.next() {
        None | Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("-V" | "--version") => return Ok(Command::Version),
        Some("keyd") => {}
        Some(other) => return Err(format!("unknown command {other:?}")),
    }
    let mut status = false;
    let mut config = PathBuf::from(CONFIG_PATH);
    while let Some(arg) = it.next() {
        match arg {
            "status" if !status => status = true,
            "--config" => {
                config = it.next().ok_or("--config needs a path")?.into();
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(if status {
        Command::Status(config)
    } else {
        Command::Run(config)
    })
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
async fn run(path: PathBuf) -> labterm_cli::Result<()> {
    let cfg = config::load(&path, true)?;
    // Enrolment and the vault sync are the next step of K1; until then
    // keyd runs with no keys and says so in its status.
    let keyd = Keyd::start(cfg, Arc::new(NotEnrolled), default_sink()).await?;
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
        assert!(parse(&args("secret get x")).is_err());
    }
}
