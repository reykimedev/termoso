//! `labterm` binary.
//!
//! ```text
//! labterm keyd [--config PATH]               run the daemon (systemd: labterm-keyd.service)
//! labterm keyd enrol FILE [--seal S] [--config PATH]
//!                                            seal and store the enrolment file from the cabinet
//! labterm keyd seal [--seal S] [--config PATH]
//!                                            seal an enrolment stored as a plain file
//! labterm keyd unlock [--seal S] [--config PATH]
//!                                            recovery code on stdin: seal the enrolment again
//! labterm keyd recovery [--config PATH]      make a new recovery code
//! labterm keyd status [--config PATH]        what the running daemon serves
//! labterm secret get NAME [--config PATH]    print a secret keyd hands this caller
//! labterm --version
//! ```
//!
//! Config comes from `/etc/labterm/keyd.toml` (root-owned) or `--config`;
//! nothing from the environment except `RUST_LOG` and systemd's
//! `CREDENTIALS_DIRECTORY` (where `LoadCredentialEncrypted=` puts the
//! opened enrolment).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use labterm_cli::config::{self, CONFIG_PATH};
use labterm_cli::keyd::{Keyd, NotEnrolled, default_sink};
use labterm_cli::seal::{Creds, Paths, Seal};
use labterm_cli::status;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "usage:
  labterm keyd [--config PATH]              run keyd
  labterm keyd enrol FILE [--seal S] [--config PATH]
                                            seal and store the enrolment file from the cabinet
  labterm keyd seal [--seal S] [--config PATH]
                                            seal an enrolment stored as a plain file
  labterm keyd unlock [--seal S] [--config PATH]
                                            read the recovery code from stdin and seal
                                            the enrolment again (after a TPM change)
  labterm keyd recovery [--config PATH]     make a new recovery code (the old one stops working)
  labterm keyd status [--config PATH]       show what keyd serves
  labterm secret get NAME [--config PATH]   print a secret keyd allows this caller
  labterm --version

  --seal tpm2 | host+tpm2 | host | none: what systemd-creds seals the enrolment
  with. Default: host+tpm2 in a VM, tpm2 on hardware. host and none leave it
  readable from a copy of the disk.";

enum Command {
    Run(PathBuf),
    Enrol(PathBuf, Seal, PathBuf),
    Seal(Seal, PathBuf),
    Unlock(Seal, PathBuf),
    Recovery(PathBuf),
    Status(PathBuf),
    SecretGet(String, PathBuf),
    Version,
    Help,
}

/// `default_seal` is asked only when `--seal` is missing where it applies.
fn parse(args: &[String], default_seal: fn() -> Seal) -> Result<Command, String> {
    let mut it = args.iter().map(String::as_str);
    match it.next() {
        None | Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("-V" | "--version") => return Ok(Command::Version),
        Some("keyd") => {}
        Some("secret") => return parse_secret(it),
        Some(other) => return Err(format!("unknown command {other:?}")),
    }
    #[derive(PartialEq)]
    enum Sub {
        Run,
        Status,
        Enrol(PathBuf),
        Seal,
        Unlock,
        Recovery,
    }
    let mut sub = Sub::Run;
    let mut seal: Option<Seal> = None;
    let mut config = PathBuf::from(CONFIG_PATH);
    while let Some(arg) = it.next() {
        match arg {
            "status" if sub == Sub::Run => sub = Sub::Status,
            "seal" if sub == Sub::Run => sub = Sub::Seal,
            "unlock" if sub == Sub::Run => sub = Sub::Unlock,
            "recovery" if sub == Sub::Run => sub = Sub::Recovery,
            "enrol" | "enroll" if sub == Sub::Run => {
                sub = Sub::Enrol(it.next().ok_or("enrol needs the enrolment file")?.into());
            }
            "--seal" if seal.is_none() => {
                seal = Some(Seal::parse(it.next().ok_or("--seal needs a value")?)?);
            }
            "--config" => {
                config = it.next().ok_or("--config needs a path")?.into();
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if seal.is_some() && matches!(sub, Sub::Run | Sub::Status | Sub::Recovery) {
        return Err("--seal goes with enrol, seal or unlock".into());
    }
    let needs_seal = matches!(sub, Sub::Enrol(_) | Sub::Seal | Sub::Unlock);
    let seal = match seal {
        Some(s) => s,
        None if needs_seal => default_seal(),
        None => Seal::Tpm2,
    };
    Ok(match sub {
        Sub::Run => Command::Run(config),
        Sub::Status => Command::Status(config),
        Sub::Enrol(file) => Command::Enrol(file, seal, config),
        Sub::Seal => Command::Seal(seal, config),
        Sub::Unlock => Command::Unlock(seal, config),
        Sub::Recovery => Command::Recovery(config),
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
    let command = match parse(&args, Seal::for_this_host) {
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
        Command::Enrol(file, how, path) => enrol(&file, how, &path),
        Command::Seal(how, path) => seal(how, &path),
        Command::Unlock(how, path) => unlock(how, &path),
        Command::Recovery(path) => recovery(&path),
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
fn enrol(file: &std::path::Path, how: Seal, path: &std::path::Path) -> labterm_cli::Result<()> {
    let cfg = config::load(path, true)?;
    let paths = Paths::in_dir(&cfg.keyd.state_dir);
    let done = labterm_cli::enrol::enrol(file, &paths, how, &Creds::default())?;
    println!(
        "enrolled keyd device {} for vault {}; {} deleted.",
        done.enrolment.keyd_id,
        done.enrolment.vault_id,
        file.display()
    );
    after_store(
        how,
        &paths,
        done.recovery_code.as_deref().map(String::as_str),
    );
    Ok(())
}

#[cfg(unix)]
fn seal(how: Seal, path: &std::path::Path) -> labterm_cli::Result<()> {
    let cfg = config::load(path, true)?;
    let paths = Paths::in_dir(&cfg.keyd.state_dir);
    let done = labterm_cli::enrol::seal_existing(&paths, how, &Creds::default())?;
    println!(
        "sealed the enrolment of keyd device {} with {}; no plain copy is left in {}.",
        done.enrolment.keyd_id,
        how.as_str(),
        cfg.keyd.state_dir.display()
    );
    after_store(
        how,
        &paths,
        done.recovery_code.as_deref().map(String::as_str),
    );
    Ok(())
}

/// The recovery code comes on stdin, never as an argument, so it stays out
/// of the process list and the shell history.
#[cfg(unix)]
fn unlock(how: Seal, path: &std::path::Path) -> labterm_cli::Result<()> {
    use std::io::{BufRead, IsTerminal};
    let cfg = config::load(path, true)?;
    let paths = Paths::in_dir(&cfg.keyd.state_dir);
    if std::io::stdin().is_terminal() {
        eprintln!("Recovery code (LTKR-...):");
    }
    let mut code = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut code)?;
    let e = labterm_cli::enrol::unlock(&paths, &code, how, &Creds::default())?;
    println!(
        "unlocked keyd device {} and sealed it again with {}.",
        e.keyd_id,
        how.as_str()
    );
    after_store(how, &paths, None);
    Ok(())
}

#[cfg(unix)]
fn recovery(path: &std::path::Path) -> labterm_cli::Result<()> {
    let cfg = config::load(path, true)?;
    let paths = Paths::in_dir(&cfg.keyd.state_dir);
    let done = labterm_cli::enrol::new_recovery(&paths, &Creds::default())?;
    println!(
        "new recovery code for keyd device {}; the old one no longer works.",
        done.enrolment.keyd_id
    );
    if let Some(code) = done.recovery_code.as_deref() {
        print_code(code);
    }
    Ok(())
}

#[cfg(unix)]
fn print_code(code: &str) {
    println!(
        "\nRecovery code (shown once):\n\n    {code}\n\n\
         Keep it as a secret in your own vault, not in the automation vault.\n\
         If the TPM stops opening the enrolment, run `labterm keyd unlock` and paste it.\n"
    );
}

#[cfg(unix)]
fn after_store(how: Seal, paths: &Paths, code: Option<&str>) {
    if let Some(code) = code {
        print_code(code);
    }
    if how != Seal::None {
        println!(
            "The unit needs: LoadCredentialEncrypted={}:{}",
            labterm_cli::seal::CREDENTIAL_NAME,
            paths.sealed.display()
        );
        println!(
            "With the labterm-keyd package: sudo install -D -m 644 \
             /usr/share/labterm-keyd/enrolment.conf \
             /etc/systemd/system/labterm-keyd.service.d/enrolment.conf \
             && sudo systemctl daemon-reload"
        );
    }
    if let Some(w) = how.warning() {
        eprintln!("{w}");
    }
    if how != Seal::None && labterm_cli::seal::is_vm() {
        eprintln!("{}", labterm_cli::seal::VM_BACKUP_NOTE);
    }
    println!("Restart keyd: systemctl restart labterm-keyd");
}

#[cfg(not(unix))]
fn enrol(_file: &std::path::Path, _how: Seal, _path: &std::path::Path) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

#[cfg(not(unix))]
fn seal(_how: Seal, _path: &std::path::Path) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

#[cfg(not(unix))]
fn unlock(_how: Seal, _path: &std::path::Path) -> labterm_cli::Result<()> {
    Err(labterm_cli::Error::Config("keyd runs on Linux only".into()))
}

#[cfg(not(unix))]
fn recovery(_path: &std::path::Path) -> labterm_cli::Result<()> {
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
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    let paths = Paths::in_dir(&cfg.keyd.state_dir);
    let source: Arc<dyn labterm_cli::keyd::KeySource> =
        match labterm_cli::enrol::load(&paths, credentials.as_deref(), &Creds::default())? {
            Some(stored) => {
                if stored.protection == labterm_cli::seal::Protection::Plain {
                    tracing::warn!(
                        "the enrolment is a plain file; seal it with `labterm keyd seal`"
                    );
                }
                labterm_cli::vault::VaultSource::from_stored(stored)?
            }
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

    /// Tests see hardware: no `--seal` means `tpm2`.
    fn parse(args: &[String]) -> Result<Command, String> {
        super::parse(args, || Seal::Tpm2)
    }

    #[test]
    fn vm_default_is_host_and_tpm() {
        assert!(matches!(
            super::parse(&args("keyd enrol /tmp/e.json"), || Seal::HostTpm2),
            Ok(Command::Enrol(_, Seal::HostTpm2, _))
        ));
        assert!(matches!(
            super::parse(&args("keyd seal --seal tpm2"), || Seal::HostTpm2),
            Ok(Command::Seal(Seal::Tpm2, _))
        ));
        assert_eq!(Seal::default_for(true), Seal::HostTpm2);
        assert_eq!(Seal::default_for(false), Seal::Tpm2);
    }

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
            matches!(parse(&args("keyd enrol /tmp/e.json")), Ok(Command::Enrol(f, Seal::Tpm2, _)) if f.as_os_str() == "/tmp/e.json")
        );
        assert!(matches!(
            parse(&args("keyd enrol /tmp/e.json --seal host+tpm2")),
            Ok(Command::Enrol(_, Seal::HostTpm2, _))
        ));
        assert!(matches!(
            parse(&args("keyd seal --seal host")),
            Ok(Command::Seal(Seal::Host, _))
        ));
        assert!(matches!(
            parse(&args("keyd seal")),
            Ok(Command::Seal(Seal::Tpm2, _))
        ));
        assert!(parse(&args("keyd enrol /tmp/e.json --seal tpm")).is_err());
        assert!(parse(&args("keyd --seal none")).is_err());
        assert!(parse(&args("keyd status --seal none")).is_err());
        assert!(parse(&args("keyd seal enrol /tmp/e.json")).is_err());
        assert!(matches!(
            parse(&args("keyd unlock --seal host+tpm2")),
            Ok(Command::Unlock(Seal::HostTpm2, _))
        ));
        assert!(matches!(
            parse(&args("keyd recovery")),
            Ok(Command::Recovery(_))
        ));
        assert!(parse(&args("keyd recovery --seal tpm2")).is_err());
        assert!(
            parse(&args("keyd unlock LTKR-00")).is_err(),
            "never as an argument"
        );
        assert!(parse(&args("keyd enrol")).is_err());
        assert!(parse(&args("keyd status enrol /tmp/e.json")).is_err());
    }
}
