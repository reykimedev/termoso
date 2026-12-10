//! Forced command on AI agent users' keys (set by `labterm-keys`). Reads
//! `SSH_ORIGINAL_COMMAND`, decides by the user's mode in
//! `/etc/labterm/host.toml`, logs to syslog and runs it.
//!
//! The config path is fixed and the child gets a clean environment: the SSH
//! client can set some variables (`AcceptEnv`), and none of them may steer
//! this program or what it runs.

use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use labterm_crypto::ticket::TicketAction;
use labterm_host::config::{CONFIG_PATH, Config, owned_safely, root_owned};
use labterm_host::keys::{Cache, agent_fresh, verify};
use labterm_host::shell::{Plan, auth_info_key, check_ticket, plan, spend_nonce};
use labterm_host::{Error, now, passwd, syslog};
use sha2::{Digest, Sha256};

const TAG: &str = "labterm-agent";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn refuse(user: &str, why: &str) -> ExitCode {
    syslog::log(TAG, &format!("user={user} refused: {why}"));
    eprintln!("labterm-agent-shell: {why}");
    ExitCode::from(126)
}

fn base_command(program: &Path, user: &passwd::Passwd) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", PATH)
        .env("HOME", &user.home)
        .env("USER", &user.name)
        .env("LOGNAME", &user.name)
        .env("LANG", "C.UTF-8")
        .current_dir(&user.home)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    c
}

/// No setuid program (sudo, su, pkexec, ...) can raise the child's
/// privileges. For `checks` and `read` this holds even if sudoers or a
/// setuid bug would allow more.
fn no_new_privs(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: prctl is async-signal-safe and touches no memory of ours.
    unsafe {
        c.pre_exec(|| {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
}

/// The key this session logged in with, from sshd's `ExposeAuthInfo` file.
/// sshd writes that file as this user under `/tmp`; a file that isn't ours
/// (the `agent` user can write `/tmp` too) or is a link is not trusted.
fn session_key(uid: u32) -> Result<String, Error> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let path = std::env::var("SSH_USER_AUTH")
        .map_err(|_| Error::Refused("no SSH_USER_AUTH: set ExposeAuthInfo yes".into()))?;
    if !path.starts_with("/tmp/sshauth.") || path.contains("/..") {
        return Err(Error::Refused("unexpected SSH_USER_AUTH path".into()));
    }
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| Error::Refused(format!("SSH_USER_AUTH: {e}")))?;
    let m = f.metadata().map_err(|e| Error::Io(e.to_string()))?;
    if !m.is_file() || m.nlink() != 1 || !owned_safely(m.uid(), m.mode(), false, uid) {
        return Err(Error::Refused("SSH_USER_AUTH file is not sshd's".into()));
    }
    let mut text = String::new();
    f.by_ref()
        .take(16 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| Error::Io(e.to_string()))?;
    auth_info_key(&text).ok_or_else(|| Error::Refused("session did not log in with one key".into()))
}

fn exit_code(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(c), _) => u8::try_from(c).unwrap_or(1),
        (None, Some(s)) => u8::try_from(128 + s).unwrap_or(255),
        _ => 1,
    }
}

fn main() -> ExitCode {
    // SAFETY: getuid has no preconditions and can't fail.
    let uid = unsafe { libc::getuid() };
    let pw_file = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let Some(user) = passwd::by_uid(&pw_file, uid) else {
        return refuse(&uid.to_string(), "unknown user");
    };
    let cfg = match Config::load_trusted(Path::new(CONFIG_PATH)) {
        Ok(c) => c,
        Err(e) => return refuse(&user.name, &e.to_string()),
    };
    let (Some(agent), Some(mode)) = (cfg.agent.clone(), cfg.agent_mode(&user.name)) else {
        return refuse(&user.name, "not an agent user");
    };
    let original = std::env::var("SSH_ORIGINAL_COMMAND").ok();
    let p = match plan(&agent, mode, original.as_deref()) {
        Ok(p) => p,
        Err(e) => return refuse(&user.name, &e.to_string()),
    };

    let mut cmd = match &p {
        Plan::Check { program, args } => {
            if !program.is_file() || !root_owned(program) || !root_owned(&agent.checks_dir) {
                return refuse(&user.name, "not an allowlisted check");
            }
            syslog::log(
                TAG,
                &format!("user={} mode=checks run={}", user.name, program.display()),
            );
            let mut c = base_command(program, &user);
            c.args(args);
            no_new_privs(&mut c);
            c
        }
        Plan::Read { command } => {
            syslog::log_command(
                TAG,
                &format!(
                    "user={} mode=read sha256={}",
                    user.name,
                    hex(&Sha256::digest(command.as_bytes()))
                ),
                command,
            );
            let mut c = base_command(Path::new("/bin/sh"), &user);
            c.arg("-c").arg(command);
            no_new_privs(&mut c);
            c
        }
        Plan::Write { command, ticket } => {
            // The signer's identity comes from the verified login log the
            // last login's labterm-keys run cached, under the same age rules.
            let t = now();
            let state = Cache::load(&Cache::path(&cfg))
                .ok_or_else(|| Error::Answer("no verified answer".into()))
                .and_then(|c| {
                    let v = verify(&cfg, &c.pin, &c.answer, &Default::default(), t)?;
                    if agent_fresh(&agent, &v, c.fetched_at, t) {
                        Ok(v.state)
                    } else {
                        Err(Error::Answer("no recent verified answer".into()))
                    }
                });
            let state = match state {
                Ok(s) => s,
                Err(e) => return refuse(&user.name, &e.to_string()),
            };
            let key = match session_key(uid) {
                Ok(k) => k,
                Err(e) => return refuse(&user.name, &e.to_string()),
            };
            if let Err(e) = check_ticket(&cfg, &state, &user.name, &key, command, ticket, t) {
                return refuse(&user.name, &e.to_string());
            }
            if let Err(e) = spend_nonce(&agent.nonce_dir, &ticket.nonce) {
                return refuse(&user.name, &e.to_string());
            }
            let TicketAction::Shell { sha256 } = &ticket.action;
            syslog::log_command(
                TAG,
                &format!(
                    "user={} mode=write key={key} agent={} signer={} ticket={} sha256={}",
                    user.name,
                    ticket.agent,
                    ticket.signer,
                    hex(&ticket.nonce),
                    hex(sha256)
                ),
                command,
            );
            let mut c = base_command(&agent.sudo, &user);
            c.args(["-n", "--", "/bin/sh", "-c"]).arg(command);
            // The ticket signs the command, not the session's input: a
            // ticket for `sh` or `tee` must not run whatever arrives on stdin.
            c.stdin(Stdio::null());
            c
        }
    };

    match cmd.status() {
        Ok(status) => {
            let code = exit_code(status);
            syslog::log(TAG, &format!("user={} exit={code}", user.name));
            ExitCode::from(code)
        }
        Err(e) => refuse(&user.name, &format!("could not start: {e}")),
    }
}
