//! sshd `AuthorizedKeysCommand`:
//!
//! ```text
//! AuthorizedKeysCommand /usr/local/bin/labterm-keys %u
//! AuthorizedKeysCommandUser labterm
//! ```
//!
//! Prints the `authorized_keys` lines for one Unix user and always exits 0;
//! anything wrong means no lines (fail closed). `labterm-keys enroll <code>`
//! redeems a manager's enrollment code once and stores the host token.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use labterm_crypto::loginlog::{Deny, UnixUser, valid_login_name};
use labterm_host::config::{CONFIG_PATH, Config};
use labterm_host::keys::{Cache, Verified, lines_for, parse_deny, verify};
use labterm_host::{Error, now, passwd, syslog};
use labterm_proto::login::{HostKeysResponse, RedeemEnrollmentRequest, RedeemEnrollmentResponse};

const TAG: &str = "labterm-keys";
/// sshd waits for us; a slow server must not hold up every login.
const TIMEOUT: Duration = Duration::from_secs(5);

fn client() -> Result<reqwest::blocking::Client, Error> {
    reqwest::blocking::Client::builder()
        .timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("labterm-keys/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Error::Server(e.to_string()))
}

fn fetch(cfg: &Config, user: &str) -> Result<HostKeysResponse, Error> {
    let token = std::fs::read_to_string(&cfg.token_file)
        .map_err(|e| Error::Io(format!("{}: {e}", cfg.token_file.display())))?;
    let url = format!(
        "{}/api/v1/hosts/{}/keys",
        cfg.server.trim_end_matches('/'),
        cfg.host_id
    );
    let resp = client()?
        .get(url)
        .query(&[("user", user)])
        .bearer_auth(token.trim())
        .send()
        .map_err(|e| Error::Server(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(Error::Server(format!("HTTP {}", resp.status())));
    }
    resp.json().map_err(|e| Error::Server(e.to_string()))
}

fn read_or_empty(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// A verified cache this young is used without asking the server: every
/// failed key offer on sshd calls us, and the server needn't hear each one.
const REUSE_SECS: u64 = 30;

/// Hold an exclusive lock on `<state_dir>/.lock` while the file lives, so
/// concurrent logins don't save their answers in the wrong order.
fn lock(cfg: &Config) -> Option<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o640)
        .open(cfg.state_dir.join(".lock"))
        .ok()?;
    // SAFETY: flock on a descriptor we own; it is released when `f` closes.
    (unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0).then_some(f)
}

fn run(cfg: &Config, user: &str) -> Result<Vec<String>, Error> {
    let _lock = lock(cfg).or_else(|| {
        syslog::log(TAG, "state lock not taken");
        None
    });
    let t = now();
    let cache_path = Cache::path(cfg);
    let marker = cfg.state_dir.join(".initialized");
    let cache = Cache::load(&cache_path).filter(|c| {
        c.pin.vault_id == cfg.vault_id && cfg.genesis_hash().is_ok_and(|g| g == c.pin.genesis)
    });
    // Once this host has pinned a head, losing the cache must not quietly
    // start over from genesis: a server could then serve an older log.
    if cache.is_none() && marker.exists() {
        return Err(Error::Answer(format!(
            "cache lost; remove {} to start again from genesis",
            marker.display()
        )));
    }
    let pin = match &cache {
        Some(c) => c.pin.clone(),
        None => cfg.initial_pin()?,
    };
    let seen = cache
        .as_ref()
        .map(|c| c.seen_versions.clone())
        .unwrap_or_default();

    if let Some(c) = cache
        .as_ref()
        .filter(|c| c.fetched_at <= t && t < c.fetched_at + REUSE_SECS)
        && let Ok(v) = verify(cfg, &c.pin, &c.answer, &BTreeMap::new(), t)
    {
        return finish(cfg, user, &v, &seen, c.fetched_at, t);
    }

    // A fresh answer that verifies wins; otherwise the cached one, which
    // ages out under the same checkpoint rule.
    let fresh: Option<(Verified, HostKeysResponse)> = match fetch(cfg, user) {
        Ok(answer) => match verify(cfg, &pin, &answer, &seen, t) {
            Ok(v) => Some((v, answer)),
            Err(e) => {
                syslog::log(TAG, &format!("server answer refused: {e}"));
                None
            }
        },
        Err(e) => {
            syslog::log(TAG, &format!("server unreachable, using cache: {e}"));
            None
        }
    };
    let (v, answered_at) = match fresh {
        Some((v, answer)) => {
            let new = Cache {
                pin: v.state.pin(),
                answer,
                fetched_at: t,
                seen_versions: v.seen_versions.clone(),
            };
            // Never move the pinned head back, even if another run saved a
            // newer one meanwhile (only possible without the lock).
            let on_disk = Cache::load(&cache_path).map_or(0, |c| c.pin.head.seq);
            if new.pin.head.seq < on_disk {
                syslog::log(TAG, "cache not saved: a newer head is pinned");
            } else if let Err(e) = new.save(&cache_path) {
                syslog::log(TAG, &format!("cache not saved, pin not advanced: {e}"));
            } else if !marker.exists() {
                let _ = std::fs::write(&marker, b"");
            }
            (v, t)
        }
        None => {
            let c = cache.ok_or_else(|| Error::Answer("no verified answer and no cache".into()))?;
            let v = verify(cfg, &c.pin, &c.answer, &BTreeMap::new(), t)?;
            (v, c.fetched_at)
        }
    };
    finish(cfg, user, &v, &seen, answered_at, t)
}

/// The lines for `user` from a verified answer.
fn finish(
    cfg: &Config,
    user: &str,
    v: &Verified,
    seen: &BTreeMap<String, u64>,
    answered_at: u64,
    t: u64,
) -> Result<Vec<String>, Error> {
    let deny: Deny = std::fs::read_to_string(&cfg.deny_file)
        .map(|s| parse_deny(&s))
        .unwrap_or_default();
    let (pw, groups) = (read_or_empty("/etc/passwd"), read_or_empty("/etc/group"));
    let personal_ok = passwd::personal_ok(&pw, &groups, &read_or_empty("/etc/login.defs"), user);
    let agent_group = passwd::agent_group(&pw, &groups, user);
    let lines = lines_for(
        cfg,
        v,
        seen,
        UnixUser {
            name: user,
            personal_ok,
        },
        agent_group,
        &deny,
        answered_at,
        t,
    );
    syslog::log(
        TAG,
        &format!(
            "user={user} keys={} answer_age={}s",
            lines.len(),
            t.saturating_sub(answered_at)
        ),
    );
    Ok(lines)
}

fn enroll(cfg: &Config, code: &str) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let url = format!(
        "{}/api/v1/hosts/enroll/redeem",
        cfg.server.trim_end_matches('/')
    );
    let resp = client()?
        .post(url)
        .json(&RedeemEnrollmentRequest {
            code: code.trim().to_owned(),
        })
        .send()
        .map_err(|e| Error::Server(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(Error::Server(format!("HTTP {}", resp.status())));
    }
    let r: RedeemEnrollmentResponse = resp.json().map_err(|e| Error::Server(e.to_string()))?;
    if r.host_id.to_string() != cfg.host_id || r.vault_id.to_string() != cfg.vault_id {
        return Err(Error::Config(format!(
            "the code is for host {} in vault {}; fix host_id and vault_id in {CONFIG_PATH}",
            r.host_id, r.vault_id
        )));
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&cfg.token_file)
        .map_err(|e| Error::Io(format!("{}: {e}", cfg.token_file.display())))?;
    f.write_all(r.token.as_bytes())
        .map_err(|e| Error::Io(e.to_string()))?;
    println!("enrolled host {} in vault {}", r.host_id, r.vault_id);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (config, rest) = match args.as_slice() {
        [flag, path, rest @ ..] if flag == "--config" => (path.as_str(), rest),
        rest => (CONFIG_PATH, rest),
    };
    let cfg = match Config::load_trusted(Path::new(config)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("labterm-keys: {e}");
            syslog::log(TAG, &e.to_string());
            return;
        }
    };
    match rest {
        [cmd, code] if cmd == "enroll" => {
            if let Err(e) = enroll(&cfg, code) {
                eprintln!("labterm-keys: {e}");
                std::process::exit(1);
            }
        }
        [user] if valid_login_name(user) => match run(&cfg, user) {
            Ok(lines) => {
                for l in lines {
                    println!("{l}");
                }
            }
            Err(e) => syslog::log(TAG, &format!("user={user} denied: {e}")),
        },
        _ => {
            eprintln!("usage: labterm-keys [--config PATH] <unix user> | enroll <code>");
        }
    }
}
