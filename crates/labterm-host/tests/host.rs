//! End to end on the host side, without a server: a manager-signed login
//! log, a member's key list and a checkpoint go through `labterm-keys`'
//! checks, and a signed ticket through the agent shell's.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use labterm_crypto::encoding::b64;
use labterm_crypto::keys::KeyPair;
use labterm_crypto::loginlog::{
    Checkpoint, Deny, Grant, KeyList, KeyOptions, Login, LoginBody, LoginEntry, LoginState, SshKey,
    Target, UnixUser, Who,
};
use labterm_crypto::signing::AccountSigner;
use labterm_crypto::ticket::{CommandTicket, MAX_TICKET_LIFETIME};
use labterm_host::config::{Config, Mode};
use labterm_host::keys::{lines_for, verify};
use labterm_host::shell::{Plan, TICKET_PREFIX, check_ticket, plan};
use labterm_proto::login::HostKeysResponse;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn signer() -> AccountSigner {
    AccountSigner::derive(&KeyPair::generate()).unwrap()
}

fn ssh_key(seed: u8) -> SshKey {
    let alg = "ssh-ed25519";
    let mut blob = Vec::new();
    blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    blob.extend_from_slice(alg.as_bytes());
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&[seed; 32]);
    SshKey::parse(&format!("{alg} {}", STANDARD.encode(&blob))).unwrap()
}

fn grant(id: &str, login: &str, who: &str) -> Grant {
    Grant {
        id: id.into(),
        targets: vec![Target::Tag {
            tag: "agent".into(),
        }],
        login: Login::Named { name: login.into() },
        who: vec![Who::Member {
            user_id: who.into(),
        }],
        until: None,
        options: KeyOptions::default(),
        security_keys_only: false,
        on_request: None,
    }
}

struct World {
    mike: AccountSigner,
    log: Vec<LoginEntry>,
    st: LoginState,
    claude: AccountSigner,
    key: SshKey,
}

impl World {
    /// mike manages the vault; `claude` (an agent member, for now an
    /// ordinary member) may log in as `agent` and `agent-adm` on hosts
    /// tagged `agent`; host-1 carries that tag.
    fn new() -> Self {
        let (mike, claude) = (signer(), signer());
        let (e0, mut st) = LoginState::create("vault-1", "mike", &mike).unwrap();
        let mut log = vec![e0];
        for body in [
            LoginBody::AddMember {
                user_id: "claude".into(),
                identity: *claude.identity(),
            },
            LoginBody::SetHostLabels {
                host_id: "host-1".into(),
                groups: vec![],
                tags: vec!["agent".into()],
            },
            LoginBody::PutGrant {
                grant: grant("g-read", "agent", "claude"),
            },
            LoginBody::PutGrant {
                grant: grant("g-write", "agent-adm", "claude"),
            },
        ] {
            log.push(st.append("mike", &mike, body).unwrap());
        }
        Self {
            mike,
            log,
            st,
            claude,
            key: ssh_key(9),
        }
    }

    fn config(&self) -> Config {
        let genesis = b64(&self.log[0].hash());
        Config::parse(&format!(
            r#"
server = "https://sync.example.com"
vault_id = "vault-1"
host_id = "host-1"
genesis = "{genesis}"

[agent]
users = {{ agent = "read", agent-adm = "write" }}
ticket_signers = ["mike"]
"#
        ))
        .unwrap()
    }

    fn answer(&self, checkpoint_at: u64) -> HostKeysResponse {
        let list = KeyList::sign(
            "claude",
            std::slice::from_ref(&self.key),
            1,
            NOW - DAY,
            DAY * 2,
            &self.claude,
        )
        .unwrap();
        let cp = Checkpoint::sign(&self.st, "mike", &self.mike, checkpoint_at);
        HostKeysResponse {
            entries: self
                .log
                .iter()
                .map(|e| serde_json::to_value(e).unwrap())
                .collect(),
            checkpoints: vec![serde_json::to_value(cp).unwrap()],
            key_lists: vec![serde_json::to_value(list).unwrap()],
            live: vec![self.key.line()],
        }
    }
}

fn unix(name: &str) -> UnixUser<'_> {
    UnixUser {
        name,
        personal_ok: true,
    }
}

#[test]
fn agent_users_get_the_forced_shell_and_others_nothing() {
    let w = World::new();
    let cfg = w.config();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 60),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let seen = BTreeMap::new();
    let lines = lines_for(
        &cfg,
        &v,
        &seen,
        unix("agent"),
        false,
        &Deny::default(),
        NOW,
        NOW,
    );
    assert_eq!(lines.len(), 1);
    assert!(
        lines[0]
            .starts_with("restrict,command=\"/usr/local/bin/labterm-agent-shell\" ssh-ed25519 "),
        "{}",
        lines[0]
    );
    assert!(lines[0].ends_with(" labterm:claude"));
    assert_eq!(
        lines_for(
            &cfg,
            &v,
            &seen,
            unix("agent-adm"),
            false,
            &Deny::default(),
            NOW,
            NOW
        )
        .len(),
        1
    );
    assert!(
        lines_for(
            &cfg,
            &v,
            &seen,
            unix("root"),
            false,
            &Deny::default(),
            NOW,
            NOW
        )
        .is_empty()
    );
    assert!(
        lines_for(
            &cfg,
            &v,
            &seen,
            unix("mke"),
            false,
            &Deny::default(),
            NOW,
            NOW
        )
        .is_empty()
    );

    // Deny file wins.
    let deny = Deny {
        users: ["claude".to_string()].into(),
        ..Deny::default()
    };
    assert!(lines_for(&cfg, &v, &seen, unix("agent"), false, &deny, NOW, NOW).is_empty());
}

#[test]
fn agent_users_fail_closed_on_an_old_answer() {
    let w = World::new();
    let cfg = w.config();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 60),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let answered = NOW - DAY - 1;
    assert!(
        lines_for(
            &cfg,
            &v,
            &BTreeMap::new(),
            unix("agent"),
            false,
            &Deny::default(),
            answered,
            NOW
        )
        .is_empty()
    );
}

#[test]
fn answers_without_a_recent_checkpoint_or_from_another_log_are_refused() {
    let w = World::new();
    let cfg = w.config();
    let pin = cfg.initial_pin().unwrap();
    assert!(verify(&cfg, &pin, &w.answer(NOW - 8 * DAY), &BTreeMap::new(), NOW).is_err());

    // A server that serves another vault's log with the same ids.
    let other = World::new();
    assert!(verify(&cfg, &pin, &other.answer(NOW - 60), &BTreeMap::new(), NOW).is_err());

    // Rolled back below the pinned head.
    let v = verify(&cfg, &pin, &w.answer(NOW - 60), &BTreeMap::new(), NOW).unwrap();
    let mut old = w.answer(NOW - 60);
    old.entries.pop();
    assert!(verify(&cfg, &v.state.pin(), &old, &BTreeMap::new(), NOW).is_err());
}

fn write_command(t: &CommandTicket, cmd: &str) -> String {
    format!(
        "{TICKET_PREFIX}{} {cmd}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(t).unwrap())
    )
}

#[test]
fn a_ticket_signed_by_the_sponsor_runs_and_nothing_else_does() {
    let w = World::new();
    let cfg = w.config();
    let agent = cfg.agent.clone().unwrap();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 60),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let fp = w.key.fingerprint();
    let cmd = "systemctl restart nginx";
    let sign = |s: &AccountSigner, id: &str, user: &str| {
        CommandTicket::sign_shell(
            "vault-1",
            "host-1",
            user,
            "claude/desktop-1",
            &fp,
            cmd,
            [3; 16],
            NOW,
            MAX_TICKET_LIFETIME,
            id,
            s,
        )
        .unwrap()
    };
    let good = sign(&w.mike, "mike", "agent-adm");
    let Plan::Write { command, ticket } =
        plan(&agent, Mode::Write, Some(&write_command(&good, cmd))).unwrap()
    else {
        panic!("expected a write plan");
    };
    assert_eq!(command, cmd);
    check_ticket(&cfg, &v.state, "agent-adm", &fp, &command, &ticket, NOW + 5).unwrap();

    // Another command under the same ticket.
    assert!(check_ticket(&cfg, &v.state, "agent-adm", &fp, "id", &ticket, NOW + 5).is_err());
    // The agent signs its own ticket: claude is a member but not a signer.
    let own = sign(&w.claude, "claude", "agent-adm");
    assert!(check_ticket(&cfg, &v.state, "agent-adm", &fp, cmd, &own, NOW + 5).is_err());
    // A key claiming to be mike that the log doesn't pin.
    let forged = sign(&signer(), "mike", "agent-adm");
    assert!(check_ticket(&cfg, &v.state, "agent-adm", &fp, cmd, &forged, NOW + 5).is_err());
    // Right signer, wrong Unix user.
    assert!(check_ticket(&cfg, &v.state, "agent", &fp, cmd, &good, NOW + 5).is_err());
    // Too late.
    assert!(check_ticket(&cfg, &v.state, "agent-adm", &fp, cmd, &good, NOW + 3600).is_err());
    // Another key on the same Unix user (another agent or runner).
    let other = ssh_key(10).fingerprint();
    assert!(check_ticket(&cfg, &v.state, "agent-adm", &other, cmd, &good, NOW + 5).is_err());
}

#[test]
fn an_agent_group_user_without_a_mode_gets_nothing() {
    // Dropping agent-adm from agent.users (or the whole [agent] table) must
    // not hand out a plain key for a user that may have sudo.
    let w = World::new();
    let mut cfg = w.config();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 60),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let seen = BTreeMap::new();
    let adm = UnixUser {
        name: "agent-adm",
        personal_ok: false,
    };
    cfg.agent.as_mut().unwrap().users.remove("agent-adm");
    assert!(lines_for(&cfg, &v, &seen, adm, true, &Deny::default(), NOW, NOW).is_empty());
    cfg.agent = None;
    assert!(lines_for(&cfg, &v, &seen, adm, true, &Deny::default(), NOW, NOW).is_empty());
}

#[test]
fn agent_accounts_never_get_other_logins() {
    let mut w = World::new();
    let e =
        w.st.append(
            "mike",
            &w.mike,
            LoginBody::PutGrant {
                grant: grant("g-root", "root", "claude"),
            },
        )
        .unwrap();
    w.log.push(e);
    let mut cfg = w.config();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 60),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let seen = BTreeMap::new();
    let root = UnixUser {
        name: "root",
        personal_ok: false,
    };
    // Without agent.accounts the grant goes through, unrestricted.
    assert_eq!(
        lines_for(&cfg, &v, &seen, root, false, &Deny::default(), NOW, NOW).len(),
        1
    );
    cfg.agent.as_mut().unwrap().accounts = vec!["claude".into()];
    assert!(lines_for(&cfg, &v, &seen, root, false, &Deny::default(), NOW, NOW).is_empty());
    // The agent users still work.
    assert_eq!(
        lines_for(
            &cfg,
            &v,
            &seen,
            unix("agent"),
            true,
            &Deny::default(),
            NOW,
            NOW
        )
        .len(),
        1
    );
}

#[test]
fn agent_users_fail_closed_on_an_old_checkpoint() {
    // Fetched just now, but the newest checkpoint is two days old: fine for
    // people (7 days), not for agents (24 hours).
    let w = World::new();
    let cfg = w.config();
    let v = verify(
        &cfg,
        &cfg.initial_pin().unwrap(),
        &w.answer(NOW - 2 * DAY),
        &BTreeMap::new(),
        NOW,
    )
    .unwrap();
    let seen = BTreeMap::new();
    assert!(
        lines_for(
            &cfg,
            &v,
            &seen,
            unix("agent"),
            true,
            &Deny::default(),
            NOW,
            NOW
        )
        .is_empty()
    );
}
