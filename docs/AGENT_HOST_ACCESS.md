# Agent host access: host tools

AI agents (Claude in the Agent tab, later Claude Code through the bridge) get
their own Unix users on a host instead of riding on a person's login:

| Unix user | Mode | What it may do |
| --- | --- | --- |
| `agent` | `read` | Any command as this unprivileged user (no sudo). Logs, status, configs it can read. |
| `agent-adm` | `write` | Root commands through `sudo`, each only with a **command ticket** a configured signer signed for that exact command, host, user and runner key. Each ticket runs once. |

A third mode, `checks`, allows only scripts from `/usr/local/lib/labterm-checks/`
(run directly, no shell, plain-word arguments). The folder and every script
in it must be owned by root and not writable by others, or the shell refuses
them. Arguments may start with `-`, so a check must treat them as data and
never pass them on as options.

The users are generic: every agent logs in as `agent` / `agent-adm`. Who acted
is in the key (`labterm:<account>`) and the ticket (`<agent>/<runner>`, signer),
and both show in the host's log.

This page covers the host side, built in phase 1:

- **`labterm-keys`**: sshd's `AuthorizedKeysCommand` for SSH login grants. It
  asks the Labterm server who may log in, checks every signed fact itself
  against the pinned login log (`labterm_crypto::loginlog`), keeps the last good
  answer, and fails closed when the newest manager checkpoint is older than
  `max_checkpoint_age` (7 days). Agent users fail closed after
  `agent.max_answer_age` (24 hours) without a fresh answer, and when the
  newest manager checkpoint is older than `agent.max_checkpoint_age`
  (24 hours). Their keys get
  `restrict,command="/usr/local/bin/labterm-agent-shell"`. A user in the
  `labterm-agent` group without a mode in `agent.users` gets no key at all,
  and the keys of accounts listed in `agent.accounts` are only ever given
  to agent users.
- **`labterm-agent-shell`**: that forced command. It refuses interactive
  logins, decides by the user's mode, logs every command to syslog (tag
  `labterm-agent`) and runs it with a clean environment.

The app side (agent members, runner keys, the approval card that signs
tickets) is phase 2 and later. Until then a ticket can only be made with
`labterm_crypto::ticket::CommandTicket::sign_shell`.

## Trust

- The trust anchor is `genesis` in `/etc/labterm/host.toml`: the hash of the
  vault's first login log entry, copied from the manager's setup snippet. It
  is never taken from the server. The host also pins the newest head it has
  verified, so a server can't roll the log back.
- The server can withhold or remove keys, never add them: grants, members,
  host tags and key lists are all signed.
- Ticket signers are listed by account id in `agent.ticket_signers`; their
  public keys come only from the signed log. The agent's own account can't sign
  its tickets unless an admin lists it there.
- An agent's revocation reaches the host through the server. A server that
  holds it back, or a blocked network, can delay it by at most
  `agent.max_checkpoint_age` (24 hours by default). `/etc/labterm/deny` acts
  at once and needs no server.
- The config path is fixed (`/etc/labterm/host.toml`) and the agent shell reads
  no environment variable, because the SSH client can set some (`AcceptEnv`).

## Set up a host

Run as root. Replace the values from your setup snippet.

```bash
# Binaries (from the release, or `cargo build --release -p labterm-host`)
install -m 0755 labterm-keys labterm-agent-shell /usr/local/bin/

# Users. `usermod -p '*'` leaves them without a password but not locked:
# sshd refuses locked accounts (`passwd -l`) when UsePAM is off. Every agent
# user must be in labterm-agent: sshd and labterm-keys use the group, not
# only host.toml, to keep them on the agent shell.
useradd --system --no-create-home --shell /usr/sbin/nologin labterm
groupadd --system labterm-agent
useradd --system --create-home --shell /bin/sh --groups labterm-agent agent
useradd --system --create-home --shell /bin/sh --groups labterm-agent agent-adm
usermod -p '*' agent && usermod -p '*' agent-adm

# No cron or at jobs that would outlive a revoked agent.
printf 'agent\nagent-adm\n' >> /etc/cron.deny
printf 'agent\nagent-adm\n' >> /etc/at.deny
loginctl disable-linger agent agent-adm 2>/dev/null || true

# Check scripts: root-owned, not writable by anyone else.
install -d -o root -g root -m 0755 /usr/local/lib/labterm-checks

# State. The setgid bit gives the cache the labterm-agent group, so the agent
# shell can read it (it holds only signed, public data).
install -d -o labterm -g labterm-agent -m 2750 /var/lib/labterm
install -d -o agent-adm -g agent-adm -m 0700 /var/lib/labterm-agent/nonces
install -d -m 0755 /etc/labterm

cat > /etc/labterm/host.toml <<'EOF'
server = "https://sync.example.com"
vault_id = "<vault id>"
host_id = "<enrolled host id>"
genesis = "<base64 hash from the setup snippet>"

[agent]
users = { agent = "read", agent-adm = "write" }
ticket_signers = ["<your account id>"]
# The agent's account id: its keys are never given to any other Unix user.
accounts = ["<agent account id>"]
EOF
chown root:root /etc/labterm/host.toml && chmod 0644 /etc/labterm/host.toml

# Host token (one-time code from the manager's setup snippet)
install -o labterm -m 0600 /dev/null /etc/labterm/host.token
sudo -u labterm labterm-keys enroll <code>

# Root for agent-adm. Its only way in is the agent shell, which runs
# nothing without a valid ticket.
echo 'agent-adm ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/labterm-agent
chmod 0440 /etc/sudoers.d/labterm-agent
```

Then in `/etc/ssh/sshd_config` (or a file in `sshd_config.d/`):

```text
AuthorizedKeysCommand /usr/local/bin/labterm-keys %u
AuthorizedKeysCommandUser labterm

# Agent users: only Labterm keys, only the agent shell, nothing else.
Match Group labterm-agent
    AuthorizedKeysFile none
    ForceCommand /usr/local/bin/labterm-agent-shell
    AuthenticationMethods publickey
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
    ExposeAuthInfo yes
```

The `Match` block goes at the end of `sshd_config`. It keeps the agent shell
even if a key lands in `~agent-adm/.ssh/authorized_keys` or the user drops
out of `host.toml`; `ForceCommand` still passes `SSH_ORIGINAL_COMMAND`.
`ExposeAuthInfo` tells the agent shell which key the session used, which a
write ticket must name. Don't list `SSH_USER_AUTH` in `AcceptEnv`.

Both tools refuse to start unless `/etc/labterm/host.toml` and `/etc/labterm`
are owned by root and not writable by others.

Check with `sshd -t` and reload sshd. Keep an existing way in (your own key in
`authorized_keys`) until a Labterm login works.

## Running a write command

The runner sends

```text
labterm-ticket <base64url ticket JSON> <command>
```

as the SSH command for `agent-adm`. The shell checks, in order: a recent
verified login log in the cache (fetched within `agent.max_answer_age`, with
a manager checkpoint within `agent.max_checkpoint_age`), the signer is listed and pinned in the log,
the Ed25519 signature, vault, host, Unix user, the runner key (the
`SHA256:` fingerprint the session logged in with, from `ExposeAuthInfo`), the
SHA-256 of `<command>`, the
time window (at most 5 minutes, 60 s skew), and that the nonce is unused. Then
it runs `sudo -n -- /bin/sh -c <command>` with stdin closed and logs the exit
code. The ticket covers the command text only, so the command gets no input
from the session.

A ticket's command is at most 8 KiB and holds no control characters except
newline and tab, so the approver sees all of it. Long commands are logged in
numbered parts (`cmd[1/3]=…`).

`checks` and `read` commands run with the kernel's no-new-privileges flag:
`sudo`, `su` and other setuid programs can't raise their rights.

## Cache

`labterm-keys` keeps the last verified answer in `/var/lib/labterm/cache.json`
and takes a lock on `/var/lib/labterm/.lock` while it works. An answer younger
than 30 seconds is reused without asking the server. After the first good
answer it writes `/var/lib/labterm/.initialized`; from then on a missing or
broken cache means no logins (instead of trusting the server from genesis
again) until an admin deletes that file.

## Logs

```bash
journalctl -t labterm-agent -t labterm-keys
```

Every command line, its SHA-256, the mode, and for writes the agent, signer
and ticket nonce, then the exit code. Refusals are logged with the reason.

## Revoking

- Remove the agent from the grant in Labterm (signed log): the next login
  gets no key.
- On the host, at once: add the account id or key fingerprint to
  `/etc/labterm/deny`, then end what is still running with
  `pkill -KILL -u agent -u agent-adm`.
- To take an agent user away for good, remove
  `/etc/sudoers.d/labterm-agent` first, then the user. Removing a user from
  `agent.users` alone leaves it with no key, not a normal login.
- Remove a signer from `agent.ticket_signers` to stop their tickets.

## Limits

- One write user per host: `nonce_dir` belongs to it.
- Anything `agent-adm` runs is root. The ticket, not a command list, is the
  protection.
- The ticket signs the command text, not the files it reads. A command that
  runs a script from `/tmp`, `/var/tmp`, `/dev/shm` or the `agent` user's
  home runs whatever is there when it starts, which `agent` can change after
  approval. Approve commands that only name root-owned files.
- Read mode can read whatever any local user can read. Keep secrets root-only.
- The write check uses the answer cached at this session's login (at most
  `max_answer_age` old); it doesn't call the server again per command.
- A process that a command starts in the background keeps running after the
  session ends.
