# Agent host access: host tools

AI agents (Claude in the Agent tab, later Claude Code through the bridge) get
their own Unix users on a host instead of riding on a person's login:

| Unix user | Mode | What it may do |
| --- | --- | --- |
| `agent` | `read` | Any command as this unprivileged user (no sudo). Logs, status, configs it can read. |
| `agent-adm` | `write` | Root commands through `sudo`, each only with a **command ticket** a configured signer signed for that exact command, host and user. Each ticket runs once. |

A third mode, `checks`, allows only scripts from `/usr/local/lib/labterm-checks/`
(run directly, no shell, plain-word arguments).

The users are generic: every agent logs in as `agent` / `agent-adm`. Who acted
is in the key (`labterm:<account>`) and the ticket (`<agent>/<runner>`, signer),
and both show in the host's log.

This page covers the host side, built in phase 1:

- **`labterm-keys`**: sshd's `AuthorizedKeysCommand` for SSH login grants. It
  asks the Labterm server who may log in, checks every signed fact itself
  against the pinned login log (`labterm_crypto::loginlog`), keeps the last good
  answer, and fails closed when the newest manager checkpoint is older than
  `max_checkpoint_age` (7 days). Agent users fail closed after
  `agent.max_answer_age` (24 hours) without a fresh answer. Their keys get
  `restrict,command="/usr/local/bin/labterm-agent-shell"`.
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
- The config path is fixed (`/etc/labterm/host.toml`) and the agent shell reads
  no environment variable, because the SSH client can set some (`AcceptEnv`).

## Set up a host

Run as root. Replace the values from your setup snippet.

```bash
# Binaries (from the release, or `cargo build --release -p labterm-host`)
install -m 0755 labterm-keys labterm-agent-shell /usr/local/bin/

# Users. `usermod -p '*'` leaves them without a password but not locked:
# sshd refuses locked accounts (`passwd -l`) when UsePAM is off.
useradd --system --no-create-home --shell /usr/sbin/nologin labterm
groupadd --system labterm-agent
useradd --system --create-home --shell /bin/sh --groups labterm-agent agent
useradd --system --create-home --shell /bin/sh --groups labterm-agent agent-adm
usermod -p '*' agent && usermod -p '*' agent-adm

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
EOF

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
```

Check with `sshd -t` and reload sshd. Keep an existing way in (your own key in
`authorized_keys`) until a Labterm login works.

## Running a write command

The runner sends

```text
labterm-ticket <base64url ticket JSON> <command>
```

as the SSH command for `agent-adm`. The shell checks, in order: a recent
verified login log in the cache, the signer is listed and pinned in the log,
the Ed25519 signature, vault, host, Unix user, the SHA-256 of `<command>`, the
time window (at most 5 minutes, 60 s skew), and that the nonce is unused. Then
it runs `sudo -n -- /bin/sh -c <command>` and logs the exit code.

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
  `/etc/labterm/deny`, or remove the user from `agent.users`.
- Remove a signer from `agent.ticket_signers` to stop their tickets.

## Limits

- Anything `agent-adm` runs is root. The ticket, not a command list, is the
  protection.
- Read mode can read whatever any local user can read. Keep secrets root-only.
- The write check uses the answer cached at this session's login (at most
  `max_answer_age` old); it doesn't call the server again per command.
- A process that a command starts in the background keeps running after the
  session ends.
