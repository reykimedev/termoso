# The Agent tab

The Agent is Claude working on one host through Labterm. It reads files,
searches, looks at git and runs commands on the host over the session's own
SSH connection. Nothing is installed on the host: the model loop runs inside
Labterm (`crates/labterm-agent`), and Labterm carries out every tool call
itself. Design and build plan: issue #323.

Status (step 1): desktop and Labterm Web. Reads and commands only; the Agent
cannot edit files yet (step 2). Android and iOS follow in step 3.

## API key

The Agent uses the member's own Claude API key from the Claude Console,
billed per token by Anthropic. Claude subscription sign-in is not offered:
Anthropic's terms do not allow it in other apps.

Keys are `ai_key` items. They are personal-only (like `host_overlay`): they
live in the member's personal vault, or this device's vault before sign-in,
and never in a team vault. Lists show only the last four characters. The key
goes straight from the app to `api.anthropic.com`; it never passes the
Labterm server or the relay.

## Tools

| Tool | What runs on the host | Gate |
| --- | --- | --- |
| `list_dir` | SFTP directory listing | runs in the folder, asks elsewhere |
| `read_file` | SFTP read, at most 256 KiB per call | runs in the folder, asks elsewhere |
| `search` | `grep -rnI` in the folder, first 300 lines | runs in the folder, asks elsewhere |
| `git_status`, `git_diff`, `git_log` | `git --no-pager ...` in the folder | runs in the folder, asks elsewhere |
| `run_command` | the model's command in the folder, no PTY | asks every time |

Commands without a PTY, in the chosen folder (`cd '<folder>' && ...`). Each
has a time budget (default 2 minutes, at most 30) and keeps at most 64 KiB of
stdout and of stderr. On timeout Labterm sends `TERM` and closes the channel;
a process that ignores it can keep running on the host.

The approval card offers **Run once**, **Always in this chat** (the exact
same command runs again without asking until the conversation ends) and
**Deny**. A built-in denylist refuses the worst outright, also when wrapped
in `sudo`, `env` and similar: recursive `rm` of system paths or the home
folder, `mkfs`, `dd` to a device, shutdown and reboot, fork bombs, writes to
raw disks.

Reads (`list_dir`, `read_file`, `search`, git) run without a card only inside
the chosen folder, and never for files that usually hold secrets: `~/.ssh`,
`~/.gnupg`, `~/.aws`, `~/.kube`, `.env` files, `*.pem`, `*.key`, `id_*`,
shell history, `/etc/shadow`. Those ask like a command, because text on the
host can tell the model to read them and what it reads goes to the model
provider. `search` also skips such files inside the folder.

Tool output goes back to the model as data. The system prompt tells it so,
but a command's output can still try to steer it: that is why commands ask.

## Model

Default `claude-opus-5-5`, with Sonnet 5.5 and Haiku 5.5 on offer; a key can
name its own default. Adaptive thinking (summaries shown, folded), effort
medium, prompt caching, streaming. A refused answer is dropped whole.

## Labterm Web

The browser calls the Claude API directly (`anthropic-dangerous-direct-browser-access`)
and opens its own SSH connection to the session's host for the tools, with
the same host-key check and sign-in as the Files panel. The default
`HATCH_CSP_CONNECT` (`'self' https: wss:`) allows `api.anthropic.com`; a
deployment that narrows it must add `https://api.anthropic.com`.

## Own users on the host (coming)

Today the Agent runs commands over the session's own connection, as your
user. The next steps give agents their own `agent` / `agent-adm` users, with
root commands only through tickets you sign per command. The host tools for
that are in [AGENT_HOST_ACCESS.md](AGENT_HOST_ACCESS.md).
