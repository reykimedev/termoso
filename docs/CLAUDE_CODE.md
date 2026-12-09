# Claude Code on hosts

Labterm can list and open [Claude Code](https://code.claude.com/docs) sessions
that run **on your hosts**. Claude Code runs there in tmux, so a session keeps
working when the app closes, the laptop sleeps or the phone loses signal.
Labterm shows which sessions exist, which one waits for you, and opens them in
a normal terminal tab.

Status: step 1 of the plan in the design doc (issue #346). Terminal mode
only: every prompt, approval and answer happens in Claude Code's own terminal
UI. Chat mode (a Labterm chat view over `claude -p`), approvals through
Labterm's host-access tiers, team sharing and cross-host projects are later
steps. Works on desktop, Labterm Web, Android and iOS.

This is the counterpart of the [Agent tab](AGENT.md): there the agent loop
runs in Labterm and calls the Claude API; here Claude Code runs on the host,
with the host's own sign-in, and Labterm only shows and opens it.

## Projects

A **project** is a vault item: a host and a folder on it (`~/src/app` or an
absolute path), with an optional name. It lives in the host's vault and syncs
like every other item. Nothing about Claude Code's sign-in is stored in it,
and Labterm stores no Claude credential for this feature.

- **Desktop and Labterm Web:** the terminal side panel has a **Claude Code**
  tab. It lists the projects on the current host first, then the rest. New
  project takes the folder from the terminal's current directory when the
  shell reports it.
- **Android:** the Hosts screen has a fourth tab, **Projects**. A project
  opens its own page.
- **iOS:** **Claude Code > Projects** on the vault's hosts page.

## Sessions

Opening a project (expanding it in the panel, or its page on mobile) connects
to the host over SSH and runs one read-only script every 10 seconds, only
while the list is visible:

- `tmux -V` and `claude --version`, to say what is missing;
- `tmux list-sessions` with the session name, creation time, attached
  clients, pane pid and pane folder;
- `claude agents --json --all`, Claude Code's own list of its sessions with
  their state (working, waiting for you, idle, done).

The two lists are matched by the pane's pid (or, for Labterm's own tmux
sessions, by folder). Only sessions whose folder is the project folder or
below it are shown. Labterm never reads Claude Code's transcripts or its
config; they are internal formats.

Each session shows its state. **Needs approval** and **Needs an answer** mean
Claude Code waits for you.

| Session | Opened with |
|---|---|
| tmux session (Labterm's `labterm-cc-…` or your own) | `tmux attach-session -t '=<name>'` |
| background session (`claude --bg`, agent view) | `claude attach <id>` |
| Claude Code in a plain terminal elsewhere | listed only |

**New session** runs
`tmux new-session -A -s 'labterm-cc-<name>-<6 hex>' -c <folder> claude`.
Opening a session or starting one opens a new terminal tab on the host and
types that command once the shell is up, so the host key check, VPN and
credentials work exactly as for any terminal. Detach with tmux's `Ctrl-b d`
or just close the tab: the session keeps running.

## On the host

- **tmux** for New session and for sessions that survive the app (any
  recent version).
- **Claude Code** for the signed-in user, on the `PATH` or in
  `~/.local/bin`, `~/.claude/local` or `~/.npm-global/bin`. Sign in once in a
  terminal (`claude` then `/login`, or an API key or cloud provider in the
  environment).
- Claude Code runs as the SSH user of the host entry. From step 3 it can run
  as the `agent` user of host access instead.

## Limits in this step

- The terminal opens as a normal tab, not inside the side panel.
- Approvals are answered in Claude Code's terminal UI; Labterm does not
  answer them for you.
- Sessions are not shared with other members yet.
