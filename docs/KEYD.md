# `labterm keyd`: vault keys for automation hosts

Status: **design accepted by Mike (2026-12-10)** ([decision 0002](decisions/0002-labterm-keyd.md)).
Built so far: K2, the agent policy (`labterm_core::agent_rules`, PR #378), and K1: the `labterm`
program (`crates/labterm-cli`) with `keyd`, `keyd status`, `keyd.toml` and the deny file, the keyd
device type (server and cabinet), `labterm keyd enrol` and the vault sync, so keyd serves the
vault's SSH keys (#383, #396). K3a added the `secret` item kind and hands secrets
to systemd units and `labterm secret get` (#412). K3b: the desktop app, Labterm Web (#419) and
Android create, edit, copy and delete secrets in the Keychain (Secrets section). The iOS app has
no Keychain screen yet; secrets come with it. K4a seals the enrolment with the TPM through
systemd-creds (`labterm keyd enrol --seal`, `labterm keyd seal`), and K4b adds a recovery code
for when the TPM no longer opens it (`labterm keyd unlock`). K5 lets SOPS decrypt with an age
identity that stays inside keyd (`age-plugin-labterm`). K6a packages it as `labterm-keyd` (a
.deb with a hardened systemd unit) and adds the [threat model](threat-model.md#labterm-keyd).
Each step gets a
security review before it is pushed.

An automation host (a VM that runs Ansible, OpenTofu or a sync job on a schedule) needs an SSH
key and a few tokens. Today they sit in files with mode 0600. `labterm keyd` keeps them in a
Labterm vault instead and hands them out one use at a time, under a policy, with an audit line
for each use.

## Goals and non-goals

Goals:

- No automation private key on disk in plain form. The SSH key never leaves keyd; it only signs.
- A small number of automation values (an API token, a vault unlock key) come from the vault and
  reach the one service that needs them.
- Every signature and every handout is checked against a local policy and logged.
- Revoking the host in the cabinet stops it at once, without a visit to the host.
- Built on what exists: bridge enrolment, suite 2 team vaults, `agent_server.rs`, suite 2.

Not goals:

- **Not a secrets manager.** Static infrastructure secrets stay in git with SOPS. Dynamic
  secrets (database users per run, short cloud credentials) would be OpenBao's job if they are
  ever needed. Labdex holds references only. keyd serves a handful of values, not hundreds.
- **Not a host agent that runs commands.** Signed command tickets for agent users are
  [Agent host access](AGENT_HOST_ACCESS.md). keyd only signs and hands out.
- **Not protection against root on the automation host** while keyd is unlocked. Root can talk
  to the socket, read process memory and read what a service received. See
  [Threat model](#threat-model).

## Where it fits

```text
 cabinet (browser) ──seals vault key v2────▶ Labterm server ◀──sync (ciphertext)── labterm keyd
                                              (sees blobs)                          │ automation host
                                                                                     ├─ SSH agent socket ──▶ ansible / ssh / git
                                                                                     ├─ credential socket ──▶ systemd units (LoadCredential=)
                                                                                     ├─ age plugin ─────────▶ sops
                                                                                     └─ journald ───────────▶ VictoriaLogs
```

keyd is a headless device, like the [API Bridge](API_BRIDGE.md): its own token, its own key pair,
and vault keys sealed to it. It reuses the bridge's sync and vault code. The bridge stays what it
is (REST and MCP for host lists); keyd is a separate binary because it has a different job and a
smaller attack surface: no HTTP listener, only local Unix sockets.

Binary: `labterm` in a new crate `labterm-cli`, with the subcommands `keyd`, `secret get`,
`keyd status` and the multi-call name `age-plugin-labterm`. It depends on `labterm-bridge` (made a
library for sync and credentials), `labterm-core` (agent server) and `labterm-crypto`.

## 1. Enrolment

> **Changed (Mike, 2026-12-10):** keyd reads from its **own small suite 2 team vault** (for example
> `automation`), not from a collection. Collection keys still go out as X25519 `crypto_box` grants,
> and only to people, until CNSA 2.0 step 5, so a collection can't give keyd CNSA keys yet. A
> dedicated vault gives the same least access, because it holds only automation items. Moving keyd
> onto a collection can come after step 5.

1. A manager makes a small **suite 2 team vault**, for example `automation`. It holds only what
   automation needs: the automation SSH key, the few secret items and the `known_host` pins of the
   hosts it may reach.
2. In the cabinet (Account, Bridges, **New keyd device**) the manager names the device and picks
   that vault. Only suite 2 team vaults the manager can manage are offered. The browser makes the
   device's ML-KEM-1024 key pair, seals the vault key to it as a sealed key v2 (bound to the vault
   id) and computes a SHA-384 commitment to the vault key. The server stores the public key and
   the sealed vault key; it never sees the private key or the vault key.
3. The cabinet shows a **one-time enrolment file** (JSON: server URL, device id, token, ML-KEM
   seed, vault id, key version, commitment). On the host,
   `sudo labterm keyd enrol <file>` checks it, seals it with the TPM (`systemd-creds encrypt
   --with-key=tpm2`), opens it once to check the TPM gives it back, writes only the sealed
   credential to `/var/lib/labterm/keyd/enrolment.cred` (mode 0600, root, never overwritten) and
   deletes the copy it was given. See [Unlock](#5-unlock-at-boot) for `--seal`.
4. On start keyd asks the server who it is, opens the sealed vault key with its ML-KEM key, and
   refuses to serve anything unless the key matches the commitment from the enrolment file. A
   server that swaps the vault key (or the vault) gets no keys served. It then pulls the vault and
   serves its `ssh_key` items under the rules in `keyd.toml`, with the vault's `known_host` items
   as host pins. It pulls again every `refresh_seconds`.

The server enforces the rest:

- A keyd device holds **exactly one vault**, which must be a suite 2 team vault the creator
  manages. Its vault set can't be changed afterwards (`409`); a new vault means a new device.
- A keyd token can only call `POST /sync/pull` and `GET /bridge/me`. Pushes, the gateway, host
  agent access and everything else answer `403`. keyd can read items, never write them.
- The cabinet lists keyd devices with their last use and IP, and revokes them like bridges.

The device key pair is ML-KEM-1024 only. keyd never signs anything to the server, so it has no
ML-DSA key; its token is its sign-in, as for bridges.

## 2. SSH agent

keyd serves the vault's SSH keys with `labterm_core::agent_server`: list and sign only; add,
remove and lock answer `SSH_AGENT_FAILURE`. The socket is `/run/labterm/keyd/agent.sock`, mode
0660, group `labterm-keyd`. Ansible, `ssh` and `git` point `SSH_AUTH_SOCK` at it.

What keyd adds to the agent:

- **`session-bind@openssh.com`.** OpenSSH 8.9 and later send this extension before using the
  agent for a connection: the server's host key, the session id, the server's signature over it,
  and whether the agent is being forwarded. keyd verifies the signature, records the binding for
  that agent connection, and checks that each sign request's session id matches a bound session.
  It refuses every signature on a connection after a failed bind, like OpenSSH's own agent. The
  desktop agent gets these checks too.
- **Host policy.** A key signs only for host keys on its allow list. The list comes from the
  vault's `known_host` pins, so it is signed vault data, not local config. A request with no
  binding is refused unless the key allows it (`unbound = true`, for `git` commit signing). That
  never covers an SSH sign-in: a sign-in always needs a binding, so the pins always hold. A forwarded
  binding is always refused: an automation key is never forwarded.
- **Caller policy.** `Peer` already reports the pid and exe name. keyd adds the uid
  (`SO_PEERCRED`) and the systemd unit (from `/proc/<pid>/cgroup`). A key lists the units or
  uids that may use it; either one is enough. Only system units count (the first unit below
  `/system.slice`): a user can give units under `/user.slice` any name.
- **Key types.** ECDSA P-384 (CNSA 1.0, interim) for SSH user keys. OpenSSH has no ML-DSA-87 key
  type yet; Labterm's SSH CNSA mode is CNSA 2.0 step 9.

Policy lives in `/etc/labterm/keyd.toml`, owned by root, and only narrows what the vault allows:

```toml
[[key]]
item = "automation-ecdsa-p384"           # vault item label
units = ["ansible-pull.service", "labdex-runner.service"]
uids = ["sv-ansible"]
hosts = "pins"                           # only host keys pinned in the vault
unbound = false                          # true: also sign non-sign-in data (git); sign-ins always need session-bind
max_signs_per_minute = 120
```

## 3. Secrets: `labterm secret get`

A secret is a vault item of kind `secret` (name, value, optional expiry date `YYYY-MM-DD`, notes)
inside the vault. Expected count: under ten. Examples: a Git hosting project token for a sync job,
and the Labdex key vault unlock key. The name is what the host's rules use, so it must be unique in
the vault and may only hold letters, digits, `.`, `_`, `-` and `@` (keyd hands out neither of two
secrets with one name).

Preferred delivery is **systemd credentials**. systemd's `LoadCredential=` can name an
`AF_UNIX` stream socket. systemd connects to it when the unit starts, from an abstract socket
named `<random>/unit/<unit>/<credential>`, and puts what it reads into
`$CREDENTIALS_DIRECTORY`, a private, non-swappable directory only that unit can read. The
credential name is the secret's name:

```ini
# gitsync.service (example)
[Service]
LoadCredential=gitsync-token:/run/labterm/keyd/cred.sock
Environment=GITLAB_TOKEN_FILE=%d/gitsync-token
```

keyd reads the unit and the secret name from the peer address, checks that the peer is root
(`SO_PEERCRED`, uid 0: only systemd starts units, and only root can claim a unit this way),
looks the pair up in policy, and writes the value. A refusal closes the connection without data,
so the unit fails to start rather than run without its secret. `cred.sock` has mode 0600. This
fits the handbook rule that secrets come in through `*_FILE`. The value is gone when the unit
stops.

For scripts there is `labterm secret get <name>`, which talks to `/run/labterm/keyd/secret.sock`
(the same mode as the agent socket) and prints the value to stdout exactly, with no newline
added. It is checked against the same caller policy: the caller's uid, or its system unit (only
units below `/system.slice`, as for SSH keys). It is the fallback, not the main path, because a
value in a shell variable is easy to leak.

```toml
[[secret]]
item = "gitsync-token"
units = ["gitsync.service"]       # LoadCredential= and `secret get` from that unit
uids = []                         # other `labterm secret get` callers
max_reads_per_minute = 10         # default 60
```

Every read is refused unless a rule names the secret and the caller; the deny file stops reads at
once. keyd writes an audit record (`read`, or `read_refused` with the reason) before the value
leaves it, and refuses the read if it can't. keyd keeps no copy of a value outside the unlocked
vault in memory, and wipes values when it drops them. Values are never logged. `labterm keyd
status` lists the secrets keyd holds with their expiry, marks those that expire within 14 days or
have expired, and keyd logs a warning once per run for each of them.

## 4. age plugin for SOPS

SOPS supports age plugins (getsops/sops#1641). keyd can act as the plugin
`age-plugin-labterm`, so the host's age identity lives in the vault, not in a `keys.txt`:

- The identity item holds a normal age identity. The recipients in `.sops.yaml` stay normal age
  recipients, so people and CI encrypt as before.
- `SOPS_AGE_KEY_FILE` points to a stub that names the plugin
  (`AGE-PLUGIN-LABTERM-1...`); the plugin asks keyd to unwrap the file key and never sees the
  identity itself.

### K5: how it is built

1. Put the host's age identity in keyd's vault as a **secret** item, for example `sops-age`, with
   the value `AGE-SECRET-KEY-1...` (classic X25519, what most `.sops.yaml` files use today) or
   `AGE-SECRET-KEY-PQ-1...` (age's ML-KEM-768 + X25519 hybrid).
2. Allow callers in `keyd.toml`. An item with an `[[age]]` rule can't also have a `[[secret]]`
   rule, so the identity itself is never handed out:

   ```toml
   [[age]]
   item = "sops-age"
   units = ["flux-sops-sync.service"]   # or uids = ["sv-ansible"]
   max_reads_per_minute = 60            # unwraps per minute
   ```

3. Make the identity file once: `age-plugin-labterm identity sops-age > /etc/labterm/sops-age.txt`.
   It holds only the item's name (`AGE-PLUGIN-LABTERM-1...`), no key material, so it can be
   world-readable. Point SOPS at it: `SOPS_AGE_KEY_FILE=/etc/labterm/sops-age.txt`.
4. `labterm keyd status` lists each age identity with its public recipient (`age1...`,
   `age1pq1...`) to put in `.sops.yaml`.

When SOPS decrypts, it starts `age-plugin-labterm`, which sends the file's recipient stanzas to
keyd's `age.sock` (same mode and group as the other sockets). keyd checks the caller against the
rule (unit or uid, deny file, rate limit), writes the audit record (`unwrap` /
`unwrap_refused`, journald message "keyd age") and only then unwraps. It answers with the
16-byte file key, never the identity. Encrypting is unchanged: SOPS encrypts to the plain
recipient.

**CNSA note.** age's own wrapping is X25519 or ML-KEM-768 + X25519 with ChaCha20-Poly1305 and a
128-bit file key. That is not CNSA 2.0, whatever keyd does. The plugin removes the key file, not
the algorithm gap. The CNSA route for SOPS is a key service with AES-256: OpenBao transit
(`hc_vault_transit_uri`) or, later, a transit-compatible endpoint in keyd. Until then SOPS
through age is a dated exception (Mike, 2026-12-10); it is in the claims table of
[CNSA2.md](CNSA2.md).

## 5. Unlock at boot

keyd's enrolment secret (its token and private key) must survive a reboot without a person.
Options, best first:

| Option | Unattended | What a stolen disk image gets | Notes |
| --- | --- | --- | --- |
| **A. TPM 2.0** | Yes | Nothing | Seal with `systemd-creds encrypt --with-key=tpm2` (or `host+tpm2`). A VM without a TPM gets a virtual one: Proxmox VE can add a TPM state disk (swtpm). The swtpm state lives on the Proxmox host, so root on Proxmox can still read it. |
| **B. Network-bound (Tang/Clevis)** | Yes, on the home LAN | Nothing, off the LAN | Opens only while a Tang server answers. Good with A, or alone where A is impossible. |
| **C. Remote unlock** | No | Nothing | keyd starts sealed and waits. A manager unlocks it from the Labterm app: the app seals the unlock key to keyd's public key over sync, with a fresh nonce. After every reboot. **Replaced by a recovery code (Mike, 2026-12-10), see K4b.** |
| **D. systemd host key** | Yes | Everything (key file is on the same disk) | `systemd-creds --with-key=host`. Barely better than today's 0600 file; only keeps the secret out of backups that skip `/var/lib/systemd`. |

systemd-creds encrypts with AES-256-GCM. Its key derivation uses SHA-256, so it is CNSA 2.0 for the
payload cipher only. Per-user credentials (`--user`) need systemd 256; Ubuntu 24.04 ships 255, so
keyd runs as a system service with its own user `labterm-keyd`.

Recommendation for a VM like our automation host: **A with a Proxmox vTPM** (sealed `host+tpm2`, the VM default) and encrypted backups, and **C** as the fallback when the TPM
answer fails (for example after the VM moves). B can be added later.

### K4a: sealing with systemd-creds (built)

`labterm keyd enrol FILE --seal S` and `labterm keyd seal --seal S` choose what seals the
enrolment:

| `--seal` | systemd-creds key | When |
| --- | --- | --- |
| `tpm2` (default on hardware) | The TPM; PCR 7 (Secure Boot state), systemd's default | Hosts with a TPM |
| `host+tpm2` (default in a VM) | The TPM and `/var/lib/systemd/credential.secret` | VMs with a vTPM, and hosts where the TPM state could be copied apart from the disk |
| `host` | `/var/lib/systemd/credential.secret` only | Option D: no TPM yet. Warns: a copy of the disk opens it |
| `none` | Nothing: `enrolment.json`, 0600, owned by keyd | As in K1. Warns |

The sealed file is named `enrolment` inside (systemd refuses it under another name) and stays
owned by root. The unit loads it:

```ini
[Service]
User=labterm-keyd
StateDirectory=labterm/keyd
LoadCredentialEncrypted=enrolment:/var/lib/labterm/keyd/enrolment.cred
```

systemd opens it at start and gives keyd the plain bytes in `$CREDENTIALS_DIRECTORY/enrolment`,
a private in-memory directory only the service sees. keyd never reads the TPM itself and its user
needs no TPM access. Run by hand as root, keyd and `keyd status` open `enrolment.cred` with
`systemd-creds decrypt`. A sealed file that doesn't open is an error; keyd never falls back to a
plain file next to it. `keyd status` shows `enrolment: sealed` or warns about a plain file.

`labterm keyd seal` turns a K1 plain enrolment into a sealed one and deletes the plain file, or
seals a sealed one again another way (for example `--seal tpm2` once a `host`-sealed VM gets a
vTPM). A plain file deleted this way may still sit in old disk blocks or backups: if that
matters, enrol a new device and revoke the old one.

If the TPM answer changes (new vTPM, Secure Boot switched, VM restored on another host), systemd
can't open the credential and the unit fails to start. The recovery code (K4b) fixes that.

### VMs and hypervisor backups

keyd picks the default seal with `systemd-detect-virt --vm`: in a VM it is `host+tpm2`, on
hardware `tpm2`. In a VM the vTPM is not a chip but state the hypervisor keeps (Proxmox: a
`tpmstate` volume next to the disks, run by swtpm). `host+tpm2` means a copy of that state alone,
or of the disk alone, opens nothing.

That does not cover a **hypervisor backup**. A Proxmox backup (vzdump or Proxmox Backup Server)
of the VM holds its disks *and* its `tpmstate` volume. Restored on another Proxmox host, the copy
boots the same firmware with the same Secure Boot state, so PCR 7 matches and both halves of
`host+tpm2` are there: the copy opens the enrolment like the original. No PCR choice inside the
VM can tell the two apart. So:

- **Count a hypervisor backup of the VM as the device itself.** Whoever can read or restore it
  holds keyd's token and key.
- Encrypt those backups (Proxmox Backup Server client-side encryption), so the backup store alone
  holds nothing usable, and limit who may restore them.
- Root on the Proxmox host can read the vTPM state at any time; it is part of what you trust.
- If a backup may have leaked, revoke the device in the cabinet and enrol a new one.

After sealing in a VM, `labterm keyd enrol` and `labterm keyd seal` print a note saying this.

### K4b: recovery code (built)

> **Changed (Mike, 2026-12-10):** the fallback is a recovery code typed on the host, not an
> unlock from the app (option C). A TPM failure is rare and needs a person on the host anyway;
> the code needs no server endpoint and leaves no always-on token on disk.

- `labterm keyd enrol` (sealed) also writes `enrolment.recovery` (root, 0600): the enrolment in
  suite 2's AES-256-GCM envelope (HKDF-SHA-384) under a fresh random 256-bit key. That key is
  printed once as the **recovery code** (`LTKR-` and 64 hex digits). Keep it as a secret in your
  own vault, not in the automation vault keyd reads. The file without the code, or the code
  without the file, is worth nothing.
- `labterm keyd unlock [--seal S]` reads the code from stdin (never as an argument, so it stays
  out of the process list and shell history), opens the copy, seals the enrolment again with the
  TPM as it is now and replaces `enrolment.cred`. Then `systemctl restart labterm-keyd`.
- `labterm keyd recovery` makes a new copy and code; the old code stops working. Use it after the
  code was seen by anyone it shouldn't have been, and once on hosts sealed before K4b
  (`labterm keyd seal` also makes a copy when there is none).
- A recovery file that is lost means: enrol a new device and revoke the old one.

The code is CNSA 2.0 (AES-256, SHA-384) where the TPM seal is not: whoever holds the disk and
the code holds the enrolment, so the code is as sensitive as the device itself.

**CNSA note.** systemd-creds encrypts with AES-256-GCM, but derives the key with SHA-256 and the
TPM seal uses the TPM's own algorithms (often RSA-2048 or P-256 storage keys). It is listed in the
claims table of [CNSA2.md](CNSA2.md) as not CNSA 2.0; the enrolment's contents (the ML-KEM-1024
seed, the token) are what it protects.

Until keyd runs on the automation host, the automation key stays a 0600 file (Mike's decision, 2026-12-09).

## 6. Audit

Every list, sign, refusal and handout is one structured journald entry from the `labterm-keyd`
unit:

| Field | Example |
| --- | --- |
| `MESSAGE_ID` | fixed per event type (`list`, `bind`, `sign`, `refuse`, `read`, `read_refused`, `unwrap`, `unwrap_refused`; later `unlock`, `sync`) |
| `LABTERM_ITEM` | `automation-ecdsa-p384`, or a secret's name |
| `LABTERM_UNIT` / `LABTERM_UID` / `LABTERM_EXE` | `ansible-pull.service` / `sv-ansible` / `ssh` |
| `LABTERM_HOSTKEY` | `SHA256:...` of the bound host key |
| `LABTERM_RESULT` | `ok` / `denied:unbound` / `denied:forwarded` / `denied:host` / `denied:caller` / `denied:rate` / `denied:binding` / `denied:audit`; for secrets `denied:no-rule` / `denied:caller` / `denied:not-in-vault` / `denied:rate-limit` / `denied:deny-file` |

The host's log shipper sends the journal to VictoriaLogs, where a rule can alert on refusals or on
use outside the usual hours. keyd also posts a summary event (counts per item and result, no
values, no host keys) to the team audit log once an hour, so the cabinet shows that a device is
alive and what it did.

## 7. Revocation and rotation

- **Revoke the device** in the cabinet: the token dies at once.
- **Token expiry:** a keyd token works for a year, like a bridge token. It is sealed into the
  enrolment, so it can't be swapped for a new one: the cabinet warns 30 days before the end, and
  you enrol a new device and revoke the old one.
- **Rotate the vault key** (any manager): keyd can no longer read new items. keyd sees the new key
  version, stops serving and says "enrol a new keyd device"; the cabinet marks the device the same
  way. A device is never re-sealed to a new key: enrol a new one and revoke the old one.
- **What is not undone:** values keyd already handed out. Rotate them at the source (new GitLab
  token, new SSH key on the hosts). The design keeps this list short on purpose.
- `/etc/labterm/keyd.deny` stops keyd at once without the server, like `/etc/labterm/deny` for
  host access.

## 8. Install (K6)

`cargo deb -p labterm-cli` builds the `labterm-keyd` package. It installs:

| Path | What |
| --- | --- |
| `/usr/bin/labterm`, `/usr/bin/age-plugin-labterm` | The programs |
| `/usr/lib/systemd/system/labterm-keyd.service` | The service: user `labterm-keyd`, no capabilities, read-only system, no core dumps |
| `/usr/lib/sysusers.d/labterm-keyd.conf` | The `labterm-keyd` user and group |
| `/usr/lib/tmpfiles.d/labterm-keyd.conf` | `/etc/labterm` (root) and `/var/lib/labterm/keyd` (0750, keyd) |
| `/usr/share/labterm-keyd/keyd.toml.example` | A commented config |
| `/usr/share/labterm-keyd/enrolment.conf` | The drop-in that loads the sealed enrolment |

The service is neither enabled nor started on install. On a new host:

```sh
sudo apt install ./labterm-keyd_*.deb
sudo install -m 644 /usr/share/labterm-keyd/keyd.toml.example /etc/labterm/keyd.toml
sudoedit /etc/labterm/keyd.toml                 # rules for this host
sudo labterm keyd enrol /path/to/enrolment.json  # from the cabinet; shows the recovery code once
sudo install -D -m 644 /usr/share/labterm-keyd/enrolment.conf \
    /etc/systemd/system/labterm-keyd.service.d/enrolment.conf   # not with --seal none
sudo systemctl daemon-reload
sudo systemctl enable --now labterm-keyd
sudo usermod -aG labterm-keyd sv-ansible         # each caller that needs a socket
labterm keyd status
```

The state directory comes from tmpfiles.d, not from `StateDirectory=`: systemd would chown
everything in it to keyd, and `enrolment.cred` and `enrolment.recovery` stay root's. The unit
keeps `/proc` visible (no `ProtectProc=invisible`) because keyd reads its callers' cgroups to
learn their unit. Change the unit only with `systemctl edit labterm-keyd`.

Every main commit that changes keyd publishes the package as the prerelease `devel-<build>-keyd`
(`devel-keyd.yml`), and a release tag adds `labterm-keyd_<version>-1_{amd64,arm64}.deb` to the
release (`keyd-deb.yml`, called by `release.yml`). Both are built on Ubuntu 22.04 to keep the glibc
need low, and need systemd 252 or newer, so they install on Debian 12 and Ubuntu 24.04 or newer, not
on Ubuntu 22.04 (systemd 249). The build fails if the package ever needs a newer glibc than Debian 12
has, and CI installs it on Ubuntu 24.04 to check the user, directories and unit. Still to come (K6b): the Ansible role `labterm_keyd` in the infrastructure repo.

## Threat model

| Attacker | Gets today (0600 file) | Gets with keyd |
| --- | --- | --- |
| Copy of the VM disk | The key | Nothing (option A/B/C) |
| Hypervisor backup of the whole VM (disk and vTPM state), restored | The key | The enrolment, like the device itself; encrypt and restrict these backups ("VMs and hypervisor backups") |
| Non-root user on the host | Nothing unless in the group | Signatures for allowed hosts while in `labterm-keyd`, all logged |
| Root on the host | The key, for ever | Signatures and values while keyd runs; stops at revocation |
| Labterm server or its database | Nothing | Ciphertext only; cannot add a key or swap the vault key (the vault key commitment is pinned at enrolment) |
| A stolen enrolment file | n/a | Deleted after enrolment; if kept, revoke the device |

The main gain is that root on the automation host no longer gets a key it can take away and use
for ever, and every use leaves a line in the logs. The main new risk is a bug in keyd's policy
code; it is small, local-only and covered by the same review rule as `labterm-host`.

The full threat model, with what keyd does not protect against, is in
[threat-model.md](threat-model.md#labterm-keyd).

## Steps and size

Each step is its own PR. Crypto, sync and host-side code merge by hand after a second look.

| Step | What | Size |
| --- | --- | --- |
| K0 | This design and decision 0002 | done when merged |
| K1 | `labterm-cli` crate, keyd device type in server and cabinet, enrolment, sync of one suite 2 vault, `keyd status` | 1-1.5 weeks |
| K2 | Agent: session-bind, host and caller policy, rate limit, audit to journald (#378) | 1 week |
| K3 | Secrets: `secret` item kind on all clients, credential socket, `secret get` | 1 week |
| K4 | Unlock: TPM2 via systemd-creds (K4a), recovery code (K4b) | 1 week |
| K5 | age plugin | 0.5-1 week |
| K6 | Packaging: deb and systemd unit, docs, threat model (K6a); devel and release builds, Ansible role `labterm_keyd` (K6b) | 0.5 week |
| K7 | Runner keys for agent host access (phase 2) served by keyd | 0.5 week |

About 5-6 weeks for one person. K1 waits for CNSA 2.0 step 4b. K3 is the first point where the automation host
gains something real (its first token); K2 replaces the 0600 automation key.

## Decided (Mike, 2026-12-10)

- **Unlock on the automation host:** a Proxmox vTPM (option A), with remote unlock (C) as the
  fallback. Later the same day the fallback became a recovery code typed on the host (K4b).
- **SOPS:** the age plugin first (K5). A CNSA key service (OpenBao transit or a transit-compatible
  endpoint in keyd) only if it turns out to be needed; until then SOPS through age is a dated CNSA
  exception.
- **Runner keys** for agent host access live in keyd, planned after K2 (step K7). keyd never holds
  a key that signs command tickets: those stay with people (security key and approval in the app),
  so a compromised automation host can't approve its own commands.
- **Labdex** gets no keyd device for now. Its git sync token stays in Labdex's own vault. Decide
  again after K3, depending on how much the manual unlock of Labdex's vault after restarts gets in
  the way.
