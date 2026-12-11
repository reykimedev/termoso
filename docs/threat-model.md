# Threat model

What Labterm protects, from whom, and where it stops, one section per part that runs on its own.
Update a section when that part gains a new way in.

| Part | Threat model |
| --- | --- |
| Labterm Web | [web/threat-model.md](web/threat-model.md) |
| `labterm keyd` (automation hosts) | [below](#labterm-keyd) |
| Planner and vault zone, links and signed runs (planned) | [ONE_PRODUCT.md, Failures and attacks](ONE_PRODUCT.md#12-failures-and-attacks) |

The apps, the sync server and the relay don't have a page here yet. Their design notes are in
[ARCHITECTURE.md](ARCHITECTURE.md), [CNSA2.md](CNSA2.md) and [SECURITY_REVIEW.md](SECURITY_REVIEW.md).

## `labterm keyd`

keyd runs on an automation host and serves SSH keys, secrets and age identities from one small
suite 2 team vault ([KEYD.md](KEYD.md)). Built in steps K1 to K6.

### What it protects

| Asset | Where it lives |
| --- | --- |
| SSH private keys, secret values, age identities | The keyd vault on the Labterm server (ciphertext); in keyd's memory while it runs. Never written to disk in the clear, never sent to a caller (keys sign, age identities unwrap, only secret values leave) |
| The enrolment (device key, sync token, vault key commitment) | `/var/lib/labterm/keyd/enrolment.cred`, sealed with systemd-creds (TPM, TPM and host key, or host key), root-owned; systemd hands it to the service in memory |
| The recovery copy of the enrolment | `enrolment.recovery`, AES-256-GCM under a random 256-bit recovery code shown once at enrolment |
| Which caller may use what | `/etc/labterm/keyd.toml` (root-owned), on top of what the vault holds |
| The record of every use | journald (`SYSLOG_IDENTIFIER=labterm-keyd`, one MESSAGE_ID per event) |

### Who could attack, and what stops them

| Attacker | Could try | What stops it |
| --- | --- | --- |
| Someone with a copy of the VM disk | Read the keys | The disk holds only the sealed enrolment and ciphertext. With `tpm2` or `host+tpm2` it needs the (v)TPM too |
| Someone who restores a whole hypervisor backup (disks and vTPM state) | Run the copy as the device | Nothing inside the VM tells the copy apart; encrypt and restrict those backups, and revoke the device if one leaks ([KEYD.md](KEYD.md#vms-and-hypervisor-backups)) |
| A local user not in `labterm-keyd` | Use the sockets | Socket mode 0660 (keyd refuses modes open to others), runtime directory 0750 |
| A local user or unit in the group | Use a key, secret or identity it has no rule for | Every request is checked against `keyd.toml` by the caller's uid (`SO_PEERCRED`) or its systemd unit (cgroup, only below `system.slice`), before keyd looks at the item; refusals are logged |
| An allowed caller | Sign in to a host it shouldn't, or sign something that isn't a sign-in | Session binding (OpenSSH 8.9+) and the host's key must be pinned in the vault (`hosts`); `unbound` signing is off unless a rule turns it on |
| An allowed caller | Copy the key and use it elsewhere | Keys and age identities never leave keyd; rate limits per rule; every use logged |
| A process that claims a unit | Get a unit's secret through `cred.sock` | Only uid 0 may connect (systemd itself); the unit name comes from systemd's abstract peer address |
| The Labterm server or its database | Read the vault, or slip a key in | Ciphertext only; the vault key commitment is pinned at enrolment, so a swapped vault key is refused |
| Root on the host | Take the keys away | Root can use what keyd serves while keyd runs and could read keyd's memory; it can't get a key that outlives revocation from a file. Revoke the device in the cabinet |
| Someone who learns the recovery code | Open the recovery copy | Needs the file from the host too; keep the code in a personal vault, not the automation vault |

### The service

The package's `labterm-keyd.service` runs keyd as its own user, with no capabilities, a read-only
system, no home directories, private `/tmp` and devices, no core dumps and a system call filter
(`systemd-analyze security` rates it 1.5, "OK"). It keeps `/proc` visible because keyd reads its
callers' cgroups, and keeps the network because it syncs with the Labterm server.

### What keyd does not protect against

- **Root on the host while keyd runs.** Root can join the group, read keyd's memory or replace the
  binary. keyd limits how long root's access lasts (until revocation) and leaves a record; it
  doesn't stop it.
- **A compromised Labterm client of a vault member.** Whoever can write the keyd vault decides
  what keyd holds. Keep its members few.
- **Logs off the host.** The audit trail is journald on the host; ship it elsewhere if root on the
  host must not be able to erase it.
- **CNSA 2.0 gaps** listed in [CNSA2.md](CNSA2.md): systemd-creds derives its key with SHA-256, and
  age (SOPS) uses X25519 or ML-KEM-768. Both are dated exceptions.
