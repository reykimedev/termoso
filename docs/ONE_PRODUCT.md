# Labterm with Labdex inside: one product, two zones

Status: **design, accepted** (Mike, 2026-12-11), [decision 0005](decisions/0005-one-product-two-zones.md).
Nothing here is built unless it says so. The build is tracked in the roadmap epic
[#502](https://github.com/reykimedev/termoso/issues/502); code starts after the current core has run
for a few weeks.

Labdex (an inventory and planner for homelabs, [labdex-app/labdex](https://github.com/labdex-app/labdex))
becomes part of Labterm. The product is called **Labterm**; Labdex becomes its **planner**. To a
person it is one product: one sign-in, one install, one app and one program on each host. Inside it
stays two zones with a wall between them, because the two halves need opposite trust.

## Contents

1. [The rule](#1-the-rule)
2. [Two zones and the wall](#2-two-zones-and-the-wall)
3. [What merges and what stays apart](#3-what-merges-and-what-stays-apart)
4. [Where things run](#4-where-things-run)
5. [Hosts, host groups and links](#5-hosts-host-groups-and-links)
6. [Signing](#6-signing)
7. [Leases and offline use](#7-leases-and-offline-use)
8. [The vault moves to Labterm](#8-the-vault-moves-to-labterm)
9. [Signed runs](#9-signed-runs)
10. [Permissions](#10-permissions)
11. [Keys](#11-keys)
12. [Failures and attacks](#12-failures-and-attacks)
13. [What changes in today's code](#13-what-changes-in-todays-code)
14. [Milestones](#14-milestones)
15. [Gaps and open points](#15-gaps-and-open-points)

## 1. The rule

**Servers store and pass on; they never decide.** Only people, from their own devices and with a
security-key touch, sign links and runs. Hosts check every signature themselves. The planner can
propose; it can never sign.

## 2. Two zones and the wall

| | Planner zone (today Labdex) | Vault zone (today Labterm's server) |
| --- | --- | --- |
| Does | Inventory, drift, services page, plans (Ansible check, OpenTofu plan), changes as merge requests, read-only plugins | Sync server (ciphertext only), relay for SSH, signed logs (members, host groups, links, runs), leases |
| Sees | Inventory and plans in plain text, by design. Never a secret value unless a person links one field to it | Ciphertext, public keys, signed records and metadata. Never plaintext |
| Holds | Its own database; one device of its own (an API bridge) that can propose and read results | Its own database; no signing key a host would trust for a link or a run |
| Can't | Sign a link or a run; read an item nobody linked to it | Read, forge or widen anything; extend a link past its signed expiry |

They run as **separate processes with separate databases and service users**, inside one install.
Sharing a process or a database would put the planner's plaintext and a bug in either half next to
the vault, and would undo end-to-end encryption.

Only three things cross the wall:

1. **Proposals** from the planner to the vault zone (unsigned): "link this", "run this".
2. **Ciphertext**: links, leases, run requests and results, as for any device.
3. **Results** that hosts encrypt to the signer and to the planner's device.

A hacked planner can propose nonsense, which the person sees on the approval card before signing.
A hacked vault server sees ciphertext.

```
 person's app ──sign-in (OIDC)──▶ shared front ◀── planner screens
      │ signs (touch)                 │
      ▼                               ▼
 ┌────────────── one install, one domain, one sign-in ──────────────┐
 │  Planner zone            ║ wall ║          Vault zone            │
 │  inventory, plans, MRs   ║──────║ proposals ▶ sync server, relay │
 │  own DB, bridge device   ║◀─────║ results    signed logs, leases │
 └───────────────────────────────────────────────┬──────────────────┘
                                                 │ ciphertext (pull, HTTPS)
                                                 ▼
                              every host: labterm (host, keyd, agent modes)
```

## 3. What merges and what stays apart

| Part | Merge? | How |
| --- | --- | --- |
| Name, look, docs | Yes | Labterm. One docs site with "Inventory", "Vault" and "Hosts" chapters |
| Sign-in and roles | Yes | One OIDC app, the handbook roles `viewer`, `operator`, `admin`. OIDC decides who may *open* the app and the planner; vault access comes only from the person's keys |
| App | Yes, later | The Labterm apps gain planner screens (inventory, changes, approvals, drift). The planner's own web UI stays as an admin console until the apps cover it |
| Install | Yes | One compose file and one Helm chart with both zones, the relay and the front; two databases, two service users, one backup job |
| Host program | Yes | One `labterm` package with host, keyd and agent modes, each off until enabled; one enrolment per host |
| Labdex host agent (Go) | Replaced over time | Its read-only facts move into the agent mode; until then both can run |
| Planner and vault server | **No** | Separate processes, databases and service users |
| Repositories | **No** | `labdex-app/labdex` (Python and Go) and this repo (Rust) stay apart, with shared API contracts tested in both CIs and one release train. A monorepo can come later if it helps |
| Vault | **Moves to Labterm** | All of Labdex's vault items move here; the planner keeps references only ([section 8](#8-the-vault-moves-to-labterm)) |
| SOPS in git | Stays | Static infrastructure secrets that Flux and Ansible read from git stay in SOPS. The vault is for people's secrets, app credentials and machine identity |

## 4. Where things run

| Part | Where | Notes |
| --- | --- | --- |
| Vault zone (sync server, relay) | Public, for example `sync.example.com` | Serves only the vault API and the relay. One replica: session logs stay on the single volume (decided 2026-12-11, see [HA.md](HA.md)) |
| Planner zone | Private network only (mesh or LAN) | Never public. Reaches git, the vault zone (as a device) and hosts read-only |
| Shared front | Next to whichever zone serves it | Holds no keys and no plaintext secrets |
| People's apps | Desktop, phone, browser | **Signing happens in the desktop and mobile apps**, not in Labterm Web, because the web front serves the code that would sign |
| Hosts | Anywhere | Pull over HTTPS; open no port for this; need no mesh VPN for links or runs |

The zones may run in different places (vault zone in a cluster, planner at home) and still be one
product with one install definition.

## 5. Hosts, host groups and links

**Model C** (decided): each host is a device, hosts join host groups, and items are linked into a
host or a group with a policy the person signs.

- **Host device.** One identity per host, made at enrolment: ML-KEM-1024 and ML-DSA-87 keys,
  sealed with the (v)TPM through systemd-creds as keyd does today ([KEYD.md](KEYD.md), K4a). Host,
  keyd and agent modes use the same device. It replaces today's separate `labterm-host` key, keyd
  device and Labdex agent certificate.
- **Host group.** A restricted group ([VAULT_POLICIES.md](VAULT_POLICIES.md)) whose members are
  host devices. Restricted groups already have their own key and an ML-DSA-87 signed membership log
  (CNSA step 5a).
- **Link.** One item, or some of its fields, put into a host or group:
  1. the item key is sealed again to the target (ML-KEM-1024, envelope v2);
  2. a policy is signed into the group's log (ML-DSA-87);
  3. the app that holds both sides re-seals the link when the source changes. Unlink revokes it
     and asks to rotate the source.

A link is not a pointer the server follows: the server can't read the source. It is a fresh sealed
copy plus a signed policy.

### What a link carries

Field names are illustrative; the format is fixed in the build ([#508](https://github.com/reykimedev/termoso/issues/508)).

```yaml
link:
  item:     deploy-backup            # source item, team vault "infra"
  fields:   [private_key]            # omitted = the whole item
  target:   group:docker-hosts       # or host:host-a
  use:      sign                     # sign | unwrap (age) | read (secret value)
  hosts:    [host-a, host-b]
  callers:
    users:  [sv-deploy]
    groups: [deploy-ops]
    units:  [compose-pull.service]
  ssh_hosts: pins                    # sign only for pinned host keys
  rate:     30/min
  expires:  2027-03-31
  offline:  deny                     # deny | grace:15m | keep
  signed_by: <device id> (ML-DSA-87), log entry 42
```

### Checks on the host, in order

1. The link is signed by a device whose person held "manage links" on the target and "share" on the
   item at that log entry; it isn't revoked or expired; the log traces back to the pin made at
   enrolment, and is not older than the newest head this host has seen.
2. This host is in `hosts`, and in the group if the target is a group.
3. The lease is current, or the link's offline mode allows use ([section 7](#7-leases-and-offline-use)).
4. The caller's uid, gid, supplementary groups or system unit is in `callers`. The local
   `keyd.toml` may narrow this further, never widen it.
5. The use matches: a `sign` link never hands out the key; `read` is only for secret values.
6. For SSH: session binding and host pin, as today. Then the rate limit, an audit line, and the answer.

keyd already does the caller, use, SSH, rate and audit checks against `keyd.toml` (K2). The signed
policy, host and group membership, leases and Unix groups are new. Unix groups come from
`/proc/<pid>/status` after `SO_PEERCRED`.

Why model C and not the other two:

| Model | For | Against |
| --- | --- | --- |
| A. One vault per host (keyd today) | Simplest, built | A shared credential is copied into many vaults by hand |
| B. Hosts join one group vault | One place per shared value | Every host in the group can use every item in it |
| **C. Device + groups + links** | Shared values live once; each item says which hosts and users may use it; revoking one host or one link is one step | More to build: several sources in keyd, re-sealing, policy signing |

## 6. Signing

| Step | What happens |
| --- | --- |
| Signing key | Per device, never synced: each device makes its own ML-DSA-87 key that never leaves it. The person's account key only signs "this device is mine", with a security-key touch. One lost device means revoking that device; the log shows which device signed |
| Touch | A signature counts only after a fresh WebAuthn user verification. The signing key is in memory only while signing. Security keys can't make ML-DSA signatures yet: the touch unlocks the key, the hardware key does not sign |
| Record | The signed link or run goes into the group's ML-DSA-87 log with item, target, fields, use, callers, rate, expiry, offline mode and the log head it builds on |
| Second device | Optional per group (on for high-value groups): the laptop prepares, the phone shows exactly what is granted and signs a second time. Stops malware on an unlocked laptop from changing what is signed |
| Vault unlock | A stolen, locked device must not be able to sign. Vault locks with a security key are built in crypto (`crates/labterm-crypto/src/vault_lock.rs`, FIDO2 `hmac-secret`); a team policy `unlock = security_key` (with an optional allowlist of key models) makes it required. Plus lock on sleep and a short auto-lock ([#512](https://github.com/reykimedev/termoso/issues/512)) |
| Who | People only. Never the planner, a host or the server |

## 7. Leases and offline use

Two clocks:

- The **link** a person signs lasts long, for example 90 days.
- The host also holds a **lease** of 2 to 5 minutes, renewed by checking in with the sync server
  and signed by a server lease key. The server can keep a link alive or let it lapse; it can never
  create one or extend it past the signed expiry. Revoking means the server stops renewing, so a
  revoke takes effect within minutes. The host counts lease time with its monotonic clock.

Offline mode, per link:

| Mode | Use for | When the server can't be reached |
| --- | --- | --- |
| `deny` | SSH and git keys | Use stops when the lease ends |
| grace window (for example 15 minutes) | Most credentials | Use continues for the window, then stops |
| `keep` | Credentials a service needs to boot | Use continues until the link's own expiry, so an outage doesn't stop every service |

A short lease guards signing and decryption; it can't take back a password a service already read.

## 8. The vault moves to Labterm

Decided: every vault item Labdex holds moves into Labterm, end-to-end encrypted on suite 2 keys.

- **Structured items** ([#514](https://github.com/reykimedev/termoso/issues/514)): a path
  (`infra/db/app`) and typed fields (plain, secret, file, TOTP, SSH key), with history, rotation date
  and an audit line per field read. They extend the `secret` item kind (K3a), which holds one value.
- **Field-level links:** a link names fields; a field it doesn't name never reaches the host.
  Delivery is one systemd `LoadCredential=` per field, or the whole item as env or JSON for one
  unit, or `labterm secret get <path> <field>`.
- **The planner keeps references** such as `vault://infra/db/app#user`, and resolves one through
  its own device when a plugin needs it. Its pages show the reference and an "Open in Labterm" link,
  never the value.
- **Move:** import once through the planner's device, keep Labdex's store read-only for two weeks,
  then delete it. That retires Labdex's Fernet store (AES-128) and closes its dated CNSA exception.
- **Host keys instead of agent forwarding:** a host that needs git gets its own key, created in
  the app, registered as a read-only deploy key on one repository and linked with `use: sign`,
  callers limited and the git server's host key pinned. It works with nobody signed in, the private
  key never leaves keyd, and agent forwarding can be turned off.

This revisits "no keyd device for Labdex for now" in [decision 0002](decisions/0002-labterm-keyd.md):
the planner gets a device, but one that can only read what is linked to it and propose
([#515](https://github.com/reykimedev/termoso/issues/515)).

## 9. Signed runs

```
1 change in planner → 2 merge request → 3 person merges → 4 planner proposes run
→ 5 person signs (touch) → 6 agent on each host checks and runs → 7 result encrypted to the signer
```

- A **run request** names the commit, playbook, hosts, a hash of the variables, an expiry and a
  nonce, signed with ML-DSA-87 by a person with "sign runs".
- The host's **agent mode** pulls it over HTTPS, checks the signature, permission, host, expiry and
  nonce, fetches exactly that commit with its own deploy key, takes secrets from keyd, runs Ansible
  locally, and encrypts the output to the signer. The planner gets ok or failed, and the output only
  if it is linked to it.
- Fixed job types, no shell, each write type switched on in the host's own config, as the handbook
  agent protocol asks. **Signed schedules:** a schedule signed once runs from a host timer until its
  expiry.
- Agentless SSH from the planner stays as the fallback.
- Nothing runs without step 5, so a hacked planner, git server or sync server can't start a run.

The handbook's agent protocol assumes a hub that signs jobs with its own key; this design needs a
second model (person-signed, pulled over HTTPS), tracked in
[bitsandbricks-ch/handbook#21](https://github.com/bitsandbricks-ch/handbook/issues/21).

## 10. Permissions

| Permission | On | Allows | Needs |
| --- | --- | --- | --- |
| view | vault, group | See items (and the fields their rules allow) | Membership |
| write | vault | Add or change items | Membership and role |
| share | item or vault | Use an item as the source of a link | Role |
| manage | host group | Add or remove member hosts and managers | Role and touch |
| manage links | host, host group | Create, change and revoke links on it | Role, touch, and the second device if the group asks |
| sign runs | host, host group | Approve run requests for its hosts | Role, touch, and the second device if the group asks |
| enrol | team | Enrol a new host device | Role and touch |

They come from the signed logs, not from the server, and are never granted to the planner, a host
or the server.

## 11. Keys

| Key | Algorithm | Lives | Does | Status |
| --- | --- | --- | --- | --- |
| Account key | ML-KEM-1024 + ML-DSA-87 (suite 2) | The person's devices, wrapped | Opens vault copies; certifies devices | Built |
| Device signing key | ML-DSA-87 | One per device, never leaves it | Signs links and runs | Planned |
| Vault key | AES-256-GCM | Sealed to each member with ML-KEM-1024 | Encrypts items | Built |
| Vault lock key | ML-KEM-1024, wrapped under the security key's `hmac-secret` | The person's devices | A vault copy needs the account key and the security key | Crypto built, policy planned |
| Group key and log | ML-KEM-1024 envelopes, ML-DSA-87 log | Sealed copies on the server | Host groups | Built (5a) |
| Host device key | ML-KEM-1024 (ML-DSA-87 planned) | The host, sealed by the (v)TPM | Opens the host's links | Built for keyd (K1, K4) |
| Server lease key | ML-DSA-87 | Vault zone | Signs leases | Planned |
| Run request | ML-DSA-87 signature | Vault zone, ciphertext results | Starts a run | Planned |
| Ticket signer (agent host access) | Ed25519 today | People's devices, never keyd | Single-use host tickets | Gap: move to ML-DSA-87 |
| SSH keys | ECDSA P-384 | keyd | Sign-ins, deploy keys | OpenSSH has no ML-DSA |

## 12. Failures and attacks

| Part | Attacker or outage gets | Still safe | Limit it with |
| --- | --- | --- | --- |
| Vault server down | No sync, no new devices, leases lapse | Apps offline; `keep` and grace links; people's SSH and break-glass | Offline mode per link |
| Vault server hacked | Ciphertext; metadata; can hold back updates | Can't read items or forge links or runs; older log heads are refused | It can keep a revoked link alive until its signed expiry: keep expiries short for high-value links |
| Planner hacked | Inventory, plans, the fields linked to it, its git token (merge requests only) | Can propose, not sign; merge requests still need a person | Link narrowly to the planner; short token expiry |
| Host hacked | Its linked values; use of its linked keys within the rate | Other hosts, unlinked items, other fields | Revoke the device; rotate what it held (the app lists it) |
| Person's device hacked while unlocked | What that person can sign, if they touch the key | Anything outside their permissions | Second-device approval for high-value groups; revoke the device |
| Person's device stolen while locked | Nothing without the password and the security key | Everything | Vault lock required by policy |
| OIDC provider hacked | Can open the app and planner UI | Vaults (key-based), runs (signed) | The vault never trusts the OIDC provider |
| Git server hacked | Secrets as SOPS ciphertext; can push commits | Agents run only the commit a person signed | Protect `main`; other tools that apply pushed commits stay exposed |

## 13. What changes in today's code

| Area | Today | Change |
| --- | --- | --- |
| keyd sources | Exactly one suite 2 team vault per device ([0002](decisions/0002-labterm-keyd.md), amended) | Several sources: its own links and its host groups |
| Policy | Local `keyd.toml` only | Signed link policy; `keyd.toml` narrows |
| Callers | uid or system unit | Also gid and supplementary groups |
| Host identity | `labterm-host` key, keyd device, Labdex agent certificate (P-256) | One host device per host |
| Secret items | `secret` kind, one value (K3a) | Structured items with typed fields |
| Signed runs | Tickets for one command (Ed25519) | Run requests signed with ML-DSA-87, pulled by the agent mode |
| Planner | Runs playbooks itself over SSH | Proposes through its device; agents run; SSH stays as fallback |
| Labdex vault | Fernet store with its own items | Imported, read-only, removed |
| Install | Two installs | One bundle, two zones |

## 14. Milestones

Ordered by what helps with day-to-day lab upkeep first (Mike, 2026-12-11): see the lab, approve fixes
from the app, signed runs, hosts holding their own keys, the vault move, one host program. Each
milestone is useful on its own. Rough sizes for one person, not estimates. Milestones 1 and 2 are
un-parked; the rest start on Mike's go. The epic [#502](https://github.com/reykimedev/termoso/issues/502)
keeps the live list.

| Milestone | What it gives | Size | Issues |
| --- | --- | --- | --- |
| 1 · See the whole lab | One sign-in, shared look, links both ways; a read-only Lab panel with hosts, status and drift from the planner. Touches no key | 2-3 weeks | #504, #521, #118, labdex-app/labdex#127, #94 |
| 2 · Approve fixes from the app, one install | Approve planner plans from the app (interim: the planner's own rules and a scoped token); zone colours; one bundle with two zones and two databases | 3-4 weeks | #123, #120, #505, labdex-app/labdex#97, #98, #128 |
| 3 · Signed runs | Host devices, device signing keys, security-key unlock, agent mode, approval card that signs; the planner proposes | 5-7 weeks | #507, #511, #512, #516, #517, labdex-app/labdex#132 |
| 4 · Hosts hold their own keys | Signed links, multi-source keyd, Unix groups, leases, link UI | 3-4 weeks | #508, #509, #510, #513 |
| 5 · Vault moves over | Structured items, field links, planner device, Labdex import and removal, `vault://` references | 2-3 weeks | #514, #515, labdex-app/labdex#130, #131 |
| 6 · One app, one host program | All planner screens in the apps; one host package; Labdex agent retired | 4+ weeks | #518, #519, labdex-app/labdex#133 |

Across all milestones: shared API contracts and one release train (#506, labdex-app/labdex#129),
starting with the read-only endpoints milestone 1 reads. Prerequisites in flight: keyd packaging
(#484), the team vault key log (#473).

The interim approvals in milestone 2 trust the planner and its sign-in, as the planner's web UI does
today. Milestone 3 replaces them with runs a person signs on a device.

## 15. Gaps and open points

- **Security keys can't sign ML-DSA-87.** The touch gates the device key; it doesn't make the
  signature. Listed in [CNSA2.md](CNSA2.md).
- **Ticket signatures** for agent host access are Ed25519 ([#348](https://github.com/reykimedev/termoso/issues/348));
  the run requests here replace them for automation, and people's tickets move to ML-DSA-87.
- **SSH keys stay P-384** until OpenSSH has ML-DSA (CNSA step 9).
- **A hacked vault server can keep a revoked link alive** until its signed expiry by renewing the
  lease. Short expiries for high-value links limit it.
- **Lease and run formats**, the contract files and where they live are fixed in the build issues.
- **Handbook:** the agent protocol needs a person-signed, pull-based model
  ([bitsandbricks-ch/handbook#21](https://github.com/bitsandbricks-ch/handbook/issues/21)).
