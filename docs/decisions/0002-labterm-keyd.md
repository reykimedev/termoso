# 0002: `labterm keyd` for automation keys and a few secrets

Status: **accepted** (Mike, 2026-12-10). A security review comes before any code. Design: [KEYD.md](../KEYD.md).

## Context

Automation hosts hold their SSH key and tokens in 0600 files. Anyone who copies the disk or a
backup, or who once had root, keeps the key for ever, and nothing records its use. Labterm already
has the pieces to do better: headless devices with sealed vault keys (the API Bridge), restricted
groups with signed membership (collections), and its own SSH agent that only lists and signs.

The wider decision (roadmap, 2026-12-09) is that the Labterm vault holds people's secrets plus
machine identity through keyd. Static infrastructure secrets stay in git with SOPS, dynamic
secrets would go to OpenBao, and Labdex holds references only.

## Decision

- **keyd is a headless Labterm device** enrolled from the cabinet like a bridge, granted one
  restricted group (collection) with viewer rights, and pinned to that collection's signed
  membership log. It starts on suite 2 keys (ML-KEM-1024, ML-DSA-87).
- **SSH keys never leave keyd.** It serves them through `agent_server.rs` (list and sign only),
  adds `session-bind@openssh.com` checks, refuses forwarded and (by default) unbound requests, and
  signs only for host keys pinned in the collection and for callers named in local policy.
- **A handful of secrets** reach systemd units through `LoadCredential=` on a keyd socket, with
  `labterm secret get` as a fallback. keyd is not a general secrets manager.
- **Unlock at boot** uses a TPM 2.0 (a Proxmox vTPM for VMs), with remote unlock from the app as
  the fallback.
- **SOPS** goes through an age plugin first. A CNSA key service comes only if needed; until then
  SOPS through age is a dated CNSA exception. A key file on the same disk is not an option.
- **Runner keys** for agent host access live in keyd (after K2); **ticket signer keys never do**.
- **No keyd device for Labdex** for now; revisit after K3.
- **Every use is audited** to journald (shipped to VictoriaLogs), with a value-free summary in the
  team audit log.
- Until keyd exists, automation keys stay 0600 files (no interim TPM step).

**Amended (Mike, 2026-12-10):** keyd reads from its own small suite 2 team vault instead of a
collection, until collection grants move to CNSA keys (CNSA 2.0 step 5). See
[KEYD.md, Enrolment](../KEYD.md#1-enrolment).

**Amended by [0005](0005-one-product-two-zones.md) (Mike, 2026-12-11):** keyd will read several
sources (its own signed links and the host groups it belongs to) under a signed link policy that
`keyd.toml` only narrows, and the planner gets a limited device of its own. Not built yet.

## Alternatives

- **Keep 0600 files:** simple, but no audit, no revocation and keys that leak for ever.
- **systemd-creds and a plain `ssh-agent`, no Labterm:** hides the key at rest on a host with a
  TPM, but there is no central revocation, no host policy and no audit of signatures.
- **OpenBao for everything:** a full secrets service to run, back up and unseal, for fewer than ten
  values; and the unseal problem comes back on the OpenBao host. Kept for dynamic secrets only.
- **Bridge with a new flag instead of a new binary:** the bridge has an HTTP listener and write
  rights; keyd should have neither.

## Consequences

- One more device type on the server and in the cabinet; one new crate (`labterm-cli`) that
  runs on automation hosts and merges by hand like `labterm-host`.
- Root on an automation host can still use keys while keyd runs, but can no longer take them away,
  and revoking the device in the cabinet ends it.
- SOPS through keyd (age plugin) removes the age key file but stays outside CNSA 2.0, because age
  wraps with X25519 or ML-KEM-768 and ChaCha20-Poly1305. A CNSA route needs an AES-256 key service.
- New secret item kind (`secret`) on every client.

## Handbook

The handbook's security chapter says secrets come through environment variables, `*_FILE` or a
vault. keyd with `LoadCredential=` is a concrete way to do the `*_FILE` part for service accounts
on our own hosts. If this is accepted, offer a handbook PR that names it for automation hosts.
