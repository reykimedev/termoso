# 0005: Labterm with Labdex inside: one product, two zones

Status: **accepted** (Mike, 2026-12-11). Design only; code starts after the current core has run
for a few weeks. Every step that touches keys, signing or sign-in needs the security review
([SECURITY_REVIEW.md](../SECURITY_REVIEW.md)) and is merged by hand. Design:
[ONE_PRODUCT.md](../ONE_PRODUCT.md). Roadmap: [#502](https://github.com/reykimedev/termoso/issues/502).

## Context

Labdex (inventory, plans, git sync, a host agent and its own Fernet secret store) and Labterm
(end-to-end encrypted vault, SSH client, keyd) grew side by side for the same people and hosts.
Using both means two sign-ins, two installs, two programs on each host, two places for secrets, and
playbook runs that only need the planner's say-so. Mike asked for one product, and for credentials
that reach a host only for named Unix users.

The two halves need opposite trust: the planner must read inventory and plans in plain text; the
vault server must never read anything.

## Decision

1. **One product named Labterm**, with Labdex as its planner. One front, one sign-in, one install,
   one app, one host program (`labterm` with host, keyd and agent modes, each off until enabled).
2. **Two zones behind a wall.** The planner and the vault server stay separate processes with
   separate databases and service users. Only proposals, ciphertext and encrypted results cross.
   The planner is never public; the vault zone serves only the vault API and the relay.
3. **Two repositories** (`labdex-app/labdex` and this one), shared API contracts tested in both
   CIs, one release train. No code moves between them; a monorepo can come later.
4. **Host vault model C:** each host is a device; hosts join host groups (restricted groups); items
   or fields are linked into a host or group with a policy a person signs (hosts, Unix users, groups
   and units, use, rate, expiry, offline mode).
5. **Link policy lives in the group's ML-DSA-87 signed log.** `keyd.toml` can only narrow it.
6. **Only people sign**, with a security key and the right permission: "manage links" on the target
   and "share" on the item for links; "sign runs" for runs. Never the planner, a host or the server.
7. **Signing keys are per device** (ML-DSA-87, never synced), certified by the account key with a
   touch. A signature counts only after a fresh WebAuthn user verification. Two-device approval is
   optional per group. Signing happens in the desktop and mobile apps, not in Labterm Web.
8. **Vaults that can sign need a security key to unlock** (team policy `unlock = security_key`).
9. **Leases:** hosts hold a 2-5 minute lease renewed through the sync server, which can let a link
   lapse but never create or extend one. Offline mode per link: `deny`, a grace window, or `keep`.
10. **The whole Labdex vault moves to Labterm** as structured items with field-level links. Import
    once, Labdex's store read-only for two weeks, then deleted. The planner keeps `vault://`
    references and reads through its own device, which can read only what is linked to it and
    propose.
11. **Signed runs:** run requests (commit, playbook, hosts, vars hash, expiry, nonce) signed with
    ML-DSA-87, pulled by the agent mode, results encrypted to the signer. Agentless SSH stays as the
    fallback.
12. **Session logs** stay on the single volume, and the sync server stays one replica.

This amends [0002](0002-labterm-keyd.md): keyd reads several sources (its links and its host
groups) instead of one vault, and the planner gets a device after all, limited as in point 10.

## Alternatives

- **One process and database for both:** fewer moving parts, but a planner bug or the planner's
  plaintext would sit next to the vault. Rejected.
- **Merge the repositories now:** Python and Go next to Rust buys nothing a contract and one release
  train don't; it can come later.
- **Keep two products linked by deep links only:** no shared secrets or signed runs; two sign-ins
  and two vaults stay.
- **One vault per host (model A)** or **hosts sharing one group vault (model B):** see
  [ONE_PRODUCT.md](../ONE_PRODUCT.md#5-hosts-host-groups-and-links).
- **Server-signed links or runs:** simpler, but whoever runs the server could grant or run anything.
- **Synced signing key per person:** one key on many devices; a lost device means a new key
  everywhere, and the log can't say which device signed.

## Consequences

- New formats: links, leases, run requests, device certificates; each with test vectors, listed in
  [CNSA2.md](../CNSA2.md) and [threat-model.md](../threat-model.md).
- keyd grows from one vault to several sources and a signed policy; the host modes share one device.
- Security keys gate signing but can't make ML-DSA signatures; this is stated as a gap.
- Labdex loses its secret store and its host agent over time; its CNSA exception for the Fernet
  store closes instead of being fixed.
- The handbook's agent protocol needs a person-signed, pull-based model
  ([bitsandbricks-ch/handbook#21](https://github.com/bitsandbricks-ch/handbook/issues/21)).

## Handbook

The handbook's agent protocol (`blocks/agent-protocol.md`) has a hub that signs jobs with its own
Ed25519 key over a WebSocket link; this design has people's devices sign with ML-DSA-87 and agents
pull over HTTPS. Issue bitsandbricks-ch/handbook#21 proposes adding that model; a handbook PR
follows once Mike agrees.
