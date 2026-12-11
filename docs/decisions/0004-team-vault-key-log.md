# 0004: Signed membership log for team vault keys

Status: **proposed**. Mike chose this approach on 2026-12-10 over a confirm prompt in the apps or
documentation only. Needs the security review ([SECURITY_REVIEW.md](../SECURITY_REVIEW.md)) before
the code lands. Finding M6 of the 2026-12-10 security review.

## Context

A team vault key reaches a member as an anonymous sealed box: ML-KEM-1024 (suite 2) or X25519
(suite 1) to the member's public key. Anyone who knows that public key can make one, including the
sync server, which is the team key directory ([SECURITY.md](../../SECURITY.md), "Trusted by
design"). `apply_vault_list` (`crates/labterm-core/src/account.rs`) protects personal vaults
(self-authenticated envelopes only) but, for a team vault, installs any higher `key_version` whose
envelope opens and then re-encrypts the vault under it. So whoever runs or breaks into the sync
server can rotate a team vault to a key it knows: every item a client writes or re-encrypts
afterwards is readable by the server.

Restricted groups (collections, [0001](0001-collection-keys.md)) already solved this for their
keys: a signed, hash-chained membership log rooted in the creator's key, and key envelopes signed
by a manager the log names. [VAULT_POLICIES.md](../VAULT_POLICIES.md) promises the same for team
vault keys ("Team vault keys too"). This record says how.

## Decision

**Team vault keys use the collection machinery with a vault scope. No new crypto format.**

- **Log:** each team vault gets a membership log in the existing format
  (`labterm_crypto::memberlog`) with `KeyScope::vault(vault_id)`. The format is already
  scope-generic; only the scope differs from a collection's. Entries, rules and the suite 2
  switch are the same: `Create`, `AddMember`, `ChangeMode`, `ReKey`, `RemoveMember`,
  `AddManager`, `RemoveManager`, `Rotate`, `SetSuite2Keys`, `SwitchToSuite2`.
- **Envelopes:** a member's copy of the vault key is a scoped-key envelope
  (`labterm_crypto::grant`), `seal_scoped_key_v2` (ML-KEM-1024 + ML-DSA-87) for suite 2 vaults and
  `seal_scoped_key` (`crypto_box` from the manager) for suite 1 vaults, bound to the vault scope and
  the log's key version and made by a manager the verified log names at that version.
- **Trust anchor:** a member's device pins the log creator's identity the first time it sees the
  log and shows its fingerprint, with the creator's name, to compare out of band. The pin lives
  in the encrypted store next to collection pins. Later logs must extend the last head the device
  saw (no rollback, no fork).
- **Acceptance rules** in `apply_vault_list`, for a team vault **with** a log:
  1. Verify the log against the pin. A log that doesn't verify: keep the key held, accept nothing
     new, show an error.
  2. Accept a key only from a scoped envelope by a manager of the verified log, for the version the
     log is at. Anonymous envelopes are refused, on first use and at rotation alike.
  3. `key_version` only moves with a `Rotate` entry in the log.
- **Adopting an existing vault** (every team vault today has no log): a manager's client creates
  the log and rotates in one step. `Create` is signed by that manager, `AddMember` and
  `AddManager` entries name today's members with the keys the manager confirms (fingerprints), and
  the first `Rotate` moves to a fresh key sealed with scoped envelopes. Rotating on adoption drops
  any key the server may already have planted, and lets the log's versions start clean.
  - **Versions:** a new log is at version 1. On adoption, log version 1 stands for the vault's
    *current* key (`key_version` N) and the adopting `Rotate` moves to version 2 (N + 1). The
    client pins `base = N - 1` at adoption and maps log version `v` to `key_version` `base + v`.
    `Create` stays as it is (no new field), which keeps formats unchanged (M8).
  - **Proof of the old key:** with `Create`, the adopting manager also uploads the vault's current
    key in a scoped envelope at log version 1 to each member. A member's client that holds the
    current key accepts a new log for a vault it already knows only if that envelope opens to the
    key it holds. The server doesn't know the key, so it can't make up a log for an existing vault
    and get members to pin itself as creator. `crates/labterm-crypto/tests/vault_log.rs` walks
    through this.
  - **Rows in `Rotate`:** a collection's `Rotate` lists every re-encrypted row. A team vault can
    hold far more rows, and today other members' clients re-encrypt after a vault rotation, so a
    vault's `Rotate` carries an empty list and the row rule stays a collection rule. To be settled
    in phase 3.
- **Vaults without a log** keep today's rule during the migration, with one change: a rotation from
  an anonymous envelope is shown in the apps ("team vault key changed, not signed") and recorded,
  instead of being silent.
- **Strict mode** (last phase): a server setting, then the client default, under which a team vault
  without a log accepts no rotation at all. Turned on once every team vault has been adopted.

### Server

- `vault_log` and `vault_log_keys` tables, like `collection_log` and `collection_keys`. The server
  stores and serves the log but can't write it: `POST /vaults/{id}/log` checks the chain and the
  author's role in the log it holds, like `POST /collections/{id}/log`.
- `POST /vaults/{id}/adopt` takes `Create`, the member entries, the proof envelopes, the first
  `Rotate` and the new key envelopes in one transaction.
- For a vault with a log, `POST /vaults/{id}/rotate-key` needs a signed `Rotate` entry for the next
  version and scoped envelopes for everyone who stays; anonymous `sealed_key` values are refused
  (by tag and length, as `collections.rs` already does for collection keys).
- Granting a pending member needs an `AddMember` entry (explicit grants, as for collections).
- The vault list says whether a vault has a log, so older clients see nothing new and newer ones
  fetch it.

### Other key holders

- **API bridges** get the vault key sealed by their owner from the cabinet. The credentials file
  gains the owner's verifying key, and the bridge accepts a vault key only from a scoped envelope
  by that owner while the owner is a manager or editor in the log the bridge verifies.
- **keyd** already pins a commitment to the vault key at enrolment, so the server can't swap it;
  a rotation already means enrolling a new device. No change beyond reading the log.
- **Rotation jobs and team automations** hold the vault key today; they follow in a later step
  with the same explicit, logged grants as collections (R7).

## Phases, one pull request each

1. This record (no code).
2. **Crypto tests only:** vault-scoped logs and envelopes in `labterm-crypto` tests, so the reuse is
   pinned by tests before anything depends on it. No format change.
3. **Server:** tables, `GET`/`POST /vaults/{id}/log`, `POST /vaults/{id}/adopt`, the rotate and
   grant rules for vaults with a log. Integration tests.
4. **Core:** verify and pin vault logs, the acceptance rules above, adopt, rotate and grant through
   the log, the warning for unsigned rotations of vaults without a log. Mobile FFI.
5. **Apps:** creator fingerprint on first open, an **Adopt** action for managers, the unsigned
   rotation warning (desktop, Android, iOS). The web cabinet needs ML-DSA-87 signing in
   `labterm-wasm` for suite 2 entries; it already proves possession with ML-DSA, so the key is
   there.
6. **Bridges** (owner key in the credentials file).
7. **Strict mode.**

Each touches security review paths, so each is merged by hand after the `security-reviewed` label.

## Alternatives

- **Confirm prompt in the apps:** clients hold a rotated key until a person accepts "vault key
  changed by X". Smaller, but the name comes from the server and people click through prompts;
  it doesn't stop a server from planting a key on first use. Rejected by Mike, 2026-12-10.
- **Documentation only** (keep infrastructure secrets in the personal vault): leaves the gap for
  every team. Rejected.
- **A new vault-specific log format:** no gain over the scope-generic one, and more crypto code to
  review at a time the review asks to slow format changes down.

## Consequences

- Protected once a vault has a log: the server can't swap or plant a team vault key, name its own
  manager, add a reader or roll the log back without the replay failing on members' devices.
- Not protected: the first pin (trust on first use, as for collections and SSH host keys), what a
  member already synced, a member's own unlocked device, and the server withholding new entries.
- Every client must ship phase 4 before strict mode; older clients keep today's behaviour.
- Collections inside a vault keep their own logs. Whether a vault's managers should be the
  default managers of new collections is left open.

## Open questions

- Should adoption run automatically when a manager's client sees an unadopted vault, or only from
  the Adopt button? (Proposed: the button, with a banner for managers.)
- Strict mode: when does it become the default for clients (a release after the last vault is
  adopted, or a fixed date)?
- Should a member who joined before adoption be able to refuse the adopting manager's fingerprint
  and keep the old key read-only?
