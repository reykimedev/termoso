# Vault locks: design (draft for review)

Status: **draft, not approved.** Mike asked (2026-11-28) for locks per vault instead of only the
global app lock: a vault that opens only with a specific YubiKey, and that biometrics can't open.
Nothing here is built. Mike's review comes first, then a security review, then code, in the steps
at the end.

## Does it fit what we have?

Yes. The unlock methods (#167, #180, #184, #187) already wrap one key with several hardware
factors: the device master key in `master.factors`, opened by an `hmac-secret` answer of a
non-resident FIDO2 credential (rp `labterm:unlock`), with backup keys and the "last way in"
rule. A vault lock is the same thing one level down: it wraps a **vault key** instead of the
device master key.

There is one real difference, and it shapes the design. The app lock protects one device's copy.
A vault lock has to hold on every device, because the vault key comes back from the server on each
sync (sealed to the account key). A lock kept only on one device would be bypassed by signing in
on another device, or by the next key refresh. So the lock has to be part of how the server stores
the key, not just a local setting.

## Model

- A **vault lock** belongs to one member and one vault. It is an ML-KEM-1024 key pair (suite 2, [CNSA2.md](CNSA2.md#vault-locks)), the *lock key*
  (`LK`).
- `LK`'s private half is stored only wrapped: once per enrolled security key (AES-256-GCM
  under HKDF-SHA-384 of the `hmac-secret` answer, as in `labterm_core::secrets::factors`, with a new label
  `vault-lock-kek` and an AAD naming vault, member and entry), and optionally once under a recovery
  code.
- The member's copy of the vault key on the server becomes **double sealed**: its wrapping key
  comes from the account key's and `LK`'s shared secrets together. To open it you need the
  account key (as today) **and** a touch of one of the enrolled keys.
- `LK`'s public half is published next to the account public key, signed with the member's
  ML-DSA-87 account key; sealers check the signature first. So whoever hands out the vault
  key (an invite, a key rotation, a collection key grant) seals directly to it. There is never a
  moment where a plain copy sits on the server waiting to be re-locked.
- The **lock record** is synced through the server as ciphertext and metadata only: `LK` public,
  the credential ids, salts, wrappers, names, and whether a recovery code exists. The server can't
  open anything new.
- Personal vaults keep their self-authenticated outer envelope; only the inner layer is new.

### What stays closed

- The entities of a locked vault are already encrypted under `VK` in the local store
  (`labterm-core::store`). As long as `VK` isn't open, their names, hosts, keys and passwords stay
  unreadable on disk and in memory, and so does search.
- The vault shows as a locked tile with "Touch your security key to open".

## Biometrics and the app lock

- The **app lock** stays the outer door. A locked vault opens only inside an unlocked app.
  Locking the app locks every vault.
- A vault lock uses **only its own security keys** (and the recovery code). Windows Hello, Android
  biometrics, Touch ID, the master password and a web passkey that isn't on the list never open it.
  That is what "disable biometrics for this vault" means here: there is no switch, because
  biometrics are never one of its factors.
  - Device biometrics can't be one anyway: they are per device and can't unwrap a synced
    record.
- Each vault lock has its own idle timeout (default 15 minutes, or "lock when the last session to
  this vault closes"). Locking a vault closes its sessions, SFTP panels and forwards, like the app
  lock does.
- "Specific YubiKey" means the credentials the member enrolled for this vault. A key used for app
  unlock can also be enrolled here; it gets its own salt, so the two secrets are unrelated.

## Which factors can open a lock

- **Your own security keys:** yes, the main case. A YubiKey answers `hmac-secret` with a touch
  and needs no extra slot.
- **Passkeys:** yes, where the authenticator gives a PRF value (WebAuthn `prf`). That covers Windows
  Hello, iCloud Keychain and Google Password Manager passkeys in a browser, and Android's Credential
  Manager. A *synced* passkey gives the same value on every device of that cloud account, so it
  works everywhere, but it is only as safe as that Apple or Google account. The setup screen says
  so, and a team policy can refuse synced passkeys (backup-eligible flag).
- **TOTP:** no. A TOTP code is checked against a secret the server also holds, so it can't produce
  a key only you have. Using it would mean the server releases the vault key after a correct code,
  which breaks the rule that the server can never open a vault.
- **Device biometrics** (Hello as a local factor, Android biometrics, Touch ID): no. They are per
  device and can't open a synced lock (see above).

## Without an app lock

Decided (Mike, 2026-11-29): **the app lock is on by default on every client** (first start asks
for a password, Windows Hello, a security key or the device unlock) and **can be turned off only
while every vault is locked**. Until vault locks ship that means it can't be turned off; existing
profiles without a lock are asked to set one up on their next start.

With vault locks the app lock becomes optional: turning it off while vaults are locked is
allowed. The app then opens without a prompt and shows locked vaults as locked tiles. What stays
protected only by the OS account (keychain) in that mode: settings, connection history, session
recordings' index and the local "This device" vault. So the switch is offered only when the
personal vault is locked, and the local vault can be locked too (a lock record kept only on the
device). The app says what remains unprotected before the app lock goes.

## Team vaults

- A member can lock their own copy of any vault, without asking anyone.
- A team owner can **require** it with a new vault policy, `unlock = security_key` (next to
  `auth = keys_only` in `VAULT_POLICIES.md`). Optionally the policy lists allowed authenticator
  models (AAGUIDs, for example only YubiKey 5). Clients don't open a policy vault for a member
  without a lock, and offer to set one up. The server refuses to hand out a plain sealed copy once
  the policy is on, and the invite flow seals to the member's `LK`.
- This is honest about its limits. The policy can't make a modified client lock its copy; it makes
  the server stop handing out unlocked copies. Members who joined before the policy keep their old
  copies until they re-lock, or until the next key rotation, which seals only to `LK`. Turning the
  policy on can trigger a rotation.
- Collections (layer 1 in `VAULT_POLICIES.md`) seal collection keys the same way, so a collection
  in a locked vault is locked too.

## Recovery

- **Backup keys.** As with app unlock: add a second and a third key, and the last one can't be
  removed without removing the lock.
- **Recovery code** (optional, offered when the lock is set up): 24 words
  (`labterm-crypto::recovery`), shown once, wrapping `LK`. It is meant for paper in a safe.
- **Team vaults:** an owner or admin can re-share the vault to a member who lost every key (the
  normal "remove and invite again"). The new copy is sealed to a new `LK` the member sets up
  first. So the vault lock protects against a stolen device or account, not against the team's own
  admins. That is how the rest of Labterm works too.
- **Personal vault with no key and no code left:** it can't be opened again. The app says so
  plainly before the last backup key is removed and before skipping the recovery code.
- **Encrypted backups** (Export…, Account → Backup) leave locked vaults out by default.
  Including one asks for a touch; the backup is then protected only by its own password, and the
  app says so.

## On every client

| Client | Security key path | Notes |
| --- | --- | --- |
| Desktop Linux, macOS | CTAP over HID (as #167) | |
| Desktop Windows | `webauthn.dll` with raw salts (as #180) | Windows 11 |
| Android | USB-C and NFC (as #184) | |
| Labterm Web | WebAuthn PRF (as #187) | Can't use `labterm:unlock` credentials (the browser binds them to its own host name), so a key is enrolled once more from the web. That adds one more wrapper to the same lock record. |
| iOS | NFC and Lightning or USB-C keys | Later; iOS builds are paused |

TODO(Mike): one credential for all clients is possible, because native clients can use the web's
rp id over raw CTAP and hash the salt as PRF does. But it would tie every lock to the Labterm Web
host name. Two credentials per key (native and web) is the proposal.

## Steps, each its own PR

1. `labterm-crypto` and core: `LK`, double sealing, lock records, tests (no UI).
2. Server: lock records, `LK` public keys in the key directory, sealing invites and rotations to
   `LK`, and the `unlock = security_key` policy.
3. Desktop and Android: set up, open, re-lock, add and remove keys, recovery code.
4. Labterm Web.
5. Backups, access overview ("locked by you", "lock required"), docs, threat model.

## Open questions for Mike

1. A **recovery code**: offered, or left out on purpose (stronger, but a lost key means a lost
   personal vault)?
2. **Default idle timeout** for a locked vault: 15 minutes, or only "when its last session
   closes"?
3. Should a locked vault's **names** (vault name, host count) stay visible while locked? The
   proposal is name only.
4. **Team policy:** an AAGUID allowlist, or "any FIDO2 key" only?
