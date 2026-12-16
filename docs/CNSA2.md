# CNSA 2.0 (crypto suite 2)

Labterm is moving everything it controls to the NSA's CNSA 2.0 algorithm set.
That set is ML-KEM-1024 for key establishment, ML-DSA-87 for signatures,
AES-256 for encryption and SHA-384 for hashing. Inside Labterm this set is
called **suite 2**. Today's algorithms are **suite 1**: X25519,
XChaCha20-Poly1305, Ed25519, HKDF-SHA256 and BLAKE3.

Labterm aims to use the CNSA 2.0 algorithms. It does not aim for certification:
there are no FIPS 140-3 validated modules and no NIAP evaluation.

## What Labterm can and cannot claim

| Claim | Status |
| --- | --- |
| Vault data at rest and in sync is encrypted and sealed with CNSA 2.0 algorithms | New vaults and upgraded vaults (step 4), API bridges made since 4c, restricted groups once their log switched and the key was rotated (5a) |
| Labterm's own signatures (logs, grants, relay tickets, releases) use CNSA 2.0 algorithms | Restricted-group logs and key grants (5a) and SSH login grant logs, key lists and checkpoints (5b), each after its log's switch; relay tickets (7a); releases planned (step 8). Entries from before a log's switch keep their Ed25519 signatures. |
| SSH sessions are CNSA 2.0 | Only to hosts that run a CNSA 2.0 SSH server (`mlkem1024-sha384`, `ssh-mldsa-87`), in a strict mode (step 9). OpenSSH supports neither today. |
| Labterm Web's TLS is CNSA 2.0 | No: the browser picks the algorithms |
| Passkeys, security keys, opkssh, SSO | No: authenticators and identity providers fix the algorithms |
| VPN networks (NetBird, Tailscale) | No: WireGuard |
| SOPS through keyd's age plugin | No: age wraps with X25519 or ML-KEM-768 + X25519 and ChaCha20-Poly1305 (dated exception until a CNSA key service, [KEYD.md](KEYD.md) section 4) |
| keyd's enrolment at rest (systemd-creds, TPM) | No: AES-256-GCM, but SHA-256 key derivation and the TPM's own storage key algorithms ([KEYD.md](KEYD.md), K4a) |
| Signed links, leases and run requests ([ONE_PRODUCT.md](ONE_PRODUCT.md), planned) | Planned with ML-DSA-87 per-device keys. The security-key touch only unlocks the device key: security keys can't make ML-DSA signatures |
| Certified for US national security systems | No |

## Plan

1. **Building blocks** (`labterm-crypto::suite2`). Nothing on the wire changes. *Done.*
2. **Account suite 2 keys:** a 32-byte account seed, ML-KEM-1024 and ML-DSA-87 public keys with a binding proof, and identity fingerprint v2. *Done, see [Account keys](#account-keys).*
3. **Server-side and small formats:** master-key sealing, backup manifests, token and recovery hashes, webhook `sha384=`, live share v2. *Done, see [Server-side and small formats](#server-side-and-small-formats).*
4. Vault suite 2: sealed vault keys and entity envelopes v2. New vaults start in suite 2. Existing vaults upgrade with a new key and full re-encryption, because their old X25519-sealed copies stay on the server and in backups. In three parts, readers before writers:
   - 4a: every client and the server read suite 2 vault keys and items. *Done, see [Vault keys](#vault-keys).*
   - 4b: all new item data is AES-256-GCM, and new team vaults start in suite 2. *Done, see [Vault keys](#vault-keys).*
   - 4c: existing vaults upgrade (new key, full re-encryption), with a prompt on every client, and the personal vault of new accounts starts in suite 2. *Done, see [Upgrading old vaults](#upgrading-old-vaults).* Bridges get ML-KEM-1024 keys. *Done, see [API bridges](#api-bridges).*
5. Signed logs and grants move to ML-DSA-87. Each existing log gets one switch entry signed with both keys; after it only ML-DSA-87 counts (decided 2026-12-10).
   - 5a: restricted-group membership logs and collection key grants. *Done, see [Restricted groups](#restricted-groups).*
   - 5b: the SSH login grant log, signed key lists and the host helper. *Done, see [SSH login grants](#ssh-login-grants).*
   - 5c: fast replay. *Done, see [Fast replay](#fast-replay).*
6. Vault locks v2: the lock key is ML-KEM-1024 and a locked copy needs the account's and the lock's secret at once. *Done, see [Vault locks](#vault-locks).*
7. Transport:
   - 7a: ML-DSA-87 relay tickets. *Done, see [Relay tickets](#relay-tickets).*
   - 7b: rustls on `aws-lc-rs` with a strict TLS 1.3 / AES-256-GCM / ML-KEM-1024 mode.
8. Release signing with ML-DSA-87 for the web manifest, desktop updates and plugins.
9. SSH CNSA mode, once a server implementation exists to test against.

Step 4 replaces the earlier plan for hybrid ML-KEM-768 + X25519 vault keys,
because ML-KEM-768 is not a CNSA 2.0 parameter set.

## Suite 2 formats

All labels start with `labterm/v2/`.

- **Envelope v2:** `0x02 ‖ salt (32) ‖ AES-256-GCM ciphertext ‖ tag (16)`. The AES key and the 12-byte nonce come from HKDF-SHA-384(key, salt, `labterm/v2/envelope`). The random salt for each envelope removes AES-GCM's limit of 2^32 random nonces per key.
- **Sealed key v2:** `0x02 ‖ ML-KEM-1024 ciphertext (1568) ‖ AES-256-GCM(32-byte key) ‖ tag`, 1617 bytes. The wrapping key comes from HKDF-SHA-384 over the shared secret. Its info binds the ciphertext, the recipient's encapsulation key and the caller's context.
- **Signatures:** FIPS 204 `ML-DSA.Sign` with a context string, hedged (fresh randomness each time), 4627 bytes.
- **Account seed:** both key pairs are derived from one 32-byte seed with HKDF-SHA-384 (`labterm/v2/account-kem`, `labterm/v2/account-sign`), so every device derives the same keys.

## Account keys

The account secret that the password (and the recovery key) wraps is now
`X25519 secret (32) ‖ account seed (32)`. Accounts from before step 2 have
only the first 32 bytes. Wrapping and re-wrapping pass the bytes through
unchanged, so a password change or a new recovery key keeps the seed.
Clients older than this version cannot read a 64-byte secret; the server's
minimum client version keeps them out.

The seed is random and independent of the X25519 key. If it were derived
from the X25519 key, a quantum attacker who recovers that key from its
public key would get the suite 2 keys too.

- **New accounts** get a seed at sign-up, in both wrapped copies.
- **Existing accounts** get one at their next password sign-in on any client
  (desktop, Android, Labterm Web, web account). The client publishes the new
  keys and the re-wrapped secret in one request (`PUT /account/suite2-keys`),
  so the server never holds keys without the seed that makes them. The
  recovery copy still lacks the seed, so the client suggests making a new
  recovery key.
- **Recovery reset** with a recovery copy that has no seed: the client makes
  a new seed and sends the new keys with the reset (`suite2` in
  `/auth/password/finish`). Only a recovery reset may replace published
  suite 2 keys; nothing encrypted to suite 2 keys exists before step 4, so
  replacing them loses nothing.

**Binding proof.** The message is the canonical encoding of
`labterm/v2/account-binding`, the account id, the X25519 public key, the
Ed25519 signing key, the ML-KEM-1024 key and the ML-DSA-87 key. Both the
Ed25519 key and the ML-DSA-87 key (context = the label) sign it. The server
checks both before it stores the keys, and every client will check both
before it trusts them for a teammate.

**Fingerprint v2** is SHA-384 over the canonical encoding of
`labterm/v2/account-fingerprint` and all four public keys. Apps show the
first 160 bits as ten groups of four hex digits, under Account (desktop,
Labterm Web, Android), the web account page and Settings (iOS).

## Vault keys

Suite 2 adds two sealed vault key formats. Both are bound to the vault id, so
the server cannot hand a member one vault's key as another vault's:

- **Sealed to a member** (`sealed::seal_vault_key_v2`): ML-KEM-1024 sealed
  key (1617 bytes) to the member's account KEM key, context
  `labterm/v2/vault-key\0<vault id>`. Like the suite 1 sealed box it is
  anonymous: anyone with the member's public key could make one.
- **Sealed to ourselves** (`sealed::seal_vault_key_self_v2`, personal
  vault): envelope v2 (81 bytes) under a key derived from the account seed
  (`labterm/v2/account-self-seal`), AAD `labterm-vault-key-self/<vault id>`.
  Only a holder of the seed can make one, so the personal vault keeps the
  rule that its key is never taken from an anonymous envelope.

`sealed::open_vault_key_for` opens all four formats (suite 1 anonymous 80
bytes, suite 1 self 73, suite 2 self 81, suite 2 sealed 1617); the length
picks the format. `aead::decrypt` opens v2 item envelopes too, so every
reader (desktop, Android, iOS through the core; Labterm Web and the web
account through `labterm-wasm`) reads suite 2 vaults. The server accepts
1617-byte sealed keys. API bridges read them with their own ML-KEM-1024
key (see [API bridges](#api-bridges)).

From 4b every client writes new data in envelope v2: `aead::encrypt` is
AES-256-GCM (`suite2::encrypt`), for vault items, local store secrets and
wrapped account secrets alike. Only version 1 live-share links still send
v1 frames, for peers that read nothing else.

Each vault has a `suite` (server column `vaults.suite`, `Vault::suite`):

- A new team vault is suite 2 when every initial member has suite 2
  account keys (`kem_public_key` on team and vault member lists and pending
  keys), else suite 1. The client picks the vault id, because suite 2 keys
  are bound to it (`CreateVaultRequest::id`). The shared logic is
  `labterm_core::vault_seal` (desktop, Android, iOS); Labterm Web and the
  web account do the same through `labterm-wasm::seal_vault_key_to`.
- The server only stores sealed keys of the vault's suite, by length, and
  refuses mixed suites in one request.
- A rotation is suite 2 once every member who holds the key has suite 2
  keys, and the server moves the vault to suite 2 with it. It never goes
  back to suite 1.
- A member without suite 2 keys cannot get the key of a suite 2 vault; they
  stay pending until they sign in once with an updated app. Likewise an API
  bridge made before 4c (no ML-KEM-1024 key) cannot be given a suite 2 vault.

The server hands out members' ML-KEM keys as it hands out their X25519
keys. Since 5a the vault members list also carries each member's ML-DSA-87
key and binding proof (`VaultMember::suite2`), and restricted groups check
it before they name a key. Checking it before sealing a team vault key is
still to do.

### Upgrading old vaults

A vault made before 4b is suite 1: its key is sealed with X25519, and those
sealed copies stay on the server and in backups, where a future quantum
computer could open them. Upgrading therefore makes a new key rather than
re-sealing the old one:

- `labterm_core::vault_seal::upgrades` lists our suite 1 vaults that we may
  upgrade: the personal vault, and team vaults we manage. For a team vault
  it names the members who hold the key but have no suite 2 account keys
  yet; the upgrade waits for them (they get keys at their next sign-in with
  an updated app).
- `vault_seal::upgrade` is a key rotation whose new key is sealed in suite 2
  to every member who holds the key (self-sealed under the seed for the
  personal vault). The server moves the vault to suite 2. Desktop, Android,
  iOS and Labterm Web pull first, so every item is on the device, and the
  vault refresh after the rotation re-encrypts every item under the new key
  (envelope v2) and pushes it. Other members' devices do the same for rows
  they hold when they see the new key version.
- Every client shows the prompt: the "Post-quantum keys" card on the
  account page (desktop, Labterm Web), the same section on Android and iOS,
  and a banner on the vault page of the web account. The web account holds
  no items, so after an upgrade there the members' apps re-encrypt them.
- Not re-encrypted: restricted-group (collection) keys and rows, which have
  their own keys and grants ([Restricted groups](#restricted-groups)), and
  session logs already uploaded under the old key.

### Restricted groups

A restricted group (collection) has a signed, hash-chained membership log
(`labterm_crypto::memberlog`) and its own key, handed to each member in a
key envelope from a manager (`labterm_crypto::grant`).

- **Switch entry.** A log moves to ML-DSA-87 with one `SwitchToSuite2`
  entry: a manager names their suite 2 keys (ML-KEM-1024 and ML-DSA-87) and
  signs the entry with both their Ed25519 key, which the log trusts so far,
  and the new ML-DSA-87 key. From then on every entry carries an ML-DSA-87
  signature (`pq_signature`, context `labterm/v2/collection-log`) and its
  Ed25519 field is all zeros and isn't checked. Entries before the switch
  stay as they were.
- **Members' keys.** After the switch a manager names each member's suite 2
  keys with `SetSuite2Keys`. Only a member with keys in the log can sign
  (managers) or get the key. Replacing keys a member already had owes a
  rotation, like a re-key, and a re-key clears them.
- **Chain.** The ML-DSA-87 signature covers the SHA-384 hash of the entry
  before, which the replay computes itself. `prev` and the stored head keep
  their 32-byte SHA-256 form, so stored logs and pins stay readable.
- **Key envelopes v2** (`grant::seal_scoped_key_v2`): `0x03 ‖ sealed key
  (1617) ‖ ML-DSA-87 signature (4627)`. The key is sealed with ML-KEM-1024
  to the member, bound to the group and key version; the manager signs the
  scope, version, the SHA-384 hash of the recipient's key and the sealed key.
  Unlike the suite 1 `crypto_box`, a recipient can't make an envelope that
  looks like a manager's. A log on suite 2 accepts only these, on the
  server and on every device.
- **When.** A manager's app switches a group by itself at sync, once every
  member has published suite 2 keys whose binding proof checks out and
  whose suite 1 half is the identity the log has for them. It hands the
  current key out again in v2 envelopes in the same request. The switch owes
  a rotation, because the current key also went out in X25519 envelopes;
  the manager runs it as for any owed rotation, and the new key goes out in
  v2 envelopes only. Members who publish keys later are confirmed, and given
  the key, at a manager's next sync.
- **Server.** It checks that the keys in `SwitchToSuite2` and `SetSuite2Keys`
  are the account's registered suite 2 keys, as it checks suite 1 keys.
- **Older apps.** An app from before 5a can't read a log with a switch
  entry and reports the group's log as rejected. Members need an updated
  app, which the switch already waits for (suite 2 keys come from an app of
  step 2 or later, so an app between steps 2 and 5a still can't read it).
- **Clients.** All of this is in the shared core, so desktop, Android and
  iOS get it without screen changes. Labterm Web has no restricted groups.

### SSH login grants

The login grant log of a vault (`labterm_crypto::loginlog`), the key lists
members sign and the checkpoints managers sign follow the same rule:

- **Switch entry.** `SwitchToSuite2` signed with both keys, then ML-DSA-87
  only (`pq_signature`, context `labterm/v2/login-grant-log`), each
  signature covering the SHA-384 hash of the entry before. Host owners who
  approve requests need suite 2 keys in the log too. `SetSuite2Keys` names a
  member's keys; a re-key clears them.
- **Key lists** serve every vault of the account, switched or not, so once
  the account has suite 2 keys a list carries both signatures: Ed25519 as
  before and ML-DSA-87 over the list and the signer's ML-DSA-87 key
  (`labterm/v2/sshid-key-list`). The server requires the ML-DSA-87 one from
  an account that published suite 2 keys, checked against those keys. A
  switched log takes only the ML-DSA-87 signature, by the key the log names
  for the member, so a member whose keys a manager hasn't confirmed yet gets
  no `authorized_keys` lines there.
- **Checkpoints** of a switched log name the SHA-384 head as well and are
  signed with ML-DSA-87 (`labterm/v2/login-checkpoint`); an Ed25519
  checkpoint doesn't count there. A host compares both head hashes, so a
  fork shows up in either.
- **Hosts** keep their pin (first entry and last head, SHA-256), so a host
  enrolled before the switch replays the longer log unchanged. The host
  helper (`labterm-keys`) needs this release to read a switched log; an
  older one denies every login there until it is updated.
- **Not yet:** no app signs login grant entries, key lists or checkpoints
  yet (the client side of SSH login grants is still to come), so nothing
  switches a log by itself. The client work signs with both keys from the
  start (`LogSigner`, `KeyList::sign_with`, `Checkpoint::sign_with`).

### Fast replay

An ML-DSA-87 check costs far more than an Ed25519 one, and devices replay
a group's log often while hosts replay the login grant log at every login.
So `memberlog::verify_log` (with the device's known head) and
`LoginState::replay` (with the host's pin) skip the signature check of
entries up to the head they verified before. Every other rule still runs,
and the replay still requires the log to contain that head unchanged. The
hash of each entry covers its signatures and the entry before, so a changed
entry or signature before the head makes the replay fail. Entries after the
head are checked in full. For 1,000 suite 2 entries this takes a replay
from about 340 ms to about 45 ms (release build, x86-64).

No new signed format was needed: the earlier plan of manager-signed
snapshots would let a new device skip history it never saw, at the cost of
another format to trust. That is left until logs grow long enough to need
it.

### Vault locks

Vault locks ([VAULT_LOCKS.md](VAULT_LOCKS.md)) were never wired in suite 1,
so step 6 moves the design to suite 2 before anything uses it
(`labterm_crypto::vault_lock`). There is no suite 1 lock format to read.

- The **lock key** is an ML-KEM-1024 key pair, kept as its 64-byte seed.
  The seed is wrapped once per security key and once under the recovery
  code in envelope v2, under HKDF-SHA-384 of the wrapper secret
  (`labterm/v2/vault-lock-kek`), bound to vault, member, entry, kind and
  salt. The recovery code's secret is `labterm/v2/vault-lock-recovery`.
- The **lock public key** carries the member's ML-DSA-87 signature, bound to
  vault and member (`VaultLock::public_key_signature`). Whoever seals to it
  checks the signature against the member's verified suite 2 key first, so
  the server can't swap in a lock key of its own (audit finding N4).
- A **locked copy** needs both secrets at once: the AES-256-GCM key that
  wraps the vault key comes from HKDF-SHA-384 over the account side's
  secret and the lock key's shared secret, bound to both ciphertexts, both
  public keys, the vault and the member.
  - Team copy: `0x04 ‖ ML-KEM ct to the account key ‖ ML-KEM ct to the
    lock key ‖ AES-GCM(VK)`, 3185 bytes.
  - Personal copy: `0x05 ‖ salt ‖ ML-KEM ct to the lock key ‖ AES-GCM(VK)`,
    1649 bytes. The account side is the account's self-seal key, so only
    the account can make one.
- Clients without vault locks see a length they don't open and fail closed.
  Locking a vault needs suite 2 account keys.

### API bridges

A bridge made in the web account now gets an ML-KEM-1024 key pair next to
its X25519 one, both made in the browser. The public key is stored with the
bridge (`bridges.kem_public_key`, `CreateBridgeRequest::kem_public_key`); the
64-byte seed goes into the credentials file, which is version 2
(`BridgeCredentials::kem_seed`). Suite 2 vault keys are sealed to the ML-KEM
key, bound to the vault (1617 bytes), suite 1 ones to the X25519 key as
before. The server checks that each sealed key is in its vault's suite and
refuses a suite 2 vault for a bridge without an ML-KEM key. The bridge picks
the key by the sealed key's length.

Bridges made before this keep working with their version 1 file for suite 1
vaults. They cannot get suite 2 vaults (including a personal vault or team
vault that was upgraded); the web account marks them "Classic keys only",
and the fix is a new bridge.

New accounts get a suite 2 personal vault at registration: the client
picks its id (`AccountKeysUpload::personal_vault_id`) and seals the key to
itself under the account seed (81 bytes, bound to the id). The server
refuses a suite 2 personal vault key without an id.

## Relay tickets

The Labterm Web relay signs a ticket after it checked the sign-in and the
allowlist, and checks it when the WebSocket opens. Tickets (version 3) are
signed with ML-DSA-87, context `labterm/v2/relay-ticket`
(`labterm-relay-proto`). The ticket key file keeps its shape, a 32-byte
seed in base64, so a key file made for the old Ed25519 tickets now seeds an
ML-DSA-87 key. A ticket is about 6.6 KB instead of 0.6 KB; it travels once
in the `/v1/connect` URL. Only the relay signs and checks tickets, so
nothing changes in the browser. During a rolling update an old replica
refuses new tickets (and the other way round) for at most a ticket's
lifetime.

## Server-side and small formats

- **Server secrets at rest** (IdP client secrets, TOTP secrets, webhook
  secrets, team SSH CA keys, the audit signing key, the OPAQUE server
  setup) are sealed with `LABTERM_MASTER_KEY` in envelope v2. At start the
  server re-seals every v1 row it finds (`reseal.rs`); reads accept both,
  so a row it misses keeps working. Local blob download tokens use v2 too.
- **Backups:** manifest version 2 names the SHA-384 of the dump and a
  SHA-384 master key fingerprint. Restores still check version 1 manifests
  (SHA-256). `backup --kem-recipient` (or `LABTERM_BACKUP_KEM_RECIPIENT`)
  encrypts the dump with ML-KEM-1024 and AES-256-GCM: a fresh file key
  sealed with `suite2::seal_key` (context `labterm/v2/backup`), then 1 MiB
  chunks as v2 envelopes whose AAD names the chunk index, ending in an
  empty `final` chunk so truncation is caught (`backup_kem.rs`, file magic
  `LABTERM-KEM-BACKUP1`). `backup-keygen` makes the identity (a 64-byte
  seed, mode 0600). `restore --kem-identity` decrypts the whole file once
  before `pg_restore` starts. The older `age` option is X25519 and
  ChaCha20-Poly1305, so an age-encrypted backup is not CNSA 2.0.
- **Token hashes** (sessions, SCIM tokens, invitations, host enrolment,
  backup and recovery codes, break-glass secrets, start-over links,
  multiplayer join tokens) and the recovery verifier hash are SHA-384
  instead of BLAKE3. Lookups accept both; sessions, SCIM tokens, enrolled
  hosts and recovery verifiers move to SHA-384 the next time they are used.
  Short-lived ones simply expire.
- **Webhooks** carry `X-Termoso-Signature-Sha384: sha384=<HMAC-SHA-384>`
  over the same `<timestamp>.<body>` as `X-Termoso-Signature: sha256=…`.
  Receivers should switch to the SHA-384 header; the SHA-256 one goes away
  in a later release.
- **Multiplayer links v2:** the link fragment is `2.` followed by the
  base64 secret. The join token and the stream key come from HKDF-SHA-384
  (`labterm/v2/live-join`, `labterm/v2/live-stream` ‖ 0 ‖ session id) and
  frames are v2 envelopes. New sessions use v2; v1 links from older hosts
  still work, and a session never mixes the two.

## Implementation and checks

The suite 2 code uses RustCrypto's pure-Rust `ml-kem` and `ml-dsa` and the
`aes-gcm` crate. The same code builds on every client: desktop, server,
Android and iOS through `labterm-mobile`, and the browser through
`labterm-wasm`.

Tests check:

- SHA-384 and HKDF-SHA-384 against published vectors.
- The v2 envelope against a vector made separately with Python `cryptography`.
- ML-KEM-1024 encapsulation in both directions against `aws-lc-rs`, a FIPS 140-3 validated library.
- ML-DSA-87 key generation from a seed against `aws-lc-rs`, and signatures verified in both directions.
- That our FIPS 204 message framing gives the same bytes as the crate's own deterministic signing.

Measured 2026-12-09, per operation. Native: release build, x86-64 sandbox. Browser wasm: `opt-level = "s"`, run under Node 22 WASI.

| Operation | Native | Browser wasm |
| --- | --- | --- |
| ML-KEM-1024 key generation | 0.07 ms | 0.41 ms |
| ML-KEM-1024 encapsulate / decapsulate | 0.02 / 0.04 ms | 0.13 / 0.21 ms |
| ML-DSA-87 key generation | 0.72 ms | 2.7 ms |
| ML-DSA-87 sign / verify | 1.6 / 0.21 ms | 4.1 / 0.48 ms |
| AES-256-GCM v2, 1 KiB, encrypt / decrypt | 0.005 / 0.005 ms | 0.04 / 0.03 ms |

Suite 2 adds about 104 KB to a wasm build, or 34 KB gzipped.

Run the benchmark with
`cargo test --release -p labterm-crypto suite2::tests::speed -- --ignored --nocapture`.

## References

- [NSA CNSA 2.0 FAQ v2.1 summary](https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/)
- [draft-becker-cnsa2-ssh-profile](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-ssh-profile-05)
- [draft-sfluhrer-ssh-mldsa](https://datatracker.ietf.org/doc/html/draft-sfluhrer-ssh-mldsa)
