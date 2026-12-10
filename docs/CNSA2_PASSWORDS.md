# CNSA 2.0: passwords, OPAQUE and the remaining suite 1 derivations

Status: **design accepted by Mike (2026-12-10)** ([decision 0003](decisions/0003-password-kdf-and-opaque-suite.md)).
This adds to the [CNSA 2.0 plan](CNSA2.md) (issue #336). That plan moves keys, envelopes,
signatures and transport to suite 2. It does not cover the parts that start from a password:
OPAQUE and Argon2id. This page does, and lists the HKDF-SHA-256 derivations still in suite 1.

## What is still suite 1

| Where | Today | Why it matters |
| --- | --- | --- |
| Sign-in (`opaque.rs`) | OPAQUE (RFC 9807), ristretto255 OPRF, 3DH over ristretto255 with SHA-512 | Not a NIST curve; CNSA has no PAKE at all |
| OPAQUE key stretching (`opaque::ksf`) | Argon2id, 64 MiB, 3 passes | Not in NIST SP 800-132 |
| Account KEK from the OPAQUE export key | HKDF-SHA-256, `termoso/v1/account-kek` | SHA-256, not SHA-384 |
| Local password wrap (`labterm-core/src/secrets.rs`) | Argon2id + `kdf::password_key` | Same as above |
| Labterm Web lock (`labterm-web-wasm/src/lock.rs`) | Argon2id | Same |
| Portable backups (`labterm-client` and `labterm-web-wasm` `backup.rs`) | Argon2id, header `kdf = "argon2id"` | Same |
| Recovery KEK, unlock-factor KEK, recovery verifier | HKDF-SHA-256 labels in `kdf.rs` | SHA-256 |
| Vault lock KEK | HKDF-SHA-256 | Covered by #336 step 6 |

## What the standards say

- **NIST SP 800-63B-4**, section 3.1.1.2: passwords **shall** be salted and hashed with a suitable
  password hashing scheme with a cost factor, and an approved scheme from SP 800-132 (or later NIST
  guidance) **should** be used. SP 800-132's only approved scheme is PBKDF2. Argon2id is not
  forbidden, but it is not approved.
- **FIPS 140-3** approved modes include PBKDF2 and HKDF (SP 800-56C), not Argon2id.
- **CNSA 2.0** names no password hashing function and no PAKE. Its rules that apply here: AES-256
  and SHA-384 or SHA-512 for everything Labterm derives.
- **OPAQUE** has no NIST-approved or post-quantum version. RFC 9807 builds on the OPRF of
  RFC 9497, which defines a P-384 suite (P384-SHA384) next to ristretto255.

## Proposal

### 1. Password-derived keys: PBKDF2 and Argon2id side by side

Every key that comes from a password becomes:

```text
a   = PBKDF2-HMAC-SHA-512(password, salt_p, iterations)            64 bytes
b   = Argon2id(password, salt_a, 64 MiB, 3 passes, 1 lane)          32 bytes
key = HKDF-SHA-384(ikm = a ‖ b, salt = salt_p, info = labterm/v2/<purpose>)
```

- The approved path (PBKDF2, then HKDF) is complete on its own; `b` is extra secret input, as
  SP 800-56C allows (`Z' = Z ‖ T`).
- An attacker has to compute both, so Argon2id's memory hardness against GPUs stays.
- PBKDF2 iterations: at least 210,000 for SHA-512 (OWASP), tuned so the pair costs about half a
  second on the slowest client. Labterm Web runs PBKDF2 through WebCrypto (native speed) and
  Argon2id in wasm as today.
- The parameters go in the stored header (`kdf = "pbkdf2-sha512+argon2id"`, both salts, both
  costs), so they can be raised later without a format change.

The alternatives are PBKDF2 only (approved, but much cheaper to attack on GPUs) and keeping
Argon2id only (strongest in practice, not approved). See decision 0003.

### 2. OPAQUE: move to P-384, same combined stretching

- New suite: OPRF P384-SHA384 (RFC 9497), 3DH over P-384 with SHA-384, and the combined function
  above as the key stretching function (opaque-ke takes a custom `Ksf`). P-384 is CNSA 1.0, the
  interim choice until a post-quantum aPAKE is standardised.
- The account KEK is derived from the export key with HKDF-SHA-384 and a new label
  (`labterm/v2/account-kek`).
- `voprf` (which opaque-ke uses) already supports P-384; a short spike confirms opaque-ke's 3DH
  with `NistP384` and wasm size before the PR.

What a quantum attacker could do with suite 1 OPAQUE: break recorded 3DH exchanges, which only
yields session keys for sessions that also ran inside TLS. Someone holding a copy of the server
database can guess passwords offline whatever the curve; the cost is the stretching function. So
the move matters mainly for compliance, and the stretching change matters more for real risk.

### 3. Migration: re-register at the next sign-in

Readers before writers, as in the rest of #336:

1. Server accepts and stores a second OPAQUE record per account with a `suite` column (1 or 2).
   Sign-in tries suite 2 when the account has one. Clients that don't know suite 2 keep signing
   in with suite 1.
2. Clients, after a successful suite 1 sign-in, run suite 2 registration with the same password,
   re-wrap the account secret under the new KEK, and send both in one request (like
   `PUT /account/suite2-keys`). The server swaps the record and the wrapped secret atomically and
   deletes the suite 1 record.
3. Password change and recovery reset always write suite 2.
4. After two releases, `LABTERM_MIN_CLIENT_VERSION` moves past the last suite-1-only client.
   Accounts that never signed in again keep suite 1 until they do; an admin report lists them.

Local password wraps, the web lock and backups follow the same rule: read both `kdf` values,
write only the new one, re-wrap on the next unlock. Old backup files stay readable for good.

### 4. The other HKDF-SHA-256 labels

Recovery KEK and unlock-factor KEK move to HKDF-SHA-384 with `labterm/v2/` labels
(`kdf::LabelV2`, `labterm/v2/recovery-kek` and `labterm/v2/unlock-factor-kek`, empty salt, the
same context as before) when the thing they wrap is next written: a new recovery key, a
re-enrolled unlock factor. The unlock factors' own secrets (Windows Hello signature, FIDO2
`hmac-secret`) are fixed by the authenticator and stay outside CNSA, like passkeys in
[CNSA2.md](CNSA2.md#what-labterm-can-and-cannot-claim).

- Every envelope is already v2 (AES-256-GCM) since CNSA step 4, so the envelope does not say which
  label made its key. Readers (`RecoveryKey::unwrap_account`, `unlock_with_recovery` in
  labterm-wasm, `secrets::factors`) try the v2 key, then the v1 one; the AEAD tag decides.
- Readers ship first (#401). Writers move one release later, like the other steps.
- The local database key needs nothing: it is a random key wrapped by the password
  (`master.pw`, step 2) or an unlock factor. `Label::LocalDatabase` is not used anywhere.
- The recovery verifier stays HKDF-SHA256 for now: the server keeps only `blake3(verifier)`, so
  moving it needs a second hash per account. It proves the phrase to the server and wraps
  nothing.

## Compatibility period

- Every format has a version or `kdf` field already; nothing needs a flag day.
- Readers ship one release before writers on every client (desktop, Android, iOS through
  `labterm-mobile`, Labterm Web).
- Suite 1 writing stops after two releases. Suite 1 reading stays for twelve months, then only
  for backup files.

## Size

| Part | Size, one person |
| --- | --- |
| Combined password KDF in `labterm-crypto`, vectors against Python `cryptography` and `argon2-cffi` | 2-3 days |
| Local wrap, web lock and backups read both, write new | 3-4 days |
| OPAQUE P-384 spike, server second record, re-registration on all clients | 1.5-2 weeks |
| HKDF-SHA-384 labels for recovery, local database, unlock factors | 2-3 days |

About 3-4 weeks. It is independent of #336 steps 4b to 9 and can run alongside them.

## Decided (Mike, 2026-12-10)

1. **Password KDF:** PBKDF2-HMAC-SHA-512 and Argon2id side by side, combined with HKDF-SHA-384.
2. **OPAQUE:** move to P-384 now (CNSA 1.0, interim); move again once a post-quantum aPAKE is
   standardised.
3. **Vault key sealing:** keep #336's pure ML-KEM-1024, no P-384 hybrid.
