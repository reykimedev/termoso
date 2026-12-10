# 0003: Password-derived keys and the OPAQUE suite under CNSA 2.0

Status: **accepted** (Mike, 2026-12-10). A security review comes before any code. Design:
[CNSA2_PASSWORDS.md](../CNSA2_PASSWORDS.md).

## Context

The CNSA 2.0 plan (#336, [CNSA2.md](../CNSA2.md)) moves keys, envelopes, signatures and transport to
suite 2, but not what starts from a password. Sign-in uses OPAQUE over ristretto255 with Argon2id;
local password wraps, the web lock and backups use Argon2id; several derivations use HKDF-SHA-256.
The project rule is NIST (SP 800-63B, 800-132, 800-57, 800-131A) plus CNSA 2.0, with P-384 as the
interim choice where no post-quantum option exists. SP 800-63B-4 says an approved scheme from
SP 800-132 should be used for passwords; that is PBKDF2.

## Decision

- **Password-derived keys** use PBKDF2-HMAC-SHA-512 and Argon2id side by side, combined with
  HKDF-SHA-384. The approved path stands on its own; Argon2id keeps GPU attacks expensive.
- **OPAQUE** moves to P-384 (OPRF P384-SHA384, 3DH over P-384 with SHA-384) with the same
  combined stretching, as CNSA 1.0 interim. The account KEK comes from HKDF-SHA-384.
- **Migration** is silent: re-registration at the next successful sign-in, re-wrap at the next
  unlock, readers one release before writers, suite 1 writing off after two releases.
- **Vault key sealing** stays pure ML-KEM-1024 as #336 decided; no P-384 hybrid.
- **Remaining HKDF-SHA-256 labels** move to HKDF-SHA-384 when what they wrap is next written.

## Alternatives

- **PBKDF2 only:** simplest approved choice, but far cheaper to attack with GPUs than today.
- **Keep Argon2id only:** strongest in practice, but not approved, which the project rule asks for.
- **Stay on ristretto255 until a post-quantum aPAKE exists:** one migration instead of two, but
  sign-in stays off the NIST curve list for years.
- **Drop OPAQUE for a plain password hash on the server:** loses the property that the password
  never reaches the server. Rejected.

## Consequences

- Sign-in and unlock get slower by the PBKDF2 cost (target: about half a second together with
  Argon2id on the slowest client).
- The server keeps two OPAQUE records per account during the switch.
- Accounts that never sign in again stay on suite 1; an admin report lists them.
- No post-quantum claim for sign-in: [CNSA2.md](../CNSA2.md) keeps saying so.
