# Security-key-only account sign-in: design (draft for review)

Status: **draft, not approved.** Mike asked (2026-11-28) for an account setting that turns off the
email code and the other second factors, so the account accepts only a YubiKey. Nothing here is
built. Mike's review comes first, then a security review, then code.

## How sign-in works today

- **Password:** OPAQUE (`routes/auth.rs`). The server never learns it.
- **Second factor:** asked when the account has TOTP or a WebAuthn credential
  (`users::mfa_enabled`). The methods offered are (`available_mfa_methods`):
  - TOTP
  - WebAuthn security keys and passkeys
  - unused backup codes
  - **an emailed code, whenever SMTP is configured and the email is verified.**

  The last one is the gap: today a YubiKey can always be skipped by whoever reads the mailbox.
- **New device approval:** an emailed code, when the server setting or a team policy asks for it
  (`policy::mandatory_device_approval`). It is not asked after SSO.
- **Step-up** before account changes (`reauth`): the password, else an email code, else a second
  factor.
- **Recovery key** (24 words): `recovery/start` → `password/finish` sets a new password and
  issues a session **without asking for the second factor**.
- **Server admin:** `POST /admin/users/{id}/reset-mfa` removes every second factor of a user.
- **Team policy** `mfa = off | any | passkey` sets a minimum level; it can't turn methods off.

Security keys on the clients today:

| Client | Second factor with a security key |
| --- | --- |
| Android | Yes, CTAP2 over USB or NFC |
| Desktop | Yes since step 1: CTAP2 over USB on Linux and macOS, the Windows Security dialog on Windows |
| Labterm Web | Yes since step 1, when the server's rp id covers the web host (see below) |
| Account page (browser) | Yes, the server's own WebAuthn |

## Proposal: "Security keys only"

A new account setting under Account → Security, **Second factor: security keys only**. While it
is on:

1. **Sign-in** offers only WebAuthn. TOTP, backup codes and the email code are neither offered nor
   accepted. TOTP and backup codes are deleted when the setting is turned on, after a warning.
2. **New devices** are approved by the key touch itself; no emailed code. If a team policy demands
   email approval, see open question 2.
3. **Step-up** (`reauth`) asks for the password **and** a key touch, never an email code.
4. **SSO** sign-in still asks for the key; SSO only proves the email.
5. **Recovery key** no longer signs in by itself. It starts a **waiting period** (proposal: 72
   hours):
   - Every signed-in device and the email address are told, and can cancel it.
   - When the time is up, the recovery key sets a new password and lets the user enrol new keys.
   - The setting stays on.

   This keeps the 24 words a real way back without making them a way around the key.
6. **Turning it on** needs a step-up and **at least two keys** enrolled, so a backup key exists.
   The last two keys can't be removed while it is on. **Turning it off** needs a step-up with a
   key.
7. **Server admin reset** (`reset-mfa`) still works, because the server owner can always change
   the database. It is audited, it emails the user, and it shows on every device on next sync.
   For Mike's own server that means: Mike is the last way back for his own account.

Which keys count:

- **WebAuthn credentials with user verification** (a PIN or fingerprint on the key) for sign-in.
  This is unlike vault unlock, which asks only for a touch. An account sign-in from a new device
  should prove "something you know" on the key too.
- **Proposal: hardware keys only, not synced passkeys.** A passkey in iCloud Keychain or Google
  Password Manager is only as safe as that cloud account. The server checks the credential's
  flags (backup eligible = synced) and refuses synced passkeys while the setting is on. An AAGUID
  allowlist (for example only YubiKey 5) is possible with attestation; see open question 3.

## On every client

Sign-in with a key must work everywhere before anyone should turn this on. So the first steps
close the gaps:

| Client | How |
| --- | --- |
| Android | Already works (CTAP2, USB and NFC). Only the method list changes. |
| Desktop Linux, macOS | New: CTAP2 over HID (`ctap-hid-fido2`, as for vault unlock) with the server's rp id and an allowed origin from `LABTERM_WEBAUTHN__ORIGINS`, like Android. |
| Desktop Windows | New: `webauthn.dll` (#165), which lets a native app name the rp id. |
| Labterm Web | New: `navigator.credentials.get()`. It works when the server's rp id is the web host or a parent domain (for example rp `example.com`, web `term.example.com`, server `sync.example.com`), and the web origin is in `LABTERM_WEBAUTHN__ORIGINS`. Otherwise the web can't use the account's keys, and the setting warns before turning on. |
| Account page | Already works. |

The key used for account sign-in is a different credential (rp = the server's rp id) from the one
for vault unlock (`labterm:unlock`) or a vault lock. One YubiKey holds all of them, and only the account
credential asks for the key's PIN.

## Steps, each its own PR

1. Desktop and Labterm Web: sign in with a security key (closes today's gaps, useful on its own).
   Done: sign-in and step-up on desktop, sign-in on the web (the web has no step-up yet). Keys
   are still added on Android or the server's account page; adding them in the desktop and web
   settings comes with step 3. Tested with Chromium's virtual authenticator against a real server
   (`apps/web/e2e/security-key-signin.mjs`); the desktop USB and Windows paths still need a test
   with a real key.
2. Server: the setting, the method filter, step-up with a key, synced-passkey refusal, the
   recovery waiting period, audit events. Plus tests for every refused path.
   Done:
   - `PUT /account/mfa/security-keys-only {enabled}` needs a fresh step-up. On needs two
     hardware keys (synced passkeys don't count) and deletes TOTP and backup codes. Off clears a
     waiting recovery. `GET /account/mfa` shows `security_keys_only`, `recovery_ready_at` and
     `synced` per credential.
   - While it is on:
     - Sign-in offers only `webauthn`. TOTP, backup and email codes answer `403
       security_keys_only`, and so does sending an email code.
     - An assertion from a synced passkey (backup eligible) is refused, and so is adding one.
     - TOTP setup and new backup codes answer `409`. Removing a key that would leave fewer than
       two hardware keys answers `409`.
     - Step-up never uses the email code: the password then the key, or the key alone for an
       account without a password.
     - The key touch approves a new device, also where a team policy demands email approval.
   - Recovery phrase: `POST /auth/recovery/start` answers `403 recovery_waiting` with
     `details.ready_at` (72 hours on), emails the user a cancel code and tells every device
     (account event). The phrase works from `ready_at` for 7 days, then the wait starts over. A
     successful reset ends the wait. The session it gives is stepped up, so new keys can be added
     right away.
   - Cancel: `DELETE /account/recovery-wait` from any signed-in device, or
     `POST /auth/recovery/cancel {email, code}` with the emailed code.
   - The admin `reset-mfa` also turns the setting off, clears a wait and emails the user.
   - Audit events: `security_keys_only_enabled` / `_disabled`, `mfa_method_refused` (reason
     `security_keys_only` or `synced_passkey`), `recovery_wait_started`,
     `recovery_wait_cancelled`.
   - If the server's WebAuthn is turned off, such an account can't sign in until an admin runs
     `reset-mfa`.
3. Clients: the setting under Account → Security, the "two keys first" flow, the waiting-period
   banner and its cancel button.
   Done:
   - Server account page (Security): a "Security keys only" section (Turn on stays off until two
     hardware keys exist), a "Synced passkey" tag on keys, the last two hardware keys can't be
     removed while it is on, and TOTP and backup codes are hidden. A banner shows a waiting
     recovery with a Cancel button. "Reset your password" explains the wait when the server
     answers `recovery_waiting`, and takes the emailed code to cancel it without signing in.
   - Desktop and Labterm Web: a new Account → "Sign-in security keys" card lists, adds and
     removes the account's keys, with the same setting and banner. The desktop adds a key over
     USB HID on Linux and macOS and through the Windows Security dialog on Windows (`none`
     attestation, the server's origin, as on Android); Labterm Web uses the browser's dialog, with
     the rp id rule from step 1.
   - Android: Account → Security keys gets the same setting, tags, banner and cancel button.
   - iOS: no account sign-in yet, so nothing to show there.
   - The server's keys-only 409 answers now carry the code `security_keys_only` instead of
     `conflict`, so clients don't show "already exists".
4. Docs: `SECURITY.md`, ARCHITECTURE, threat model.
   Done: `SECURITY.md` (threat model: what the setting protects and what it doesn't),
   `docs/ARCHITECTURE.md` (MFA and the setting's server side) and `docs/web/threat-model.md`
   (phished password and code).

## Answers (Mike, 2026-11-29)

All four as proposed: a 72-hour recovery wait; the key touch counts as team device approval; any
hardware key with a PIN (no AAGUID allowlist); no server-wide or team-wide requirement yet.

## Open questions for Mike (answered above)

1. **Recovery key:** a waiting period (proposed 72 hours), or no recovery key at all while the
   setting is on (then a lost pair of keys means asking the server admin)?
2. **Team policy demands email approval:** does the key touch count as approval (proposed), or
   do teams keep the email code?
3. **Which keys:** any hardware key with a PIN, or an AAGUID allowlist (YubiKey only)?
4. Should the **server admin** be able to force this for everyone, as a server setting or team
   policy `mfa = security_key_only`?
