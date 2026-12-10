# Security review paths

Some code decides whether a vault stays private: the crypto core, how clients accept and rotate
vault keys, and the SAML verifier that signs people in. A subtle bug there can lose data or weaken
a vault without any test failing, and these parts change fast (crypto suite 2, [CNSA2.md](CNSA2.md)).
So a change to them gets a person's review before it merges, whoever wrote it.

| Path | Why |
| --- | --- |
| `crates/labterm-crypto/` | Formats, envelopes, signatures, membership logs |
| `crates/labterm-core/src/account.rs` | Which vault keys a client accepts, rotation and re-encryption |
| `crates/labterm-core/src/vault_seal.rs` | Sealing vault keys to members, bridges and keyd |
| `crates/labterm-core/src/store/collections.rs` | Collection keys and log pins on the device |
| `crates/labterm-server/src/saml/` | Own XML-DSig, canonicalisation and XML encryption |
| `fuzz/fuzz_targets/saml_*` | The fuzzers that keep the SAML verifier honest |

## How it is enforced

- `.github/CODEOWNERS` lists these paths, so they request the maintainer's review.
- The **Security review** check (`.github/workflows/security-paths.yml`) fails on a pull request that
  touches them until the maintainer adds the `security-reviewed` label after reading the change. Make
  it a required check on `main` so auto-merge can't land such a change on its own.
- These pull requests are merged by hand, never with auto-merge ([AGENTS.md](../AGENTS.md)).
- **Agents never add the `security-reviewed` label**, and never remove the check or weaken its pattern.

## For the reviewer

- Formats: does an old envelope, log or vault still open? Is anything picked by length or tag where
  a forged value could pick another format?
- Keys: can the server, or someone with only a public key, get a client to accept a key it didn't
  get from a person it trusts?
- Re-encryption: what happens when it stops halfway?
- SAML: is the element that was verified the one that is read?

## Outside review

An independent review of `labterm-crypto`, the vault key handling in `labterm-core` and `saml/` is
the maintainer's to arrange.

TODO: decide whether crypto suite 2 formats are frozen once step 5 ships (new code keeps reading old
formats and adds new ones only with a written reason), as the 2026-12-10 review suggested.
