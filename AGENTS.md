# Rules for coding agents

These rules are for AI coding agents (Claude Code, Codex, Copilot, opencode, ...) working on
Labterm. `CLAUDE.md` imports this file.

This repo follows the [BitsAndBricks handbook](https://github.com/bitsandbricks-ch/handbook),
profile **desktop** (see `.mason.toml`). Read its core chapters and the blocks this profile
lists. The rules below are only what is specific to this repo.

Labterm is also a mobile app, a web app and a server ([handbook decision 0011](https://github.com/bitsandbricks-ch/handbook/blob/main/decisions/0011-several-profiles-per-repo.md)).
`.mason.toml` names only `desktop` until Mason reads a list. Until then, follow the extra rules of
the other profiles for their folders:

| Profile | Folders |
| --- | --- |
| `desktop` (main) | `apps/desktop` |
| `mobile` | `apps/android`, `apps/ios`, `crates/labterm-mobile` |
| `web-app` | `web` (web cabinet), `apps/web` (Labterm Web, which has its own [`AGENTS.md`](apps/web/AGENTS.md)) |
| `service` | `crates/labterm-server`, `crates/labterm-relay`, `crates/labterm-bridge`, `deploy` |

The shared Rust core (`crates/labterm-core`, `labterm-client`, `labterm-crypto`, `labterm-proto`)
serves all of them.

## What this is

Labterm is the SSH client of the labdex family: a hard fork of
[Termoso](https://github.com/termoso/termoso) (AGPL-3.0) with one Rust core, native clients for
Linux, Windows, macOS (Tauri), Android (Kotlin) and iOS (SwiftUI), a web cabinet, Labterm Web,
and a self-hostable sync server that only ever sees ciphertext. The architecture is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), the contributor guide in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Before you push

`scripts/check.sh` with the areas you touched (`rust`, `web`, `desktop`, `android`, `deploy`), for
example `scripts/check.sh rust desktop`. It runs what CI runs:

- rust: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked` (warnings
  are errors), `cargo nextest run --workspace --locked` and `cargo test --doc`
- web and desktop: `npm ci`, `format:check`, `typecheck`, `lint`, `test` (desktop), `build`
- android: `./gradlew :app:assembleDebug :app:testDebugUnitTest :app:lintDebug`

Server integration tests need the dev stack (`docker compose -f deploy/docker-compose.dev.yml up -d`);
without it they skip. Changes to `Cargo.lock` or `deny.toml` also need `cargo deny --locked check bans licenses sources`.

TODO: there is no `.pre-commit-config.yaml` yet, so `pre-commit run --all-files` is not part of this list.

## Repo-specific rules

- Work from an issue: open one if there is none, comment when you start and when blocked, link it from the PR.
- Commits and PR titles follow Conventional Commits, with these scopes. A part of the code:
  `crypto`, `core`, `client`, `server`, `bridge`, `relay`, `mobile`, `desktop`, `android`, `ios`,
  `web`, `deploy`, `fuzz`, `deps`. A feature: `hosts`, `keychain`, `items`, `collections`, `sftp`,
  `vpn`, `netbird`, `dashboards`, `host` (the host agent), `agent`, `plugins`, `claude-code`,
  `security`, `ui`. Use the feature scope when the change is about one feature across clients.
- **Product rules** (from [CONTRIBUTING.md](CONTRIBUTING.md)): no telemetry, ever; the server never
  sees plaintext vault data; every feature for every user; offline first.
- **New synced data** is a new entity kind in `crates/labterm-proto/src/entities.rs`, encrypted on
  the client like the others. The server never gains a column or call that decrypts it.
- **Client features live in Rust** (`labterm-core`, `labterm-client`) and reach the apps through
  `labterm-mobile` (UniFFI) and the Tauri commands in `apps/desktop/src-tauri`. TypeScript, Kotlin
  and Swift only present.
- **Crypto** follows [docs/CNSA2.md](docs/CNSA2.md) (CNSA 2.0, crypto suite 2). New key material and
  formats use suite 2; anything that can't (passkeys, WireGuard, browser TLS) is listed in its
  claims table.
- **Keep the Termoso names that keep compatibility**: the `termoso/v1/...` labels in the vault and
  sync format and the old `TERMOSO_*` settings. Everything else says Labterm (README, "Names").
- **Upstream:** taking in a Termoso release follows [docs/UPSTREAM.md](docs/UPSTREAM.md) and updates
  the `upstream-tag` line in the same PR.
- **Config** is `LABTERM_*` environment variables in `crates/labterm-server/src/config.rs`, documented
  in `deploy/.env.example` and the README table.
- **Database changes** are new numbered files in `crates/labterm-server/migrations/`; never edit an applied one.
- **UI text is English only**, through `tr()` / `trn()` / `trx()` or `values/strings.xml`. No locale
  files or language picker. This differs from the handbook's "German and English from day one"
  on purpose: Labterm keeps Termoso's rule (Mike, 2026-12-10).
- **Logs** never hold passwords, tokens, key material or host addresses.
- **Examples** in code, tests, docs and screenshots use `example.com` and `192.0.2.0/24`. Labterm's own
  public names (`labdex.dev`, `term.labdex.dev`, `sync.labdex.dev`) and Termoso's (`termoso.dev`) are
  product defaults and may appear.
- **Merged by hand, no auto-merge:** PRs that touch keys, signing, sign-in, crypto
  (`crates/labterm-crypto`), the relay, `apps/web` security paths, `.github/workflows/` or release
  and updater config. Say so in the PR.
- **Security review paths** ([docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)): `crates/labterm-crypto`,
  vault key handling in `labterm-core` and `labterm-server/src/saml`. The **Security review** check
  stays red until the maintainer adds the `security-reviewed` label. Agents never add that label.
- **Releases** follow [docs/RELEASING.md](docs/RELEASING.md): a `v*` tag starts `release.yml`, and every
  commit on `main` gets a devel build. Agents never bump the version (`scripts/bump-version.sh`) or push a tag.
- **Decisions** that only this repo follows go in `docs/decisions/` (Labterm Web: `docs/web/decisions/`).

## Differences from the handbook, still open

These are how the repo works today. Each is a TODO until it is changed here or in the handbook:

- Dependency updates come from Dependabot (`.github/dependabot.yml`), not Renovate ([0005](https://github.com/bitsandbricks-ch/handbook/blob/main/decisions/0005-renovate.md)).
- No changelog fragments (`changelog.d`) yet, though the repo tags releases.
- PRs land as merge commits, not squash merges (CONTRIBUTING.md asks for squash, the history shows merges).
- Releases are a hand-pushed `v*` tag after `scripts/bump-version.sh`, not `mason bump` and `mason release tag`.
- The stack is Termoso's (Rust, Tauri, React with MUI, Kotlin, SwiftUI), not the handbook's web stack.
