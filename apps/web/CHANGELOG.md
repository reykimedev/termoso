# Changelog

Labterm Web's own changes. It started as Hatch (bitsandbricks-ch/hatch).

## Unreleased

- Keychain: change or remove a key's passphrase, export a private key to the clipboard or as a download (optionally with a new passphrase), and copy a key's public half to a host's `~/.ssh/authorized_keys` ("Export to host"), as on the desktop. Access rules and the team's export policy apply; the public key reaches the host on stdin, never inside the command.
- Account → Sign-in security keys: list, add and remove the keys that sign in to the Labterm account (through the browser's dialog), turn on "security keys only", and cancel a waiting recovery-phrase reset.
- SSH ID: claim a handle, and this browser makes its own Ed25519, ECDSA and RSA device keys (kept only in its encrypted copy, never synced) and publishes them under the handle. Add public keys and security keys (ECDSA-SK through the browser's dialog), rotate, remove keys and devices. Hosts whose credential logs in with SSH ID sign in with these keys. Sensitive account changes ask for the password again (and the second factor), and other devices can be signed out from Account → Devices.
- Single sign-on to the Labterm account: "Continue with …" opens the server's identity provider in a new tab, and the sign-in form picks up the verified email once the provider is done. The Labterm password still unlocks the account, as on the desktop. The sign-in form now loads the preset server's sign-in options right away. Pop-ups must be allowed for the site.
- Teams: the Team page works in the browser, with members, invites by link, roles, team vaults, sharing a vault with a teammate, access requests, devices, presence and the admin tabs (roles, policies, webhooks, identity provider, access rules, SSH CA, session logs, rotation, access reviews, break-glass, export and deletion). Vault keys are made, sealed and rotated in the browser, as on the desktop. Removing a teammate rotates the keys of the team vaults you manage. Automations still run only on the desktop. Each sync pass now reads the vault list again, so a vault shared with you shows up without signing in again.
- Jump hosts: a host with a jump host chain connects through it, for the terminal, SFTP, snippets and quiet runs. The relay only dials the first jump host; the later legs run inside SSH, and every leg's host key is checked against your known hosts before anything is sent to it. Hosts with a proxy still don't open in the browser.
- Sign in to the Labterm account with a security key (for example a YubiKey) as the second factor, through the browser's own dialog. It works when the server's WebAuthn rp id is this web host or a parent domain of it and the web origin is in `LABTERM_WEBAUTHN__ORIGINS`.
- Duplicate in new window: a tab's menu opens its saved host in a new browser window, which connects on its own once unlocked (the desktop app moves the running session instead).
- Access rules on snippets and snippet packages: a team can hide a snippet or package, or make it run-only (the script stays closed) or read-only. Snippet targets, known hosts and backups leave out what the rules hide.
- Access rules on keys and credentials: a team can hide a key or credential, or make it connect-only or read-only. A key or credential is never more open than the strictest host or group that uses it, so the Keys and Credentials pages, private key export, copy to another vault and backups follow the host rules too.
- Tiles: a Tiles button in the tab bar arranges sessions as an even grid (2, 4, 6, 9 or all tabs), gathers a tab group, host group or tag into one tab, and host groups can "Connect all as tiles". The command window has its own button and a larger input for pasting configs.
- Removed: the German translation. Labterm Web, like every Labterm app, is English only now.
- Security keys (FIDO2, for example a YubiKey): create one in the keychain with the browser's own dialog and sign in to hosts with it. The keys are `sk-ecdsa` keys for this Labterm Web address and also work in the desktop and Android apps ([decision 0013](../../docs/web/decisions/0013-security-keys-through-webauthn.md)).
- Debug log under Settings → About: this tab's commands, API calls, sync passes, opkssh sign-ins and SSH connects with timings, in memory only and with secrets removed.
- Security: the service worker no longer lets a page or script past the checked release (`?network`, `config.json` and `sw.js` are passed to the server only for `fetch`, never as a page); the relay's example route keeps `/metrics` inside the cluster; opkssh host setup quotes the issuer and client ID; sign-in pages must be `https://`; a link with own credentials pauses when the team changes the host's proxy, jump hosts, gateway or VPN network.
- Tag settings in the browser: open a tag in the tag manager to set its username, key, port and other defaults; rename, recolour, merge and delete tags. The OpenID key can be set on groups and tags.
- Moved into the Labterm repository as Labterm Web: `apps/web`, `crates/labterm-relay`, `crates/labterm-relay-proto`, `crates/labterm-web-wasm`, `deploy/web` and `docs/web`. Images are now `ghcr.io/reykimedev/labterm-web` and `labterm-relay`.
- Repository setup: Cargo workspace, signed relay tickets, a relay skeleton with health and metrics, the web build of Labterm's desktop UI with a demo backend, threat model and decision records
- Images for hatch-web and hatch-relay on every push to main (dev, sha-<7>, signed), and example Kubernetes manifests
- The web app works on real data: lock password, Labterm account sign-up and sign-in with the emailed device code, two-way sync, hosts, keys, identities and known hosts from the vault
- SSH in the browser through the relay (hatch-wasm), with password, key, certificate, keyboard-interactive and opkssh sign-in; unknown or changed host keys are refused before any credential is sent
- The relay checks an Authentik ID token for every ticket, enforces the allowlist and limits, and writes an audit log without content
- Signed release manifest: the loader and service worker check every file, with SRI, import map hashes and a strict CSP; the build badge shows release, commit and manifest hash
- German text for Hatch's own screens
- Encrypted .labterm backups (export as a download, restore from a file), compatible with the Labterm apps, to move vaults between accounts and servers; copy and move hosts, keys and identities between vaults
- Team policies apply in the browser: keys only, jump host required, no export
- Host keys count only from the host's own vault, this browser and the account-sealed personal vault; a changed key type is refused; a personal vault key the server could have sealed is never opened
- SFTP in the browser over the relay, with the same host-key check: browse, upload files dropped onto the page, download to the browser, rename, delete, change permissions, copy between servers
- The example Kubernetes manifests configure the real app: `config.json` from a ConfigMap, the relay's Authentik and origin settings, and its egress to Authentik.
- Snippets in the browser: packages, `{{variables}}`, target hosts, copy to another vault, running in open terminals, and quiet runs over an exec channel with output, errors and exit code
- Connection and command history, kept in this browser only and never synced
- OpenID (opkssh) keys from the Labterm fork: providers per vault, a sign-in per key in a pop-up, and setting up opkssh on a host; the relay's sign-in no longer offers a certificate to every host
- Settings on tags (username, key, port and the rest) apply to connections like in the Labterm apps: a host's own settings win, then its groups, then its tags by priority and name, and an empty username falls back to the nearest one set
