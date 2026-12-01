# End-to-end test

`app.mjs` drives the built app in headless Chromium against real services: a Labterm server, the
relay, a stand-in identity provider and an SSH server. It creates an account, adds a host, checks
that an unknown host key is refused, pins the key, opens a shell, then signs in from a second
browser with the emailed device code and connects with what synced. It also copies a host to
another vault, moves a file up and down over SFTP, runs a snippet quietly on the host (output,
errors and exit code), signs in with an OpenID key and offers its opkssh certificate, and
restores an encrypted backup in a third browser that has no account. The check for the
certificate reads the SSH server's log, so run that server with `LogLevel VERBOSE`.

It needs, on one machine:

| Service | How | Notes |
| --- | --- | --- |
| Labterm server | `labterm-server` from this repository on `127.0.0.1:8080` | `LABTERM_CORS_ORIGINS=http://localhost:5173`, SMTP to the sink below |
| Mail sink | `node apps/web/e2e/smtp-sink.mjs 1025 /tmp/hatch-e2e/mail.log` | The test reads the device code from it |
| Identity provider | `node apps/web/e2e/dev-oidc.mjs 9400` | Signs in anyone; test machines only |
| Relay | `labterm-relay` on `127.0.0.1:8090` | Issuer `http://localhost:9400/`, audience `labterm-web`, origin `http://localhost:5173`, allowlist with the SSH server |
| SSH server | `sshd` on `192.0.2.2:2222` | User `hatchtest`, password `hatch-test-pw`; host key at `/tmp/hatch-e2e/sshd/host_ed25519.pub`; `Subsystem sftp internal-sftp` |
| The app | `./apps/web/build.sh` then `node apps/web/e2e/serve.mjs apps/web/dist <config.json> 5173` | `config.json` points at the services above |

```json
{
  "relayUrl": "http://127.0.0.1:8090",
  "oidcIssuer": "http://localhost:9400/",
  "oidcClientId": "labterm-web",
  "labtermServer": "http://127.0.0.1:8080"
}
```

Then `node apps/web/e2e/app.mjs`. Paths and credentials can be changed with the `HATCH_E2E_*`
variables at the top of the script. Screenshots land in `/tmp/hatch-e2e/shots`.

The test marks the new account's email as verified directly in the database (`psql`), because the
server only asks new devices for a code once the address is verified.

## Signed build

To also check the loader, build with a throwaway key and `HATCH_E2E_SIGNED=1`:

```sh
node apps/web/tools/release-key.mjs /tmp/hatch-e2e/test.pem e2e-test-key   # prints the public entry
# put that entry into apps/web/tools/release-keys.json for this build only (don't commit it)
HATCH_CSP_CONNECT="'self' http://127.0.0.1:8080 http://127.0.0.1:8090 ws://127.0.0.1:8090 http://localhost:9400" ./apps/web/build.sh
HATCH_RELEASE_KEY_FILE=/tmp/hatch-e2e/test.pem node apps/web/tools/sign-manifest.mjs apps/web/dist
HATCH_E2E_SIGNED=1 node apps/web/e2e/app.mjs
```

It then also checks the build badge, that the service worker serves the app, and that a changed
manifest, module or wasm file stops the app before it runs.

## Passkey unlock

`passkey-unlock.mjs` needs only the built app on `serve.mjs` (no server, relay or SSH): it uses
Chromium's virtual authenticators with PRF to check decision 0014, including the move of a v1
store to a data key. `node apps/web/e2e/passkey-unlock.mjs`.

## Security key sign-in

`security-key-signin.mjs` needs the Labterm server and the built app from the table above (no
relay, SSH or mail). The server must accept WebAuthn from the app's origin:
`LABTERM_WEBAUTHN__RP_ID=localhost` and `LABTERM_WEBAUTHN__ORIGINS=http://localhost:5173`. The
test makes an account, adds a virtual security key to it with the server's own WebAuthn endpoints,
signs out and back in with the key, and checks that a key the account doesn't know is refused.
`node apps/web/e2e/security-key-signin.mjs`.

## Jump hosts

`jump-hosts.mjs` needs only the wasm module (`./apps/web/build-wasm.sh /tmp/hatch-e2e/pkg`) and
OpenSSH's `sshd`, run as root: it starts a jump host on `127.0.0.1:2201` and a target on
`127.0.0.1:2202` with throwaway keys, and stands in for the relay with a Playwright WebSocket route
that only dials the jump host. It runs a command and SFTP through the chain, and checks that a
changed target key or an unpinned jump host is refused before anything is offered to that host,
and that a jump host refusing the forward stops the connection.
`node apps/web/e2e/jump-hosts.mjs /tmp/hatch-e2e/pkg`.

## SSH ID

`sshid.mjs` needs the Labterm server and the built app from the table above (no relay, SSH or
mail). It makes an account, claims an SSH ID handle, re-authenticates and publishes the browser's
Ed25519, ECDSA and RSA device keys, checks the public provisioning URL, adds and removes a public
key, adds a security key with a virtual authenticator, rotates, deletes, and checks that sign-out
forgets the device keys. `node apps/web/e2e/sshid.mjs`.

## Single sign-on

`sso.mjs` needs the Labterm server, the identity provider and the built app from the table above.
The server takes the dev issuer as an SSO provider named `dev`:
`LABTERM_SSO__DEV__NAME=Dev`, `LABTERM_SSO__DEV__ISSUER=http://localhost:9400/`,
`LABTERM_SSO__DEV__CLIENT_ID=hatch`, `LABTERM_SSO__DEV__CLIENT_SECRET=dev-secret`. Start the issuer
before the server, since the server reads its keys once at startup. The test picks the identity
the issuer hands out next (`/dev/next?email=…`), creates an account through the provider's tab,
signs in again the same way, and checks that a different email, an unknown provider, a cancelled
flow and a used flow are refused. `node apps/web/e2e/sso.mjs`.

## Teams

`teams.mjs` needs only the Labterm server and the built app from the table above. It signs up two
accounts in two browsers. The owner makes a team, invites the other account by link and shares a
team vault with it, with the vault key sealed in the browser. The teammate reads a host from that
vault and asks for access to a second one, which the owner approves and grants. Then the owner
removes the teammate: the vault key is rotated and the owner's rows are pushed again under it.
The test also calls the admin endpoints the Team page uses. `node apps/web/e2e/teams.mjs`.

## Duplicate a group

`group-duplicate.mjs` needs only the built app and `serve.mjs` (no server, relay or SSH): it sets
a lock password, builds a group with SSH defaults, hosts and a sub-group, duplicates it and checks
that the copy holds the same tree and defaults while the original stays as it was.
