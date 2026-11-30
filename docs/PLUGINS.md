# Plugins

Plugins extend Labterm without growing the trusted core: new ways to get a credential (opkssh
first), host-key hints, host actions and host imports. They run as sandboxed WebAssembly that
cannot do anything by itself. Every effect (an HTTPS request, a browser sign-in, a certificate
signature, a command on a host) is a request the plugin hands back to the app, which checks it
against the plugin's manifest and the user's grants before carrying it out.

A plugin never holds a private key, never reads the vault beyond its own settings and the input
of the hook it runs in, and never talks to the sync server. End-to-end encryption therefore does
not depend on trusting plugin code.

Status: step 2 of the plan. The plugin host (`sshplug-abi`, `sshplug-host`, `sshplug-guest`) is in
place, and opkssh's sign-in runs as the first plugin on desktop and Android (see
[opkssh](#opkssh-the-first-plugin)). Labterm Web still signs in with the built-in code until the
web host (step 5). Tracking issue: #33.

## Crates

| Crate | Role |
|---|---|
| `sshplug-abi` | The contract: `manifest.toml`, package signatures, the JSON messages, and `Policy::check`, the one function that decides on every effect. No I/O; builds for `wasm32-unknown-unknown` so Labterm Web runs the same checks. |
| `sshplug-host` | Native host: compiles a verified package with wasmtime (Cranelift), refuses modules outside the ABI, runs each hook call in a fresh instance with limits, and hands checked effects to the caller. Performs no effect itself. |
| `sshplug-guest` | For plugin authors: the ABI exports, an `async fn` handler and helpers. Its `test_plugin` example is the plugin the host tests load. |
| `labterm-plugins` | The plugins compiled into the apps. Its `build.rs` builds each `plugins/<name>` for `wasm32-unknown-unknown` with a nested cargo (profile `plugin`, paths remapped) and writes the manifest with the hash of that wasm. |
| `plugins/opkssh` | The opkssh sign-in. |

The names carry no product brand so the crates can be shared with other apps.

## How a call runs

```
app ── Request ──► plugin_call ──► { "effect": ... } ──► Policy::check ──► app performs it
 ▲                                                                         │
 └──────────── { "done": ... } ◄── plugin_call ◄── EffectResult ◄──────────┘
```

1. The app builds a `Policy` for one hook call: the manifest, the grants the user gave at install,
   the hook, and the plugin's settings for the vault the host lives in.
2. `Plugin::start` instantiates the module and sends the `Request`.
3. The plugin answers `done`, `error`, or one `effect`. The host checks the effect; if it is
   refused, the call ends. Otherwise the app performs it and calls `Call::resume` with the result.
4. The plugin cannot run between steps and has no clock, sockets, files or environment.

### ABI

A plugin is a core WebAssembly module (no WASI, no component model). It exports `memory`,
`plugin_alloc(len) -> ptr` and `plugin_call(ptr, len) -> (ptr << 32 | len)`; messages are JSON
(`sshplug_abi::message`). It may import only `env.host_random(ptr, len)` and
`env.host_log(level, ptr, len)`. Anything else fails to load.

### Effects

| Effect | Allowed in hooks | Checks |
|---|---|---|
| `http.fetch` | all | `GET`/`POST` over https to an origin the manifest declares, literally or through a url setting (`{issuer}`). A url setting may also name `http://` on this machine (`localhost`, `127.0.0.1`, `[::1]`) for a local test provider; a literal origin is always https. No credentials in the URL, no cookie, host or framing headers, 64 KiB body. |
| `browser.login` | `credential.provide`, `hosts.import` | Authorization URL on a declared origin. The app shows its own sign-in notice first. |
| `ssh.certify` | `credential.provide` | Only for the key type the plugin registers, which the app generated for it; only declared extensions; no critical options; optional maximum validity. The app signs; the plugin never sees the key. |
| `jws.sign` | `credential.provide` | Header must be a JSON object with the declared `typ` and `alg`; both parts unpadded base64url. The app signs exactly `header.payload`, which can never be mistaken for an SSH login signature. |
| `ssh.exec` | `host.action` | The app shows the full script and asks before running it. |
| `ui.notice` | `credential.provide`, `host.action`, `hosts.import` | Plain text, 2000 characters. |
| `cache.get` / `cache.put` | all | Device-local, encrypted with the store, never synced, at most the declared size. |

An effect passes only if the hook may use it, the manifest declares it and the user granted it.
Desktop and Android perform `http.fetch`, `browser.login`, `jws.sign` and `ssh.certify` for the
opkssh sign-in (below). The script confirmation for `ssh.exec` and the encrypted cache come with the
steps that need them.

### Limits per call

Defaults in `sshplug_host::Limits`: 64 MiB linear memory, a fuel budget per step (CPU), 32
effects, 120 s wall clock including time spent in effects, 1 MiB per message. Hitting a limit, a
trap or a refused effect ends the call and drops the instance.

## opkssh, the first plugin

`plugins/opkssh` implements `credential.provide` for keys of type `opkssh`. What stays in the app
and what moved:

| In the app (`labterm-client::oidc`) | In the plugin |
|---|---|
| Providers, per-key overrides and the IPC commands, unchanged | Discovery and its checks (issuer, web endpoints) |
| A fresh P-256 key per sign-in; only its public half (a JWK) goes to the plugin | The CIC header that commits to that key, and its SHA3 `nonce` |
| The loopback redirect listener (opkssh's ports) and opening the browser | The authorization request with PKCE, `state` and the account hint |
| The HTTPS requests, without cookies or redirects | The token request and the ID token checks (issuer, audience, nonce, expiry, account) |
| Both signatures: the CIC JWS (`jws.sign`) and the self-signed certificate (`ssh.certify`) | The PK token and the certificate template opkssh writes |
| The sign-in cache on this device, and what it shows (read from the PK token inside the certificate the app made, not from the plugin's answer) | |

The app also checks that `browser.login` sends the browser back to its own listener, allows one
browser sign-in per connection, and only accepts the certificate it signed during that call.

The hook input is `{"public_key": {"kty": "EC", "crv": "P-256", "x", "y"}, "redirect_uri"}`, the
settings are the provider's `issuer`, `client_id`, `client_secret`, `scopes` and `account` plus the
key's `principals`, and the answer is `{"certificate", "identity", "iat", "exp"}`. The manifest is
`plugins/opkssh/manifest.toml`: http to `{issuer}` (and Google's token origin), the browser on
`{issuer}`, `ssh.certify` for key type `opkssh` with opkssh's extensions, `jws.sign` with
`typ = "CIC"` and `ES256`.

Tests: the plugin's protocol has native unit tests; `labterm-client/tests/opkssh_plugin.rs` runs a
whole sign-in through the sandbox against a stand-in provider, checks that the plugin's template
signed by the app is byte for byte what opkssh's Go code makes (the golden fixture), and that its
CIC header equals the built-in one. `opkssh_e2e.rs` signs in against a real provider and logs in to
a host that runs `opkssh verify`.

Building the apps therefore needs the `wasm32-unknown-unknown` Rust target
(`rustup target add wasm32-unknown-unknown`). Plugins run on Cranelift where it exists and on Pulley,
wasmtime's interpreter, on 32-bit Android and on iOS, which forbids executable memory.

## Packages and trust

A package is `manifest.toml`, `plugin.wasm` and an Ed25519 signature over
`sshplug/manifest/v1\n` followed by the manifest bytes. The manifest names the wasm's SHA-256, so
one signature covers both. `verify_package` accepts a package only from a publisher key the user
or a team admin trusts. Plugins compiled into the app (`VerifiedPackage::bundled`) carry no
signature: the app's own release signature covers them, and their wasm must still match the hash in
their manifest.

Planned in later steps: the synced install entry that pins the manifest and wasm hashes, plugin
settings stored encrypted in the vault (settings from a vault apply only to hosts in that vault),
a team allowlist in the team policy, and the install screen that lists hooks, effects and origins
in plain words.

## Threat model (summary)

| Threat | Mitigation |
|---|---|
| A plugin reads the vault or keys | Nothing reaches it except its hook input and its own settings; keys stay in the app. |
| A plugin exfiltrates what it does see | Network only to declared origins, shown at install; every effect logged without payloads. |
| A plugin obtains a login signature | No raw signing: `ssh.certify` and `jws.sign` check structure and use only the key the app made for that plugin's key type. |
| A plugin makes a host key trusted | `hostkey.attest` can only add a hint or reject; pins need the user. |
| A plugin hangs, loops or eats memory | Fuel, memory, effect, size and time limits; a fresh instance per call. |
| Swapped plugin code | Signature by a trusted publisher; wasm hash in the signed manifest. |
| An engine escape | wasmtime with a minimal feature set, no WASI, a two-function import surface; keep wasmtime on a supported release. |
