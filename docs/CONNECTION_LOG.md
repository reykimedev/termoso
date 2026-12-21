# Connection log

Every connection attempt is kept in the device's connection history, including
attempts that fail before the session opens (a name that doesn't resolve, a
refused port, a timeout, a host key mismatch, a refused sign-in). The log holds
connection metadata only: never session content, passwords, tokens or key
material.

It is end-to-end encrypted with the rest of the history and synced to your
other devices like today's "recent" list. Nothing else leaves the device: the
sync server only stores the ciphertext, and there is no export to a server.

## Where to see it

- **Desktop and Labterm Web:** the host's details show its recent connections;
  Snippets → Shell History → Connections lists all of them, with a filter for
  failed attempts and an **Export** button.
- **Android:** the host editor shows the host's recent connections; the
  Connections tab's **Recent** list has **Export**.

## Fields

| Field | Meaning |
| --- | --- |
| `time` | When the attempt started (RFC 3339, UTC) |
| `id` | The record's id |
| `host_id` | The saved host, or `null` for a quick connect |
| `label` | The host's name |
| `target` | `user@address:port` (failed attempts: `address:port`) |
| `protocol` | `ssh`, `mosh`, `telnet`, `serial`, `sftp` or `local` |
| `ok` | `false` when the attempt failed or the session ended with an error |
| `connect_ms` | Milliseconds until the session opened, or until the attempt failed |
| `duration_secs` | How long the session lasted (`0` for a failed attempt, `null` while open) |
| `path` | `direct`, `lan` (a VPN host reached on its LAN address), `vpn`, `jump`, `gateway`, `proxy`, or `relay` (Labterm Web) |
| `via` | The VPN network's name, the jump hosts in order, or the relay's host name |
| `identity` | Name of the key or identity used to sign in |
| `failure` | Why it failed: `dns`, `refused`, `unreachable`, `timeout`, `host_key`, `auth`, `vpn`, `closed`, `cancelled` or `other` |
| `error` | The error text as the app showed it |

Records written by versions before this log have no `connect_ms`, `path`,
`via`, `identity` or `failure`.

## Export format

**Export** writes JSON lines (`.jsonl`): one object per attempt with the fields
above, oldest first, so a log shipper or `jq` can read it. Labterm Web offers
the same file as a download.

```json
{"time":"2026-12-10T16:20:01Z","id":"…","host_id":"…","label":"nas","target":"admin@nas.example.com:22","protocol":"ssh","ok":true,"connect_ms":240,"duration_secs":612,"path":"vpn","via":["home"],"identity":"ops key","failure":null,"error":null}
```

## Retention

Each device keeps the last 30 days and at most 10,000 records, whichever is
smaller; older records are deleted (and the deletion syncs). Labterm Web keeps
at most 1,000, since its history lives in the browser's sealed state.
