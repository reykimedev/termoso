# Links into Labterm

Labterm opens these links from the browser, other apps and the command line
(`labterm <link>`). A link never carries a password, key or token, and never
skips the host key check: the first connection to a new host still asks.

| Link | Opens | Desktop | Android |
| --- | --- | --- | --- |
| `labterm://host/<id>` | a saved host by its id | yes | yes |
| `labterm://connect?host=…&user=…&port=…&protocol=ssh\|telnet` | a saved host by label, then address; otherwise an ad hoc connection | yes | not yet |
| `labterm://sftp?host=…` | the SFTP browser on a saved host | yes | yes (no host) |
| `labterm://new`, `labterm://local` | new host form, local terminal | yes | yes |
| `ssh://…`, `telnet://…` | an ad hoc connection | yes | yes |

`termoso://` links from before the rename still open.

## From Labdex

Labdex's "Open in Labterm" button (labdex-app/labdex#94) uses the `connect`
link with two more parameters:

```
labterm://connect?host=<name>&address=<address>&port=<ssh port>&from=labdex
```

- `host` is the Labdex host name (like `srv-web-01`), `address` its primary
  address (`192.0.2.10`), `port` its SSH port when it isn't 22. All are
  URL-encoded.
- Labterm opens the saved host whose label is the name, else the one with
  that address.
- With `from=labdex`, an unknown host is **not** connected: Labterm opens
  the new host form filled in with the name and address, so the person
  checks and saves it first. A link on a web page can't make Labterm connect
  somewhere new on its own.

The way back, "Open in Labdex" on a host, follows once the saved Labdex
connection (#528) is merged; it will open `<labdex address>/hosts/<name>`.
