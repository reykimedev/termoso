# Web links and the browser tab

A web link is a vault item for a web UI in the lab (Proxmox on `https`
8006, a router on `http` 80). Labterm opens it in a browser tab of its own
that goes the link's way in: directly, through a VPN network
([VPN_NETWORKS.md](VPN_NETWORKS.md)) or through an SSH host. The embedded
VPN networks run inside Labterm only, so the system browser can't reach
those addresses.

Status: the tab works on desktop (Windows, Linux) and Android, with
certificate pins. Labterm Web lists and edits links. iOS has no browser tab
yet. The team CA, "Fill login" and "Remember login" come next, then macOS
and iOS.

## Web links as items

Web links are vault items of their own (kind `web_link`), next to hosts and
clusters, so groups hold them and one link can be reached through several
hosts. The code is `labterm_client::webitems`.

An item is a URL (`http` or `https`, no login in it), a label, certificate
pins, a group, tags, icon, colour, notes and its place in the group's manual
order. It belongs to no host: hosts don't list links any more.

**Routes** ("ways in") say how the link is reached, tried in order when the
tab opens until one answers (5 seconds each); later connections of the same
tab go straight to the route that worked:

- **direct**: from this device (LAN or internet).
- **vpn**: through a VPN network of the vault.
- **ssh**: through an SSH host's connection, on to the link's address or to
  a `target` as that host resolves it (`localhost` for a UI that listens on
  the host's loopback). The SSH host connects with the usual prompts before
  its route is tried.

No route means direct. A link lists at most 8 routes, each naming a VPN
network or host of its own vault.

**Restricted groups** can't hold web links yet, as for clusters.

**Moving a group** to another vault takes its links along: routes through
hosts that move too are relinked, routes whose host or network has no match
in the target vault are dropped.

**The one-time migration** (`webitems::migrate_all`) runs on every client
before it lists links, for each unlocked vault you can write to, and turns
the older shapes into items:

- each link on a host (own or from its groups and tags) becomes one item
  named "host · link", routed the host's way: its VPN network or direct
  first, then through the host itself over SSH; a link that went through SSH
  becomes one SSH route to `localhost`;
- a web-only host becomes items routed by its Web section, and the host
  goes away;
- a cluster's Grafana button that pointed at a host's link now points at
  the item;
- hosts in restricted groups and hosts hidden from you keep their links.

The new items get ids derived from host, scheme and port, so two devices
migrating the same vault write the same items instead of doubles. The sync
server refuses apps older than its own version (`min_client_version`
defaults to the server's version), so once the server runs the release with
items, older apps that don't know them can't sync the vault.

## Opening a link

The Hosts page has a **Web links** tab (Android: the Hosts screen's Web
links segment) listing the items under the open group, filtered by the
search box and tag filter, with their ways in. A click or tap opens the
link; the item's menu edits or deletes it, and "New web link" adds one.
The editor holds the name, URL, group, ways in (ordered, with an SSH
host's target), pins and notes.

A link opens in a tab: on desktop next to the terminal tabs, where it can
also be tiled; on Android as its own screen, listed under Connections while
open.

Only the link's own address and port stay in the tab. Following a link to
anywhere else (another site, documentation) opens it in the system browser,
which can't reach the lab's private addresses anyway. New windows and
downloads are not opened in the tab.

On Android the WebView's proxy is one setting for the whole app, so it
follows the tab on screen. A tab in the background that loads something
reaches another tab's proxy, which refuses it. When the last tab closes,
the proxy setting, cookies and site storage are cleared. The WebView needs
the proxy feature (Android System WebView from 2019 on).

## Certificate pins

The tab checks a site's certificate the way the device does. Many homelab
UIs (Proxmox, routers, NAS boxes) use a self-signed certificate or a private
CA, which the device refuses. A link can then pin the server's key: the tab
opens the site when the refused certificate's public key is one the link
lists (`sha256/<base64>` of the key, so a renewal with the same key keeps
working). Pins are per link, so only that link is affected.

A pin gets onto a link in two ways, never by opening the site first:

- **Read over SSH:** when a page's certificate is refused, the tab offers
  "Read certificate over SSH". Labterm reads the certificate through an SSH
  host whose host key it checked: the tab's SSH route if it took one, else
  the link's first SSH route. It shows names, issuer, validity and
  fingerprint; "Trust" pins its key on the link and reloads. A link with no
  SSH route takes pasted pins only.
- **Paste** (desktop): the link editor's "Trusted certificates" takes a PEM
  certificate, for example from `openssl s_client -connect host:port`.

On desktop this uses WebView2's certificate error event (Windows) and
WebKitGTK's TLS error signal (Linux); macOS refuses as before for now. On
Android it is the WebView's SSL error callback. Labterm Web keeps pins when
it edits a link but can't read or paste certificates.

## The proxy

The tab's web view uses a small HTTP proxy that Labterm runs for that tab:

- It listens on `127.0.0.1` on a random port while the tab is open.
- It serves one link: `CONNECT` and absolute-form `http://` requests to the
  link's own host name and port. Anything else gets 403.
  Origin-form requests (what a web page's `fetch` to the port sends) get
  400, so other browsers' pages can't use it.
- It dials the route that answered first (see Routes above).
- HTTPS stays end to end: the web view does TLS with the host and checks its
  certificate. Plain HTTP is sent one request per connection.
- Request heads are limited to 16 KiB and 15 s, connections to 64.
- Each connection is logged with host, port, path, bytes and time, never
  content.

On Android any app, and on a shared computer any local user, can reach
loopback ports. The scope keeps that to "this link's address while its
tab is open".

## Decisions

- Certificates are never trusted on first use. A bad certificate stops the
  page. A link can pin certificates (read over the host's verified SSH
  connection, or pasted), and a vault can hold a team CA.
- Cookies live in memory per vault and go when the vault locks or Labterm
  quits. "Remember login on this device" keeps a link's cookies encrypted on
  that device. Cookies never sync.
- Logins are never filled in by themselves. "Fill login" comes with the
  certificate work and only fills on verified HTTPS pages whose address
  matches exactly.
- Labterm Web has no browser tab: a browser page can't run the proxy, and a
  relay that joined the VPN would see plaintext. It lists and edits links,
  and opening one says to use Labterm on a computer or phone.
- On desktop the tab sits in the main window with the terminal tabs and
  tiles.
