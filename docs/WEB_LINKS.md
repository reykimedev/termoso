# Web links and the browser tab

A host can list the web UIs that run on it (Proxmox on `https` 8006, a
router on `http` 80). Labterm opens them in a browser tab of its own that
goes the same way as the host's SSH connection: the LAN, the host's VPN
network ([VPN_NETWORKS.md](VPN_NETWORKS.md)) or an SSH tunnel. The embedded
VPN networks run inside Labterm only, so the system browser can't reach
those hosts.

Status: the tab works on desktop (Windows, Linux) and Android, with
certificate pins. The team CA, "Fill login" and "Remember login" come next,
then macOS and iOS.

## Web links as items (coming)

Web links are becoming vault items of their own (kind `web_link`), next to
hosts and clusters, so groups hold them and one link can be reached through
several hosts. The core is in place (`labterm_client::webitems`); the apps
switch over in the next step, and the sections below describe today's apps
until then.

An item is a URL (`http` or `https`, no login in it), a label, certificate
pins, a group, tags, icon, colour, notes and its place in the group's manual
order. It belongs to no host: hosts don't list links any more.

**Routes** say how the link is reached, tried in order until one answers
(5 seconds each); later connections of the same tab go straight to the
route that worked:

- **direct**: from this device (LAN or internet).
- **vpn**: through a VPN network of the vault.
- **ssh**: through an SSH host's connection, on to the link's address or to
  a `target` as that host resolves it (`localhost` for a UI that listens on
  the host's loopback).

No route means direct. A link lists at most 8 routes, each naming a VPN
network or host of its own vault.

**Restricted groups** can't hold web links yet, as for clusters.

**Moving a group** to another vault takes its links along: routes through
hosts that move too are relinked, routes whose host or network has no match
in the target vault are dropped.

**The one-time migration** (`webitems::migrate`) turns the older shapes into
items, once per vault, when the apps start showing them:

- each link on a host (own or from its groups and tags) becomes one item
  named "host · link", routed the host's way: its VPN network or direct
  first, then through the host itself over SSH; a link that went through SSH
  becomes one SSH route to `localhost`;
- a web-only host becomes items routed by its Web section, and the host
  goes away;
- hosts in restricted groups and hosts hidden from you keep their links.

The new items get ids derived from host, scheme and port, so two devices
migrating the same vault write the same items instead of doubles. The sync
server's minimum app version goes up with it, so older apps that don't know
the items can't sync the vault.

## Links

A link is a scheme (`https` or `http`), a port, an optional path and label,
and whether it goes through SSH (for UIs that listen on loopback only). It
never holds an address: it always points at its host.

Hosts, groups and tags each carry links. A host gets them merged per scheme
and port, lowest first: tags (lowest priority first, as for SSH settings),
then the group chain from the root, then the host. A nearer link with the
same scheme and port replaces a farther one, and a hidden link removes it.
So a tag `proxmox` can give every node its `https 8006` link, and one node
can hide it.

"Find web UIs" connects to common ports through the host's path, sends a
plain `HEAD /`, and offers what answers (`http`, or `https` when the port
answers with TLS). It never logs in.

## Web-only hosts and the Web section

A host can have a Web section next to (or instead of) SSH, Telnet, WebDAV
and S3. It says how the host's links are reached when that is not the SSH
way:

- **Through SSH host:** another SSH host in the same vault that can reach
  this address (a jump box in front of a router, say). The tab connects that
  host's SSH session and goes on from there to this host's address and the
  link's port.
- **VPN network:** for a web-only host, the VPN network to dial through,
  inherited from its group and tags like an SSH host's.

A host with only a Web section is a web-only host (a router, a NAS UI, a
switch): it shows a globe, and clicking or tapping it opens its first web
link. It has no terminal, and Connect all skips it. Groups, tags, colours and
sharing work as for any host. Labterm Web edits Web sections but, like all
web links there, opens them on the desktop or phone app.

When a host has both SSH and a Web section, the Web section decides how its
web links go: its VPN network, or the SSH host it names. SSH routing (proxy,
gateway, jump chain) is not used for web links then.

## Opening a link

The Hosts page has a **Hosts / Web links** switch. Web links lists the links
of every host under the open group (or tag), own and inherited, like
bookmarks: grouped by host group, filtered by the search box and tag filter,
with how each link is reached. A click opens it.

A host's menu (and on desktop the command palette) lists its links. A link
opens in a tab: on desktop next to the terminal tabs, where it can also be
tiled; on Android as its own screen, listed under Connections while open.
Links are edited on the host, group or tag ("Web links"), and each change is
saved at once.

Only the host's own links stay in the tab. Following a link to anywhere
else (another site, documentation) opens it in the system browser, which
can't reach the host's private addresses anyway. New windows and downloads
are not opened in the tab.

A link set to go through SSH connects the host's SSH session when the tab
opens, with the usual prompts. Links that don't need SSH never start one.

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
working). Pins are per link, so only that host and port are affected.

A pin gets onto a link in two ways, never by opening the site first:

- **Read over SSH:** when a page's certificate is refused, the tab offers
  "Read certificate over SSH". Labterm connects to the host's SSH (or the
  Web section's "through SSH host"), whose host key it checked, reads the
  certificate from there and shows it: names, issuer, validity and
  fingerprint. "Trust" pins its key on the host's link and reloads. A link
  the host inherits from a group or tag is copied onto the host with the
  pin, so other hosts are not affected.
- **Paste:** the link editor's "Trusted certificates" takes a PEM
  certificate, for example from `openssl s_client -connect host:port`.

On desktop this uses WebView2's certificate error event (Windows) and
WebKitGTK's TLS error signal (Linux); macOS refuses as before for now. On
Android it is the WebView's SSL error callback. Labterm Web keeps pins when
it edits a link but can't read or paste certificates.

## The proxy

The tab's web view uses a small HTTP proxy that Labterm runs for that tab:

- It listens on `127.0.0.1` on a random port while the tab is open.
- It serves one host: `CONNECT` and absolute-form `http://` requests to the
  host's own name on the ports of its links. Anything else gets 403.
  Origin-form requests (what a web page's `fetch` to the port sends) get
  400, so other browsers' pages can't use it.
- It dials the way the SSH connection would. With "connect directly on the
  host's LAN" it only takes the LAN when the LAN address answers with the
  host key Labterm trusts, so another network's `192.168.1.10` is never
  taken for the host.
- HTTPS stays end to end: the web view does TLS with the host and checks its
  certificate. Plain HTTP is sent one request per connection.
- Request heads are limited to 16 KiB and 15 s, connections to 64.
- Each connection is logged with host, port, path, bytes and time, never
  content.

On Android any app, and on a shared computer any local user, can reach
loopback ports. The scope keeps that to "this host's web ports while its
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
