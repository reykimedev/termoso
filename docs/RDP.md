# Remote desktop (RDP)

A host can have an RDP section next to (or instead of) SSH, Telnet, WebDAV,
S3 and Web. Labterm then opens the host's remote desktop in a tab of its own,
with a viewer built into the app: no system RDP client, and the same ways in
as the host's other connections.

Status (issue #286, step 1): screen, keyboard, mouse, text clipboard and
resize.

| Client | RDP section editor | Viewer |
| --- | --- | --- |
| Desktop (Windows, Linux, macOS) | yes | yes |
| Android | yes | not yet ("opens in Labterm on your computer for now") |
| iOS | yes | not yet |
| Labterm Web | yes | no: "Open remote desktops in Labterm on your computer" |

Labterm Web has no viewer on purpose: the browser can't reach the host the
way Labterm does, and the relay never sees plaintext, so a gateway that
decrypts RDP for the browser is out.

## The section

- **Port:** 3389 when empty.
- **Login:** a username, password and Windows domain set on this host, or a
  saved login from the keychain. The domain is stored on the login, so a
  domain login is set up once and reused. Without a stored password the tab
  asks for one each time (it is used for that connection only).
- **Security:** Automatic (the server picks), NLA, or TLS only. Labterm signs
  in with NTLM (no Kerberos yet). A TLS-only server shows its own login
  screen, so it may connect without a password.
- **Desktop size:** empty follows the tab (the desktop resizes with it where
  the server supports live resizing, and is scaled into the tab otherwise);
  a fixed width and height (200 to 8192 pixels) stay as set.
- **Way in:** the same dialer as web links ([WEB_LINKS.md](WEB_LINKS.md)):
  - the host's VPN network or the LAN, the way the host's SSH goes;
  - for a host without SSH, a VPN network picked in the section;
  - **Through SSH host:** another SSH host in the vault connects on to this
    host's address;
  - **Through this host's SSH:** the host's own SSH connection, to
    `localhost` on the RDP port (for xrdp listening on loopback).
  When the SSH section uses a jump host, proxy or gateway, pick one of the
  "through SSH" options: the RDP connection doesn't guess that path.

A host with only an RDP section is an RDP-only host: clicking it opens the
desktop. Hosts with other sections get "Open remote desktop" in their menu.

## Certificates

RDP servers mostly have self-signed certificates, so this is the one place
where Labterm allows trust on first use:

- On the first connection the tab shows the certificate (subject, issuer,
  validity, SHA-256 fingerprint) to compare with the server's. Trust stores
  its key as a pin (`sha256/<base64>` of the SPKI, the same format as web
  link pins) on the host's RDP section, so it syncs with the vault.
- From then on a certificate with another key stops the connection before
  any credential is sent. A renewal with the same key keeps working.
- Pins can also be added ahead of time by pasting the certificate in the
  section. Reading it over SSH and a team CA come later.

The password is only sent (inside TLS, through CredSSP) after the
certificate matched.

## Teams

- Permission `connect.rdp` (client-enforced, like `connect.ssh`): the
  built-in Admin, Member and Viewer roles get it; custom roles need it added.
- Team vaults may hold RDP hosts with shared logins, the same as SSH.
- Remote desktop sessions are never recorded.

## Not yet

`rdp://` quick connect, RDP defaults on groups and tags, personal overlays
for the RDP login, reading the certificate over SSH, team CA, Kerberos,
audio, drives, printers, multiple monitors, file clipboard, the viewer on
Android and iOS, and VNC.
