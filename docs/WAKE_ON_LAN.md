# Wake-on-LAN

A host with a MAC address can be woken from Labterm. The settings sit under the MAC address in
the host editor (desktop, Labterm Web, Android) and sync with the host like its other fields.

| Setting | Default | What it does |
| --- | --- | --- |
| MAC address | none | The target's network card, `aa:bb:cc:dd:ee:ff`. Wake-on-LAN is off without it. |
| Broadcast address | `255.255.255.255` | Where the magic packet goes, for example `192.0.2.255` for a directed broadcast. |
| Port | 9 and 7 | The UDP port of the packet. |
| Send the packet from | this device | Another saved SSH host on the target's network that sends the packet. |
| Wake before connecting | off | Wake first, then keep retrying the connection for up to two minutes. |

## Sending from another host

A magic packet is a broadcast and does not cross routers or VPNs. When the target sits behind
one, pick a host on its network to send the packet from. Labterm connects to that host over SSH
(with its own credentials, host key check and VPN settings) and runs:

```sh
wakeonlan -i <broadcast> -p <port> <mac> || python3 -c '...'
```

The Python fallback sends the same packet with only the standard library, so the sending host
needs `wakeonlan` or `python3`. Only the validated MAC, broadcast address and port go into the
command.

Labterm Web cannot send UDP from the browser, so on the web the packet always goes through a
host: a host set to "this device" can't be woken from the web and says so.

## Waking before connecting

With "Wake before connecting" on, connecting sends the packet first and then retries every five
seconds while the connection fails the way a sleeping host fails (timeout, refused, no route),
for up to two minutes. Other errors, such as a wrong password or a changed host key, stop at once.

The host list menu (desktop and Labterm Web) has a Wake item for hosts with a MAC address. On
Android the Wake button is next to the MAC address in the host editor.
