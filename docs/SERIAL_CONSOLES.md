# Serial consoles

A host can have a serial console next to SSH, Telnet and the rest: the
console port of a switch, router or firewall, or a board on the bench,
reached over a USB-serial cable plugged into the computer or phone.

Status: desktop and Android. iOS and Labterm Web have no serial access
(iPhones can't drive USB-serial cables, and the console's cable is plugged
into the device in front of you). On those clients a host keeps its console
untouched when it is edited.

## What syncs

The console is a `serial_config` item in the host's vault, so it syncs like
the rest of the host and can live in a team vault:

- line settings: baud rate, data bits, parity, stop bits, flow control and
  charset (default 115200 8N1, no flow control);
- the cable, by USB vendor id, product id and serial number (when the cable
  reports one), plus its name for display.

The device path (`COM3`, `/dev/ttyUSB0`, Android's USB device name) never
syncs: it differs per machine. A host's console saves `path` empty.

## Opening a console

"Serial console" in a host's Connect menu, or a plain click on a host whose
only section is the console. Labterm looks for the saved cable among the
ports of this device:

- exactly one port carries it: the console opens at once;
- none or several do (another cable, two cables of the same model without
  serial numbers), or no cable was saved ("Any port"): the Serial page (desktop)
  or adapter sheet (Android) opens with the host's line settings, and you pick
  the port.

Android only reveals a cable's serial number once the app may use the
device; until then cables of the same model are told apart by asking.

The tab is titled by the host. Connection history and, where it is turned on
(your own setting or the team's session logging), the session log record the
console under its host. "Connect all" never opens consoles.

A host whose only section is a console may have no network address; it needs
a label then.

## Send Break

Network gear enters ROMMON or password recovery on a break. "Send Break" (the
terminal's context menu and the command palette on desktop, the session menu
on Android) holds the line in break for 300 ms. On Telnet sessions it sends
`IAC BRK`, which console servers turn into a break on their port.

## Cables on Android

Android drives the cables itself over USB host mode, without extra drivers:
CDC-ACM, FTDI, Silicon Labs CP210x, WCH CH34x and Prolific PL2303 (HX, TA/TB
and PL2303G). PL2303 cables support no or RTS/CTS flow control.

## Permissions

Opening a console needs the `connect.serial` team permission, as quick serial
connections already do.
