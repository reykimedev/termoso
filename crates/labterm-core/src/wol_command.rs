//! Wake-on-LAN values and the command that sends the packet from another
//! machine over SSH. Plain std only: `labterm-core` uses it as `wol::command`
//! and Labterm Web's wasm module includes this same file, so desktop, mobile
//! and web check the values and build the command the same way.

use std::net::{IpAddr, Ipv4Addr};

/// Parse `aa:bb:cc:dd:ee:ff`, `aa-bb-…`, `aabb.ccdd.eeff` or `aabbccddeeff`.
pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("not a MAC address: {s}"));
    }
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    Ok(mac)
}

/// A broadcast address as typed in the host editor: an IP address, or
/// `None` for an empty field.
pub fn parse_broadcast(s: Option<&str>) -> Result<Option<IpAddr>, String> {
    match s.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(b) => b
            .parse()
            .map(Some)
            .map_err(|_| format!("not an IP address: {b}")),
    }
}

/// The shell command that sends the magic packet from another machine over
/// SSH: `wakeonlan` when it is installed, else Python's standard library.
/// Every value in it is checked first (hex MAC, IP address, port number),
/// so nothing from the vault reaches the shell unparsed.
pub fn remote_command(
    mac: &str,
    broadcast: Option<IpAddr>,
    port: Option<u16>,
) -> Result<String, String> {
    let mac = parse_mac(mac)?;
    let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    let colon = mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let target = broadcast.unwrap_or(IpAddr::V4(Ipv4Addr::BROADCAST));
    let port = port.unwrap_or(9);
    let family = if target.is_ipv6() {
        "AF_INET6"
    } else {
        "AF_INET"
    };
    Ok(format!(
        "if command -v wakeonlan >/dev/null 2>&1; then wakeonlan -i {target} -p {port} {colon}; \
else python3 -c \"import socket;s=socket.socket(socket.{family},socket.SOCK_DGRAM);\
s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1);\
s.sendto(bytes.fromhex('ff'*6+'{hex}'*16),('{target}',{port}));print('sent')\"; fi"
    ))
}
