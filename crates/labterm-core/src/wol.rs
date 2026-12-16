//! Wake-on-LAN: the magic packet (6 × 0xFF + 16 × MAC) sent over UDP to the
//! broadcast address, port 9, from every local interface. Works only on the
//! same L2 segment (or via a router that forwards directed broadcasts), which
//! is why the host record stores the MAC and the user is told what was sent.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::error::{CoreError, Result};

// Plain std, so Labterm Web's wasm module includes the same file (`#[path]`)
// and both build the exact same command.
#[path = "wol_command.rs"]
pub mod command;

/// Parse `aa:bb:cc:dd:ee:ff`, `aa-bb-…`, `aabb.ccdd.eeff` or `aabbccddeeff`.
pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    command::parse_mac(s).map_err(CoreError::Invalid)
}

/// The 102-byte magic packet for `mac`.
pub fn magic_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0xFF; 6];
    for _ in 0..16 {
        p.extend_from_slice(&mac);
    }
    p
}

/// Send the magic packet for `mac` to `broadcast` (default 255.255.255.255)
/// on ports 9 and 7. Returns how many datagrams went out.
pub async fn wake(mac: &str, broadcast: Option<IpAddr>) -> Result<usize> {
    wake_on(mac, broadcast, None).await
}

/// [`wake`] to one `port` instead of 9 and 7.
pub async fn wake_on(mac: &str, broadcast: Option<IpAddr>, port: Option<u16>) -> Result<usize> {
    let mac = parse_mac(mac)?;
    let packet = magic_packet(mac);
    let target = broadcast.unwrap_or(IpAddr::V4(Ipv4Addr::BROADCAST));
    let bind: SocketAddr = match target {
        IpAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        IpAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.set_broadcast(true)?;
    let mut sent = 0;
    let ports: &[u16] = match &port {
        Some(p) => std::slice::from_ref(p),
        None => &[9, 7],
    };
    for &port in ports {
        if sock
            .send_to(&packet, SocketAddr::new(target, port))
            .await
            .is_ok()
        {
            sent += 1;
        }
    }
    if sent == 0 {
        return Err(CoreError::Invalid("could not send the magic packet".into()));
    }
    Ok(sent)
}

/// A broadcast address as typed in the host editor: an IP address, or
/// `None` for an empty field.
pub fn parse_broadcast(s: Option<&str>) -> Result<Option<IpAddr>> {
    command::parse_broadcast(s).map_err(CoreError::Invalid)
}

/// The shell command that sends the magic packet from another machine over
/// SSH (see [`command::remote_command`]).
pub fn remote_command(mac: &str, broadcast: Option<IpAddr>, port: Option<u16>) -> Result<String> {
    command::remote_command(mac, broadcast, port).map_err(CoreError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formats() {
        let m = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff").unwrap(), m);
        assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF").unwrap(), m);
        assert_eq!(parse_mac("aabb.ccdd.eeff").unwrap(), m);
        assert!(parse_mac("aa:bb:cc").is_err());
        assert!(parse_mac("zz:bb:cc:dd:ee:ff").is_err());
        let p = magic_packet(m);
        assert_eq!(p.len(), 102);
        assert_eq!(&p[..6], &[0xFF; 6]);
        assert_eq!(&p[6..12], &m);
        assert_eq!(&p[96..], &m);
    }

    #[test]
    fn remote_command_holds_only_checked_values() {
        let cmd = remote_command(
            "AA-BB-CC-DD-EE-FF",
            Some("192.0.2.255".parse().unwrap()),
            Some(7),
        )
        .unwrap();
        assert!(cmd.contains("wakeonlan -i 192.0.2.255 -p 7 aa:bb:cc:dd:ee:ff"));
        assert!(cmd.contains("'aabbccddeeff'*16"));
        assert!(cmd.contains("('192.0.2.255',7)"));
        let dflt = remote_command("aabbccddeeff", None, None).unwrap();
        assert!(dflt.contains("-i 255.255.255.255 -p 9"));
        assert!(remote_command("aa:bb;rm -rf /", None, None).is_err());
    }

    #[test]
    fn broadcast_field() {
        assert_eq!(parse_broadcast(None).unwrap(), None);
        assert_eq!(parse_broadcast(Some("  ")).unwrap(), None);
        assert!(parse_broadcast(Some("192.0.2.255")).unwrap().is_some());
        assert!(parse_broadcast(Some("example.com")).is_err());
    }
}
