//! One ICMP echo to an address on this machine's own network, without
//! privileges: a datagram ICMP socket on Linux, Android, macOS and iOS, and
//! `IcmpSendEcho` on Windows.
//!
//! Used where Labterm checks often whether a host is there (the LAN half of
//! the reachability badge). A ping never reaches the host's SSH server, so
//! a brute-force guard like CrowdSec has nothing to count.
//!
//! Its own crate because Windows needs `unsafe` FFI, which the core and
//! client crates forbid.

#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(windows), forbid(unsafe_code))]

use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Ping `ip` once; the round trip when it answers within `timeout`.
pub async fn ping(ip: IpAddr, timeout: Duration) -> io::Result<Duration> {
    tokio::task::spawn_blocking(move || ping_blocking(ip, timeout))
        .await
        .map_err(io::Error::other)?
}

/// Identifies our echoes among others the socket may see.
#[cfg(unix)]
const IDENT: u16 = 0x4c54;
const PAYLOAD: &[u8] = b"labterm";

#[cfg(unix)]
fn ping_blocking(ip: IpAddr, timeout: Duration) -> io::Result<Duration> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    let (domain, proto, request, reply) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8u8, 0u8),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128u8, 129u8),
    };
    // Linux allows this only for the groups in net.ipv4.ping_group_range;
    // the error then says so and the caller treats the host as unchecked.
    let sock = Socket::new(domain, Type::DGRAM, Some(proto))?;
    sock.connect(&SockAddr::from(std::net::SocketAddr::new(ip, 0)))?;
    // A datagram socket with std's safe recv into initialised bytes.
    let sock = std::net::UdpSocket::from(sock);
    let mut msg = vec![request, 0, 0, 0];
    msg.extend_from_slice(&IDENT.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(PAYLOAD);
    if ip.is_ipv4() {
        // macOS wants a correct checksum; Linux recomputes it.
        let sum = checksum(&msg);
        msg[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    let started = Instant::now();
    sock.send(&msg)?;
    let mut buf = [0u8; 1500];
    loop {
        let left = timeout
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "no answer to ping"))?;
        sock.set_read_timeout(Some(left))?;
        let n = match sock.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer to ping"));
            }
            Err(e) => return Err(e),
        };
        let data = &buf[..n];
        // macOS hands IPv4 replies over with their IP header.
        let icmp = if ip.is_ipv4() && data.first().is_some_and(|b| b >> 4 == 4) {
            let ihl = usize::from(data[0] & 0x0f) * 4;
            data.get(ihl..).unwrap_or(&[])
        } else {
            data
        };
        if icmp.first() == Some(&reply) {
            return Ok(started.elapsed());
        }
    }
}

#[cfg(unix)]
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]);
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(windows)]
fn ping_blocking(ip: IpAddr, timeout: Duration) -> io::Result<Duration> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
        IcmpCreateFile, IcmpSendEcho,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    let ms = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1);
    let mut reply = vec![0u8; 256 + PAYLOAD.len()];
    let started = Instant::now();
    // SAFETY: plain IP Helper calls; `reply` outlives them and is large
    // enough for one reply struct plus the echoed payload.
    let (handle, got) = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let h = IcmpCreateFile();
                if h == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                let n = IcmpSendEcho(
                    h,
                    u32::from_ne_bytes(v4.octets()),
                    PAYLOAD.as_ptr() as *const c_void,
                    PAYLOAD.len() as u16,
                    std::ptr::null(),
                    reply.as_mut_ptr() as *mut c_void,
                    reply.len() as u32,
                    ms,
                );
                let ok = n > 0
                    && std::ptr::read_unaligned(reply.as_ptr() as *const ICMP_ECHO_REPLY).Status
                        == 0;
                (h, ok)
            }
            IpAddr::V6(v6) => {
                let h = Icmp6CreateFile();
                if h == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                let mut src: SOCKADDR_IN6 = std::mem::zeroed();
                src.sin6_family = AF_INET6;
                let mut dst: SOCKADDR_IN6 = std::mem::zeroed();
                dst.sin6_family = AF_INET6;
                dst.sin6_addr.u.Byte = v6.octets();
                let n = Icmp6SendEcho2(
                    h,
                    std::ptr::null_mut(),
                    None,
                    std::ptr::null(),
                    &src,
                    &dst,
                    PAYLOAD.as_ptr() as *const c_void,
                    PAYLOAD.len() as u16,
                    std::ptr::null(),
                    reply.as_mut_ptr() as *mut c_void,
                    reply.len() as u32,
                    ms,
                );
                let ok = n > 0
                    && std::ptr::read_unaligned(reply.as_ptr() as *const ICMPV6_ECHO_REPLY_LH)
                        .Status
                        == 0;
                (h, ok)
            }
        }
    };
    // SAFETY: `handle` came from Icmp(6)CreateFile above.
    unsafe { IcmpCloseHandle(handle) };
    if got {
        Ok(started.elapsed())
    } else {
        Err(io::Error::new(io::ErrorKind::TimedOut, "no answer to ping"))
    }
}

#[cfg(not(any(unix, windows)))]
fn ping_blocking(_ip: IpAddr, _timeout: Duration) -> io::Result<Duration> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ping is not available here",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_an_echo_request() {
        // type 8, code 0, id 1, seq 1, no data.
        let msg = [8, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(checksum(&msg), 0xf7fd);
    }

    #[tokio::test]
    async fn loopback_answers_where_ping_sockets_are_allowed() {
        match ping("127.0.0.1".parse().unwrap(), Duration::from_secs(2)).await {
            Ok(_) => {}
            // CI containers often keep ping sockets for root's groups only.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(e) => panic!("{e}"),
        }
    }
}
