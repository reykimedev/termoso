//! One line to the local syslog socket (journald listens there too).
//! Never fails the caller: a host without `/dev/log` just loses the line.

use std::os::unix::net::UnixDatagram;

/// `authpriv.info`.
const PRIORITY: u8 = 10 * 8 + 6;

/// Send `msg` tagged `tag`. Control characters become `?`.
pub fn log(tag: &str, msg: &str) {
    let clean: String = msg
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(4000)
        .collect();
    let line = format!("<{PRIORITY}>{tag}[{}]: {clean}", std::process::id());
    if let Ok(sock) = UnixDatagram::unbound() {
        let _ = sock.send_to(line.as_bytes(), "/dev/log");
    }
}
