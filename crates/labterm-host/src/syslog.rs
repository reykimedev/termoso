//! One line to the local syslog socket (journald listens there too).
//! Never fails the caller: a host without `/dev/log` just loses the line.

use std::os::unix::net::UnixDatagram;

/// `authpriv.info`.
const PRIORITY: u8 = 10 * 8 + 6;

/// Longest command text in one line; longer ones go out in parts.
const PART: usize = 3000;

/// Log `head` and a whole command, split over several lines when it is long
/// (a line is cut at 4000 characters): `<head> cmd[1/3]=…`.
pub fn log_command(tag: &str, head: &str, command: &str) {
    let chars: Vec<char> = command.chars().collect();
    let parts: Vec<String> = chars.chunks(PART).map(|c| c.iter().collect()).collect();
    if parts.len() <= 1 {
        log(tag, &format!("{head} cmd={command}"));
        return;
    }
    for (i, p) in parts.iter().enumerate() {
        log(tag, &format!("{head} cmd[{}/{}]={p}", i + 1, parts.len()));
    }
}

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
