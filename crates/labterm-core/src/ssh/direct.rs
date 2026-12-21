//! "Direct at home" for hosts set to use an overlay network whose
//! [`TransportDial::direct_first`] is on: when the host's address is a LAN
//! address that answers right away, connect straight to it and leave the
//! network off.
//!
//! The same private range exists on every hotel and office network, so an
//! address that answers proves nothing. The LAN path is only taken when the
//! machine there presents the host key Labterm already trusts for this host
//! (a handshake that never prompts and never authenticates); anything else,
//! an unknown key included, goes through the network as usual.
//!
//! [`TransportDial::direct_first`]: crate::transport::TransportDial::direct_first

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use russh::keys::PublicKeyOrCertificate;
use russh::keys::ssh_key::PublicKey;
use tokio::net::TcpStream;

use super::ConnectOptions;
use crate::error::CoreError;
use crate::hostkey::{HostKeyVerdict, KnownHosts};

/// TCP connect on the LAN: a host at home answers well within this, and
/// away from home the attempt must not hold up the network.
const LAN_TIMEOUT: Duration = Duration::from_millis(800);
/// The second, last try before going through the network. A cold ARP or
/// DNS cache, or an sshd that looks the client up in DNS before its banner
/// (`UseDNS`), can miss the first try on a host that is right there.
const LAN_RETRY_TIMEOUT: Duration = Duration::from_secs(2);
/// Name lookup, asked fresh on every check (split DNS answers differently
/// per network segment). Longer than the connect: the system resolver may
/// try each search suffix, and Windows also asks LLMNR before giving up.
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(1500);
/// The probe handshake.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// The probe handshake on the second try.
const PROBE_RETRY_TIMEOUT: Duration = Duration::from_secs(8);

/// Private, unique-local, link-local and loopback addresses: the ones a
/// home LAN uses and the internet doesn't route. Not the 100.64.0.0/10
/// range overlay networks hand out.
pub(crate) fn is_lan(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan(IpAddr::V4(v4));
            }
            let s = v6.segments()[0];
            (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// What a LAN check found for a host (see [`lan_check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanCheck {
    /// The name doesn't resolve to any LAN address here (or not at all).
    NotLan,
    /// LAN addresses, but none answered in time (TCP, or the probe
    /// handshake that would show the host key).
    NoAnswer,
    /// A LAN address answered, but not with the host key Labterm trusts
    /// for this host (another network's machine on the same range).
    Untrusted,
    /// This LAN address answered with the trusted host key.
    Trusted(SocketAddr),
}

/// What [`lan_check`] needs to know about the host.
#[derive(Clone)]
pub struct LanTarget {
    /// The host's configured name or address.
    pub host: String,
    /// Its SSH port.
    pub port: u16,
    /// Which resolved addresses to try.
    pub ip_version: super::IpVersion,
    /// The host's other addresses; their LAN ones are probed too.
    pub extra_addresses: Vec<String>,
    /// Where the trusted host key comes from.
    pub known_hosts: KnownHosts,
    /// Offer the hybrid post-quantum key exchange, as the connection would.
    pub post_quantum_kex: bool,
}

/// [`LanCheck`] plus the addresses the name resolved to, for telling the
/// user why a host isn't on this LAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanReport {
    /// What the check found.
    pub check: LanCheck,
    /// Every address the lookup returned here (after the IP version
    /// filter), LAN or not; empty when the name didn't resolve.
    pub resolved: Vec<IpAddr>,
}

/// Whether the host is on this LAN with its trusted host key: the same test
/// "direct at home" runs before connecting, without the connection. The
/// name lookup is bounded by 1.5 s, TCP connects by 800 ms, the handshake
/// by 3 s.
pub async fn lan_check(t: &LanTarget) -> LanCheck {
    lan_report(t).await.check
}

/// [`lan_check`], with what the name resolved to.
pub async fn lan_report(t: &LanTarget) -> LanReport {
    lan_report_within(t, LAN_TIMEOUT, PROBE_TIMEOUT).await
}

/// How long one try waits for TCP and for the probe handshake.
async fn lan_report_within(t: &LanTarget, tcp: Duration, handshake: Duration) -> LanReport {
    let resolved = resolve(&t.host, &t.extra_addresses, t.port, t.ip_version).await;
    let report = |check| LanReport {
        check,
        resolved: resolved.iter().map(|a| a.ip()).collect(),
    };
    let addrs = lan_only(&resolved);
    if addrs.is_empty() {
        return report(LanCheck::NotLan);
    }
    report(probe_addrs(addrs, t, tcp, handshake).await)
}

async fn probe_addrs(
    addrs: Vec<SocketAddr>,
    t: &LanTarget,
    tcp: Duration,
    handshake: Duration,
) -> LanCheck {
    // The addresses race with the usual stagger; the last one started still
    // gets the full LAN timeout.
    let stagger = crate::net::ATTEMPT_DELAY * u32::try_from(addrs.len() - 1).unwrap_or(u32::MAX);
    let Ok(Ok(probe)) =
        tokio::time::timeout(tcp + stagger, crate::net::dial_any(&addrs, |_| {})).await
    else {
        return LanCheck::NoAnswer;
    };
    match trusted_key_at(probe.stream, t, handshake).await {
        Some(true) => LanCheck::Trusted(probe.addr),
        Some(false) => LanCheck::Untrusted,
        // No key shown in time: a slow banner, not proof of another machine.
        None => LanCheck::NoAnswer,
    }
}

/// What `host` resolves to right now (after the IP version filter), and
/// which of those addresses are on this LAN. Touches nothing but the
/// resolver: the reachability badge pings the LAN ones instead of opening
/// an SSH connection every few seconds, which a brute-force guard such as
/// CrowdSec would count against this machine.
pub async fn lan_addresses(
    host: &str,
    extra_addresses: &[String],
    ip_version: super::IpVersion,
) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let resolved = resolve(host, extra_addresses, 0, ip_version).await;
    let lan = lan_only(&resolved).iter().map(|a| a.ip()).collect();
    (resolved.iter().map(|a| a.ip()).collect(), lan)
}

/// The host's addresses right now (main and extra), through the system
/// resolver: nothing is cached here, so a laptop that moved to another
/// segment gets that segment's answer.
async fn resolve(
    host: &str,
    extras: &[String],
    port: u16,
    ip: super::IpVersion,
) -> Vec<SocketAddr> {
    match tokio::time::timeout(
        LOOKUP_TIMEOUT,
        crate::net::candidates(host, extras, port, ip),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        _ => Vec::new(),
    }
}

/// The LAN addresses among `addrs`. A home network with IPv6 hands out
/// global addresses next to the private IPv4 one, so a name may resolve to
/// both; only the LAN ones are tried, and the trusted host key decides.
fn lan_only(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    addrs.iter().copied().filter(|a| is_lan(a.ip())).collect()
}

/// A direct TCP stream to the host when it is on this LAN and presents the
/// trusted host key; otherwise why the connection goes through the network.
///
/// A LAN address that doesn't answer, or doesn't show its key in time, gets
/// a second, longer try: going through the network instead is slower and
/// depends on the VPN, so one slow first answer must not decide it. A key
/// that answers but isn't the trusted one is final.
pub(crate) async fn try_lan(opts: &ConnectOptions) -> Result<TcpStream, &'static str> {
    let t = LanTarget {
        host: opts.target.host.clone(),
        port: opts.target.port,
        ip_version: opts.ip_version,
        extra_addresses: opts.extra_addresses.clone(),
        known_hosts: opts.known_hosts.clone(),
        post_quantum_kex: opts.post_quantum_kex,
    };
    let host = t.host.as_str();
    let mut check = lan_check(&t).await;
    if check == LanCheck::NoAnswer {
        tracing::info!(%host, "ssh: no answer on the host's LAN yet, trying once more");
        check = lan_report_within(&t, LAN_RETRY_TIMEOUT, PROBE_RETRY_TIMEOUT)
            .await
            .check;
    }
    match check {
        LanCheck::Trusted(addr) => {
            // It answered a moment ago; the same address gets the longer wait.
            match tokio::time::timeout(LAN_RETRY_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    tracing::info!(%host, %addr, "ssh: on the host's LAN, connecting directly");
                    Ok(s)
                }
                _ => {
                    tracing::info!(%host, %addr, "ssh: LAN address stopped answering");
                    Err("LAN address stopped answering")
                }
            }
        }
        LanCheck::Untrusted => {
            tracing::info!(%host, "ssh: LAN address answers, but not with the trusted host key");
            Err("host key on the LAN is not the trusted one")
        }
        LanCheck::NoAnswer => {
            tracing::info!(%host, "ssh: no answer on the host's LAN");
            Err("no answer on the LAN")
        }
        LanCheck::NotLan => {
            tracing::info!(%host, "ssh: not a LAN address here");
            Err("not on this LAN")
        }
    }
}

/// Run a key exchange on `stream` and report whether the server's key is
/// the one known hosts trusts for the target; `None` when it showed no key
/// within `wait`. Nothing is authenticated and nobody is asked.
async fn trusted_key_at(stream: TcpStream, t: &LanTarget, wait: Duration) -> Option<bool> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let probe = Probe {
        known_hosts: t.known_hosts.clone(),
        host: t.host.clone(),
        port: t.port,
        verdict: tx,
    };
    let pinned = t.known_hosts.pinned_types(&t.host, t.port);
    let config = super::probe_config(t.post_quantum_kex, &pinned);
    let handshake =
        tokio::time::timeout(wait, russh::client::connect_stream(config, stream, probe)).await;
    if let Ok(Ok(h)) = handshake {
        let _ = h.disconnect(russh::Disconnect::ByApplication, "", "").await;
    }
    rx.try_recv().ok()
}

struct Probe {
    known_hosts: KnownHosts,
    host: String,
    port: u16,
    verdict: tokio::sync::mpsc::Sender<bool>,
}

impl russh::client::Handler for Probe {
    type Error = CoreError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => PublicKey::from(cert.public_key().clone()),
        };
        let known = matches!(
            self.known_hosts.check(&self.host, self.port, &key),
            Ok(HostKeyVerdict::Known)
        );
        let _ = self.verdict.try_send(known);
        Ok(known)
    }
}

#[cfg(test)]
mod tests {
    use super::{is_lan, lan_only};

    #[test]
    fn mixed_answers_keep_the_lan_addresses() {
        let a = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let got = lan_only(&[
            a("[2001:db8::10]:22"),
            a("192.168.1.10:22"),
            a("192.0.2.10:22"),
        ]);
        assert_eq!(got, vec![a("192.168.1.10:22")]);
        assert!(lan_only(&[a("192.0.2.10:22")]).is_empty());
    }

    #[test]
    fn lan_ranges() {
        for a in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.10",
            "127.0.0.1",
        ] {
            assert!(is_lan(a.parse().unwrap()), "{a}");
        }
        for a in ["192.0.2.10", "100.64.0.1", "8.8.8.8", "2001:db8::1"] {
            assert!(!is_lan(a.parse().unwrap()), "{a}");
        }
    }
}
