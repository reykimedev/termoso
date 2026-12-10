//! TCP connects over every address a host has, IPv6 and IPv4 side by side.
//!
//! [`dial_any`] follows RFC 8305 ("Happy Eyeballs" v2): it starts with the
//! first address and, when that hasn't connected after [`ATTEMPT_DELAY`],
//! starts the next one while the first keeps trying. An address that fails
//! at once (refused, no route) starts the next one right away. The first
//! connect wins and the others are dropped. So an IPv6 address that silently
//! drops packets costs 250 ms, not the whole connect timeout.
//!
//! [`IpVersion::arrange`](crate::ssh::IpVersion::arrange) puts the addresses
//! in the order to try: families interleaved, the preferred one first.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// How long an attempt runs on its own before the next address starts
/// (RFC 8305's recommended Connection Attempt Delay).
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// What happened to one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It connected first.
    Connected,
    /// It failed with this error.
    Failed(String),
    /// Another address connected first, or the dial was given up.
    Abandoned,
}

/// One address [`dial_any`] tried, for logs and error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The address.
    pub addr: SocketAddr,
    /// When it started, after the dial began.
    pub started: Duration,
    /// How it ended.
    pub outcome: Outcome,
}

/// A connected stream and how it got there.
#[derive(Debug)]
pub struct Dialed<S = TcpStream> {
    /// The stream.
    pub stream: S,
    /// The address it connected to.
    pub addr: SocketAddr,
    /// Every address started, in order.
    pub attempts: Vec<Attempt>,
}

/// `2001:db8::7 timed out, 192.0.2.7 connected` — one line for a log.
pub fn describe(attempts: &[Attempt]) -> String {
    attempts
        .iter()
        .map(|a| match &a.outcome {
            Outcome::Connected => format!("{} connected", a.addr),
            Outcome::Failed(e) => format!("{}: {e}", a.addr),
            Outcome::Abandoned => format!("{} given up", a.addr),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// [`describe`] for logs: the address family and outcome of each attempt, no addresses
/// (logs never hold host addresses).
pub fn summary(attempts: &[Attempt]) -> String {
    attempts
        .iter()
        .map(|a| {
            let fam = if a.addr.is_ipv6() { "IPv6" } else { "IPv4" };
            match &a.outcome {
                Outcome::Connected => format!("{fam} connected"),
                Outcome::Failed(e) => format!("{fam}: {e}"),
                Outcome::Abandoned => format!("{fam} given up"),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Connect to the first of `addrs` that answers, in the order given, with
/// [`ATTEMPT_DELAY`] between starts. `on_start` hears each address as its
/// attempt starts (for a progress line). No overall deadline: wrap the call
/// in `tokio::time::timeout`, which also drops every attempt still running.
pub async fn dial_any(
    addrs: &[SocketAddr],
    on_start: impl FnMut(SocketAddr),
) -> io::Result<Dialed> {
    dial_with(addrs, ATTEMPT_DELAY, on_start, TcpStream::connect).await
}

/// [`dial_any`] with the delay and the connect function given, for tests.
pub(crate) async fn dial_with<S, F, Fut>(
    addrs: &[SocketAddr],
    delay: Duration,
    mut on_start: impl FnMut(SocketAddr),
    connect: F,
) -> io::Result<Dialed<S>>
where
    S: Send + 'static,
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<S>> + Send + 'static,
{
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no address to connect to",
        ));
    }
    let begun = Instant::now();
    let mut attempts: Vec<Attempt> = Vec::with_capacity(addrs.len());
    let mut running: JoinSet<(usize, io::Result<S>)> = JoinSet::new();
    let mut last_error: Option<io::Error> = None;
    let mut next = 0;
    // Start the attempt for `addrs[next]`; gives when the one after is due.
    macro_rules! start_next {
        () => {{
            let i = next;
            next += 1;
            let addr = addrs[i];
            on_start(addr);
            attempts.push(Attempt {
                addr,
                started: begun.elapsed(),
                outcome: Outcome::Abandoned,
            });
            let fut = connect(addr);
            running.spawn(async move { (i, fut.await) });
            tokio::time::Instant::now() + delay
        }};
    }
    let mut next_start = start_next!();
    loop {
        let more = next < addrs.len();
        tokio::select! {
            done = running.join_next() => {
                let Some(done) = done else {
                    // Nothing running: either start the next or give up.
                    if more {
                        next_start = start_next!();
                        continue;
                    }
                    break;
                };
                let (i, result) = match done {
                    Ok(r) => r,
                    Err(e) => {
                        last_error = Some(io::Error::other(e));
                        continue;
                    }
                };
                match result {
                    Ok(stream) => {
                        attempts[i].outcome = Outcome::Connected;
                        // Dropping the set aborts the attempts still running.
                        return Ok(Dialed { stream, addr: addrs[i], attempts });
                    }
                    Err(e) => {
                        attempts[i].outcome = Outcome::Failed(e.to_string());
                        last_error = Some(e);
                        if more {
                            next_start = start_next!();
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(next_start), if more => {
                next_start = start_next!();
            }
        }
    }
    let kind = last_error
        .as_ref()
        .map(io::Error::kind)
        .unwrap_or(io::ErrorKind::Other);
    Err(io::Error::new(kind, describe(&attempts)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A fake connect: `hang` never answers, `refuse` fails at once,
    /// anything else connects after its port in milliseconds.
    async fn fake(addr: SocketAddr) -> io::Result<SocketAddr> {
        match addr.ip().to_string().as_str() {
            "2001:db8::dead" => std::future::pending().await,
            "2001:db8::bad" | "192.0.2.66" => Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            )),
            _ => {
                tokio::time::sleep(Duration::from_millis(addr.port().into())).await;
                Ok(addr)
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_first_address_costs_one_delay() {
        let addrs = [a("[2001:db8::dead]:22"), a("192.0.2.7:10")];
        let t = tokio::time::Instant::now();
        let d = dial_with(&addrs, ATTEMPT_DELAY, |_| {}, fake)
            .await
            .unwrap();
        assert_eq!(d.addr, addrs[1]);
        assert_eq!(t.elapsed(), ATTEMPT_DELAY + Duration::from_millis(10));
        assert_eq!(d.attempts[0].outcome, Outcome::Abandoned);
        assert_eq!(d.attempts[1].outcome, Outcome::Connected);
    }

    #[tokio::test(start_paused = true)]
    async fn refused_address_starts_the_next_at_once() {
        let addrs = [a("[2001:db8::bad]:22"), a("192.0.2.7:10")];
        let t = tokio::time::Instant::now();
        let d = dial_with(&addrs, ATTEMPT_DELAY, |_| {}, fake)
            .await
            .unwrap();
        assert_eq!(d.addr, addrs[1]);
        assert_eq!(t.elapsed(), Duration::from_millis(10));
        assert!(matches!(d.attempts[0].outcome, Outcome::Failed(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn fast_first_address_starts_nothing_else() {
        let addrs = [a("[2001:db8::7]:20"), a("192.0.2.7:1")];
        let mut started = Vec::new();
        let d = dial_with(&addrs, ATTEMPT_DELAY, |x| started.push(x), fake)
            .await
            .unwrap();
        assert_eq!(d.addr, addrs[0]);
        assert_eq!(started, vec![addrs[0]]);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_address_still_wins_when_it_answers_first() {
        // The first answers at 300 ms, the second (started at 250 ms) would at 450 ms.
        let addrs = [a("[2001:db8::7]:300"), a("192.0.2.7:200")];
        let d = dial_with(&addrs, ATTEMPT_DELAY, |_| {}, fake)
            .await
            .unwrap();
        assert_eq!(d.addr, addrs[0]);
        assert_eq!(d.attempts.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn all_failing_lists_every_address() {
        let addrs = [a("[2001:db8::bad]:22"), a("192.0.2.66:22")];
        let e = dial_with(&addrs, ATTEMPT_DELAY, |_| {}, fake)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        let msg = e.to_string();
        assert!(
            msg.contains("[2001:db8::bad]:22: connection refused"),
            "{msg}"
        );
        assert!(msg.contains("192.0.2.66:22: connection refused"), "{msg}");
    }

    #[tokio::test]
    async fn no_address_is_an_error() {
        assert!(dial_any(&[], |_| {}).await.is_err());
    }

    #[tokio::test]
    async fn real_loopback_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let d = dial_any(&[addr], |_| {}).await.unwrap();
        assert_eq!(d.addr, addr);
        assert_eq!(describe(&d.attempts), format!("{addr} connected"));
        assert_eq!(summary(&d.attempts), "IPv4 connected");
    }
}
