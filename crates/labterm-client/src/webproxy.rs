//! The proxy behind Labterm's browser tab: a small HTTP proxy on loopback
//! that a web view is pointed at, and that reaches one host's web ports
//! through the path the host's SSH connection takes (LAN, VPN network, SSH
//! tunnel). The embedded VPN networks run in this process only, so nothing
//! else on the device could reach those hosts.
//!
//! Deny by default:
//! - It listens on `127.0.0.1` on a random port, only while a web tab of the
//!   host is open ([`WebProxy`] stops when dropped).
//! - It serves one host: `CONNECT` and absolute-form `http://` requests to
//!   that host's name on the ports of its web links. Anything else gets 403,
//!   origin-form requests (`GET /`, what a web page's `fetch` to this port
//!   sends) get 400, so a page in another browser can't use it.
//! - Request heads are size- and time-limited, connections are capped.
//! - HTTPS stays end to end: the web view does TLS with the host and checks
//!   its certificate; the proxy only pipes ciphertext. Plain HTTP passes
//!   through it as on any network.
//! - Each connection is logged with host, port, path, bytes and duration,
//!   never content.
//!
//! On Android every app, and on a shared computer every local user, can
//! reach loopback ports. So every request must carry the proxy's own
//! random password (`Proxy-Authorization: Basic`, see [`ProxyAuth`]); the
//! app answers the 407 challenge of its own web view only. The scope keeps
//! the rest to "this host's web ports while its tab is open".

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use labterm_core::ssh::SshClient;
use labterm_core::transport::{BoxStream, TransportDial};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::{ClientError, Result};

/// Largest request head read before the target is known.
const MAX_HEAD: usize = 16 * 1024;
/// Time a client has to send its request head.
const HEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Time to reach the host.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Connections open at once through one proxy; a browser opens about six
/// per site.
const MAX_CONNECTIONS: usize = 64;

/// How a connection reaches the host: one dialer per allowed port, since a
/// link may go through SSH while the others don't.
#[derive(Clone)]
pub struct Target {
    host: String,
    ports: HashMap<u16, Arc<dyn TransportDial>>,
}

impl Target {
    /// A target for the host at `address` (its configured name or IP).
    pub fn new(address: &str) -> Self {
        Self {
            host: canonical_host(address),
            ports: HashMap::new(),
        }
    }

    /// Allow `port`, reached with `dial`.
    pub fn allow(mut self, port: u16, dial: Arc<dyn TransportDial>) -> Self {
        self.ports.insert(port, dial);
        self
    }

    /// The dialer for `host:port`, if the scope allows it.
    fn route(&self, host: &str, port: u16) -> Option<&Arc<dyn TransportDial>> {
        if canonical_host(host) != self.host {
            return None;
        }
        self.ports.get(&port)
    }
}

/// Lower case, no IPv6 brackets, no trailing dot: `PVE1.example.com.` and
/// `pve1.example.com` are the same host.
fn canonical_host(h: &str) -> String {
    h.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Dials the host straight from this device: its name, or a LAN address
/// that "direct at home" already proved is the host.
pub struct DirectDial {
    /// Dial this address instead of resolving the name.
    pub pin: Option<IpAddr>,
    /// Which families to try and in what order; every address the name
    /// resolves to races with the IPv6/IPv4 fallback.
    pub ip_version: labterm_core::ssh::IpVersion,
}

impl TransportDial for DirectDial {
    fn label(&self) -> String {
        if self.pin.is_some() { "LAN" } else { "direct" }.to_owned()
    }

    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>> {
        Box::pin(async move {
            let s = match self.pin {
                Some(ip) => TcpStream::connect(SocketAddr::new(ip, port)).await?,
                None => {
                    let name = canonical_host(host);
                    let resolved = tokio::net::lookup_host((name.as_str(), port)).await?;
                    let addrs = self.ip_version.arrange(resolved.collect());
                    if addrs.is_empty() {
                        return Err(labterm_core::error::CoreError::Invalid(format!(
                            "{host} has no {} address",
                            self.ip_version.label()
                        )));
                    }
                    labterm_core::net::dial_any(&addrs, |_| {}).await?.stream
                }
            };
            let _ = s.set_nodelay(true);
            Ok(Box::new(s) as BoxStream)
        })
    }
}

/// Dials through the host's SSH connection (`direct-tcpip` to `localhost`
/// on the host), for web UIs that listen on loopback only and hosts behind
/// jump hosts, proxies or gateways.
pub struct SshDial {
    client: Arc<SshClient>,
    /// Where the SSH host connects to: itself (`localhost`) for a host's own
    /// links, another machine's address for a bookmark reached through it.
    to: String,
    via: Option<String>,
}

impl SshDial {
    /// Tunnel through `client`, connected to the host, to the host itself.
    pub fn new(client: Arc<SshClient>) -> Self {
        Self {
            client,
            to: "localhost".to_owned(),
            via: None,
        }
    }

    /// Tunnel through `client` (connected to `via`) on to `address`, as the
    /// SSH host resolves it: a UI only that machine can reach.
    pub fn through(client: Arc<SshClient>, via: &str, address: &str) -> Self {
        Self {
            client,
            to: address
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            via: Some(via.to_owned()),
        }
    }
}

impl TransportDial for SshDial {
    fn label(&self) -> String {
        match &self.via {
            Some(v) => format!("SSH via {v}"),
            None => "SSH".to_owned(),
        }
    }

    fn dial<'a>(
        &'a self,
        _host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>> {
        Box::pin(async move {
            let s = self
                .client
                .direct_tcpip(&self.to, port, ("127.0.0.1", 0))
                .await?;
            Ok(Box::new(s) as BoxStream)
        })
    }
}

/// Time one route of a web link gets before the next one is tried.
pub const ROUTE_TIMEOUT: Duration = Duration::from_secs(5);

/// Tries a web link's routes in order (VPN, then through SSH host A, then
/// host B, ...) and sticks to the first that worked, so a page's many
/// connections don't each wait out the dead routes again. If the route
/// that worked fails later, the list is tried from the top once more.
pub struct FallbackDial {
    routes: Vec<Arc<dyn TransportDial>>,
    per_route: Duration,
    /// Index of the route that worked last; `usize::MAX` = none yet.
    last: std::sync::atomic::AtomicUsize,
}

impl FallbackDial {
    /// `routes` in the order the link lists them; at least one.
    pub fn new(routes: Vec<Arc<dyn TransportDial>>) -> Self {
        Self::with_timeout(routes, ROUTE_TIMEOUT)
    }

    pub fn with_timeout(routes: Vec<Arc<dyn TransportDial>>, per_route: Duration) -> Self {
        Self {
            routes,
            per_route,
            last: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }

    /// The route in use, for the address bar ("SSH via pve1").
    pub fn current(&self) -> Option<String> {
        let i = self.last.load(Ordering::Relaxed);
        self.routes.get(i).map(|r| r.label())
    }
}

impl TransportDial for FallbackDial {
    fn label(&self) -> String {
        self.current().unwrap_or_else(|| {
            self.routes
                .iter()
                .map(|r| r.label())
                .collect::<Vec<_>>()
                .join(", then ")
        })
    }

    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>> {
        Box::pin(async move {
            let sticky = self.last.load(Ordering::Relaxed);
            let order = self
                .routes
                .get(sticky)
                .map(|_| sticky)
                .into_iter()
                .chain((0..self.routes.len()).filter(|&i| i != sticky));
            let mut tried = Vec::new();
            for i in order {
                let r = &self.routes[i];
                match tokio::time::timeout(self.per_route, r.dial(host, port)).await {
                    Ok(Ok(s)) => {
                        self.last.store(i, Ordering::Relaxed);
                        return Ok(s);
                    }
                    Ok(Err(e)) => tried.push(format!("{}: {e}", r.label())),
                    Err(_) => tried.push(format!("{}: timed out", r.label())),
                }
            }
            if tried.is_empty() {
                tried.push("the link has no routes".to_owned());
            }
            Err(std::io::Error::other(format!("no route reached it ({})", tried.join("; "))).into())
        })
    }
}

/// Counters for the tab's status line.
#[derive(Debug, Default)]
pub struct Stats {
    /// Connections handled so far.
    pub connections: AtomicU64,
    /// Connections refused (out of scope, bad request, host unreachable).
    pub refused: AtomicU64,
    /// Bytes from the web view to the host.
    pub up: AtomicU64,
    /// Bytes from the host to the web view.
    pub down: AtomicU64,
}

/// [`Stats`] as a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsView {
    pub connections: u64,
    pub refused: u64,
    pub up: u64,
    pub down: u64,
}

/// The proxy's own credential: random per proxy, held only by this process
/// and handed to the web view when it asks (a 407 challenge). The realm is
/// random too, so the app can tell this proxy's challenge from a 401 that a
/// web page sends and never gives the password to a page.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    pub user: String,
    pub password: String,
    pub realm: String,
}

impl std::fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyAuth")
            .field("user", &self.user)
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

impl ProxyAuth {
    fn new() -> Self {
        use base64::Engine as _;
        let mut pw = [0u8; 32];
        labterm_crypto::random_bytes(&mut pw);
        let mut realm = [0u8; 12];
        labterm_crypto::random_bytes(&mut realm);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Self {
            user: "labterm".to_owned(),
            password: b64.encode(pw),
            realm: format!("Labterm web tab {}", b64.encode(realm)),
        }
    }

    /// The `Proxy-Authorization` value a client sends.
    fn header_value(&self) -> String {
        use base64::Engine as _;
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{}:{}", self.user, self.password));
        format!("Basic {token}")
    }

    /// Whether a challenge with `realm` from `host:port` is this proxy's.
    /// Apps answer only these, so a page's own 401 never gets the password.
    pub fn is_challenge(&self, host: &str, port: u16, realm: &str, addr: SocketAddr) -> bool {
        realm == self.realm
            && port == addr.port()
            && host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip == addr.ip())
    }
}

/// Byte compare that takes the same time wherever the first difference is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether the head carries the proxy's credential.
fn authorized(head: &[u8], expected: &str) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    text.split("\r\n")
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.trim().eq_ignore_ascii_case("proxy-authorization"))
        .any(|(_, v)| same(v.trim().as_bytes(), expected.as_bytes()))
}

/// A running proxy for one host. Dropping it stops the listener and closes
/// every connection through it.
pub struct WebProxy {
    addr: SocketAddr,
    auth: ProxyAuth,
    stats: Arc<Stats>,
    task: JoinHandle<()>,
}

impl WebProxy {
    /// Listen on a random loopback port for `target`.
    pub async fn start(target: Target) -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| ClientError::new("io", format!("web proxy: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| ClientError::new("io", format!("web proxy: {e}")))?;
        let stats = Arc::new(Stats::default());
        let auth = ProxyAuth::new();
        let gate = Arc::new(Gate {
            target,
            expected: auth.header_value(),
            challenge: format!("Basic realm=\"{}\"", auth.realm),
        });
        let task = tokio::spawn(serve(listener, gate, stats.clone()));
        tracing::info!(target: "labterm::webproxy", %addr, "web proxy: listening");
        Ok(Self {
            addr,
            auth,
            stats,
            task,
        })
    }

    /// The credential the web view must send; give it only to this
    /// proxy's own challenge ([`ProxyAuth::is_challenge`]).
    pub fn auth(&self) -> &ProxyAuth {
        &self.auth
    }

    /// Where the web view's proxy setting points (`127.0.0.1:<port>`).
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The proxy as a URL for web view settings (`http://127.0.0.1:<port>`).
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Counters so far.
    pub fn stats(&self) -> StatsView {
        StatsView {
            connections: self.stats.connections.load(Ordering::Relaxed),
            refused: self.stats.refused.load(Ordering::Relaxed),
            up: self.stats.up.load(Ordering::Relaxed),
            down: self.stats.down.load(Ordering::Relaxed),
        }
    }

    /// Stop now (same as dropping it).
    pub fn stop(self) {}
}

impl Drop for WebProxy {
    fn drop(&mut self) {
        // The accept loop owns the connection tasks; aborting it drops its
        // JoinSet, which aborts them.
        self.task.abort();
        tracing::info!(target: "labterm::webproxy", addr = %self.addr, "web proxy: stopped");
    }
}

/// What each connection is checked against.
struct Gate {
    target: Target,
    /// The full `Proxy-Authorization` value.
    expected: String,
    /// The `Proxy-Authenticate` value of a 407.
    challenge: String,
}

async fn serve(listener: TcpListener, gate: Arc<Gate>, stats: Arc<Stats>) {
    let mut conns = JoinSet::new();
    loop {
        while conns.try_join_next().is_some() {}
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        if conns.len() >= MAX_CONNECTIONS {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "labterm::webproxy", %peer, "web proxy: too many connections");
            continue;
        }
        let _ = sock.set_nodelay(true);
        conns.spawn(handle(sock, gate.clone(), stats.clone()));
    }
}

/// A parsed request head.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// `CONNECT host:port`: a tunnel, HTTPS or WebSocket over TLS.
    Connect { host: String, port: u16 },
    /// An absolute-form `http://` request, rewritten for the host.
    Http {
        host: String,
        port: u16,
        head: Vec<u8>,
    },
}

/// Why a request is refused, as an HTTP status.
#[derive(Debug, PartialEq, Eq)]
struct Refusal(u16, &'static str);

fn parse_authority(a: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        (h, p)
    } else {
        a.rsplit_once(':')?
    };
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), port))
}

/// Read the request line and headers. `head` is everything up to and
/// including the blank line.
fn parse_head(head: &[u8]) -> std::result::Result<Request, Refusal> {
    let text = std::str::from_utf8(head).map_err(|_| Refusal(400, "Bad Request"))?;
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default();
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal(400, "Bad Request"));
    };
    if !version.starts_with("HTTP/1.") || method.is_empty() {
        return Err(Refusal(400, "Bad Request"));
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(target).ok_or(Refusal(400, "Bad Request"))?;
        return Ok(Request::Connect { host, port });
    }
    // Only a proxy client sends the absolute form; a web page's `fetch` to
    // this port sends `GET /path` and ends here.
    if !target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        return Err(Refusal(400, "Bad Request"));
    }
    let url = url::Url::parse(target).map_err(|_| Refusal(400, "Bad Request"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refusal(400, "Bad Request"));
    }
    let host = match url.host() {
        Some(url::Host::Ipv6(a)) => a.to_string(),
        Some(h) => h.to_string(),
        None => return Err(Refusal(400, "Bad Request")),
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let mut path = url.path().to_owned();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }

    let headers: Vec<&str> = lines.take_while(|l| !l.is_empty()).collect();
    let upgrade = headers.iter().any(|h| header_is(h, "upgrade"));
    let mut out = format!("{method} {path} {version}\r\n");
    for h in headers {
        // Hop-by-hop headers meant for the proxy never reach the host.
        if header_is(h, "proxy-connection") || header_is(h, "proxy-authorization") {
            continue;
        }
        // One request per connection: without parsing bodies the proxy
        // can't tell where the next request starts, and the next one may
        // be for another port. A WebSocket upgrade keeps its header.
        if !upgrade && (header_is(h, "connection") || header_is(h, "keep-alive")) {
            continue;
        }
        out.push_str(h);
        out.push_str("\r\n");
    }
    if !upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    Ok(Request::Http {
        host,
        port,
        head: out.into_bytes(),
    })
}

fn header_is(line: &str, name: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(name))
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn refuse(sock: &mut TcpStream, r: &Refusal, detail: &str) {
    refuse_with(sock, r, detail, "").await;
}

async fn refuse_with(sock: &mut TcpStream, r: &Refusal, detail: &str, extra: &str) {
    let body = if detail.is_empty() { r.1 } else { detail };
    let msg = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{}",
        r.0,
        r.1,
        body.len(),
        body
    );
    let _ = sock.write_all(msg.as_bytes()).await;
    let _ = sock.shutdown().await;
}

async fn handle(mut sock: TcpStream, gate: Arc<Gate>, stats: Arc<Stats>) {
    let target = &gate.target;
    stats.connections.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();

    let mut buf = Vec::with_capacity(2048);
    let head_end = tokio::time::timeout(HEAD_TIMEOUT, async {
        let mut chunk = [0u8; 2048];
        loop {
            if let Some(end) = find_head_end(&buf) {
                return Some(end);
            }
            if buf.len() >= MAX_HEAD {
                return None;
            }
            match sock.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await
    .ok()
    .flatten();
    let Some(head_end) = head_end else {
        stats.refused.fetch_add(1, Ordering::Relaxed);
        refuse(&mut sock, &Refusal(400, "Bad Request"), "").await;
        return;
    };
    let rest = buf.split_off(head_end);

    let req = match parse_head(&buf) {
        Ok(r) => r,
        Err(r) => {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "labterm::webproxy", status = r.0, "web proxy: bad request");
            refuse(&mut sock, &r, "").await;
            return;
        }
    };
    // Before the scope check, so a stranger can't even learn which ports
    // are open.
    if !authorized(&buf, &gate.expected) {
        stats.refused.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(target: "labterm::webproxy", "web proxy: no or wrong proxy credential");
        refuse_with(
            &mut sock,
            &Refusal(407, "Proxy Authentication Required"),
            "",
            &format!("Proxy-Authenticate: {}\r\n", gate.challenge),
        )
        .await;
        return;
    }
    let (host, port) = match &req {
        Request::Connect { host, port } | Request::Http { host, port, .. } => (host.clone(), *port),
    };
    let Some(dial) = target.route(&host, port) else {
        stats.refused.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(target: "labterm::webproxy", %host, port, "web proxy: outside this host's web links");
        refuse(
            &mut sock,
            &Refusal(403, "Forbidden"),
            "Labterm: this tab only opens the web links of its host.",
        )
        .await;
        return;
    };
    let via = dial.label();

    let upstream = tokio::time::timeout(DIAL_TIMEOUT, dial.dial(&target.host, port)).await;
    let mut upstream = match upstream {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "labterm::webproxy", %host, port, %via, error = %e, "web proxy: host unreachable");
            refuse(
                &mut sock,
                &Refusal(502, "Bad Gateway"),
                &format!("Labterm: can't reach {host}:{port} ({via}): {e}"),
            )
            .await;
            return;
        }
        Err(_) => {
            stats.refused.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(target: "labterm::webproxy", %host, port, %via, "web proxy: host timed out");
            refuse(
                &mut sock,
                &Refusal(504, "Gateway Timeout"),
                &format!("Labterm: {host}:{port} didn't answer ({via})."),
            )
            .await;
            return;
        }
    };

    let opened = match &req {
        Request::Connect { .. } => sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_ok(),
        Request::Http { head, .. } => upstream.write_all(head).await.is_ok(),
    };
    // Bytes the client sent after the head: the TLS hello or a body.
    let opened = opened && (rest.is_empty() || upstream.write_all(&rest).await.is_ok());
    if !opened {
        return;
    }
    let (up, down) = tokio::io::copy_bidirectional(&mut sock, &mut upstream)
        .await
        .unwrap_or((0, 0));
    let up = up + rest.len() as u64;
    stats.up.fetch_add(up, Ordering::Relaxed);
    stats.down.fetch_add(down, Ordering::Relaxed);
    tracing::info!(
        target: "labterm::webproxy",
        %host,
        port,
        %via,
        tunnel = matches!(req, Request::Connect { .. }),
        up,
        down,
        ms = started.elapsed().as_millis() as u64,
        "web proxy: connection closed"
    );
}

/// A web UI "Find web UIs" found on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    pub port: u16,
    /// `https` or `http`, from how the port answered.
    pub scheme: String,
    /// Suggested label (`Proxmox VE`), empty when the port is generic.
    pub label: String,
}

/// Time to connect to a port while looking for web UIs.
const FIND_DIAL_TIMEOUT: Duration = Duration::from_secs(4);
/// Time for a port to answer the probe.
const FIND_READ_TIMEOUT: Duration = Duration::from_secs(3);
/// Ports probed at once.
const FIND_PARALLEL: usize = 4;

/// What answered on a port, from the first bytes it sent back to a plain
/// `HEAD /`. `None` = not a web server (or nothing answered).
fn classify(reply: &[u8], hint: &str) -> Option<&'static str> {
    use labterm_proto::entities::{WEB_LINK_HTTP, WEB_LINK_HTTPS};
    if reply.starts_with(b"HTTP/") {
        // nginx and others answer plain HTTP on a TLS port with a 400 that
        // says so.
        let text = String::from_utf8_lossy(reply).to_ascii_lowercase();
        if (text.starts_with("http/1.1 400") || text.starts_with("http/1.0 400"))
            && (text.contains("https") || text.contains("ssl") || text.contains("tls"))
        {
            return Some(WEB_LINK_HTTPS);
        }
        return Some(WEB_LINK_HTTP);
    }
    // A TLS alert or handshake record: the port speaks TLS.
    if matches!(reply.first(), Some(0x15 | 0x16)) && reply.get(1) == Some(&0x03) {
        return Some(WEB_LINK_HTTPS);
    }
    // Some TLS servers just close on plain bytes; trust the usual scheme of
    // the port only then.
    if reply.is_empty() && hint == WEB_LINK_HTTPS {
        return Some(WEB_LINK_HTTPS);
    }
    None
}

async fn probe(
    dial: Arc<dyn TransportDial>,
    host: String,
    port: u16,
    hint: &str,
) -> Option<&'static str> {
    let mut s = tokio::time::timeout(FIND_DIAL_TIMEOUT, dial.dial(&host, port))
        .await
        .ok()?
        .ok()?;
    let req = format!(
        "HEAD / HTTP/1.0\r\nHost: {}\r\n\r\n",
        crate::weblinks::url_host(&host)
    );
    s.write_all(req.as_bytes()).await.ok()?;
    let mut buf = vec![0u8; 512];
    let mut got = 0;
    let _ = tokio::time::timeout(FIND_READ_TIMEOUT, async {
        while got < buf.len() {
            match s.read(&mut buf[got..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    got += n;
                    if buf[..got].starts_with(b"HTTP/") && got >= 16 {
                        break;
                    }
                }
            }
        }
    })
    .await;
    classify(&buf[..got], hint)
}

/// Look for web UIs on `host` among `ports` (`weblinks::COMMON_PORTS`
/// when the user just presses "Find web UIs"), dialling through `dial`.
/// Only connects and sends `HEAD /`; never logs in.
pub async fn find(
    dial: Arc<dyn TransportDial>,
    host: &str,
    ports: &[(u16, &str, &str)],
) -> Vec<Found> {
    let slots = Arc::new(tokio::sync::Semaphore::new(FIND_PARALLEL));
    let mut set = JoinSet::new();
    for (i, (port, hint, label)) in ports.iter().enumerate() {
        let (dial, host, slots) = (dial.clone(), host.to_owned(), slots.clone());
        let (port, hint, label) = (*port, hint.to_string(), label.to_string());
        set.spawn(async move {
            let _slot = slots.acquire_owned().await.ok()?;
            let scheme = probe(dial, host, port, &hint).await?;
            Some((
                i,
                Found {
                    port,
                    scheme: scheme.to_owned(),
                    label,
                },
            ))
        });
    }
    let mut found: Vec<(usize, Found)> = set.join_all().await.into_iter().flatten().collect();
    found.sort_by_key(|(i, _)| *i);
    found.into_iter().map(|(_, f)| f).collect()
}

#[cfg(feature = "vpn")]
mod route {
    use std::sync::Arc;

    use labterm_core::hostkey::KnownHosts;
    use labterm_core::ssh::{IpVersion, LanCheck, LanTarget, lan_check};
    use labterm_core::store::Store;
    use labterm_core::transport::TransportDial;
    use uuid::Uuid;

    use super::DirectDial;
    use crate::error::{ClientError, Result};

    /// How the host's web links are reached when they don't go through SSH:
    /// the same way its SSH connection goes. Decided once per tab, like a
    /// connection: "direct at home" checks the LAN with the trusted host
    /// key first, so a web page on a hotel network's `192.168.1.10` is
    /// never taken for the host.
    pub async fn host_dialer(store: &Arc<Store>, host_id: Uuid) -> Result<Arc<dyn TransportDial>> {
        let mut r = store.resolve_host(host_id)?;
        // A Web section decides on its own: its VPN network, else the one
        // the host inherits; SSH routing (gateway, proxy, jump hosts) is
        // the SSH section's and doesn't apply.
        let web = r.host.data.web.clone();
        if web.as_ref().is_some_and(|w| w.via_host_id.is_some()) {
            return Err(ClientError::invalid(
                "this host's web links go through an SSH host",
            ));
        }
        if let Some(tid) = web.as_ref().and_then(|w| w.transport_id) {
            r.transport = Some(store.require::<labterm_core::model::Transport>(tid)?);
        }
        if web.is_none() && (r.ssh.gateway_id.is_some() || r.proxy.is_some() || !r.chain.is_empty())
        {
            return Err(ClientError::invalid(
                "this host is reached through a gateway, proxy or jump host: set its web links to go through SSH",
            ));
        }
        route_dialer(store, &r).await
    }

    /// How a host's RDP section reaches it when it doesn't go through SSH:
    /// its own VPN network, else the one the host inherits, LAN direct when
    /// "direct at home" proves the address, else straight.
    pub async fn rdp_dialer(store: &Arc<Store>, host_id: Uuid) -> Result<Arc<dyn TransportDial>> {
        let mut r = store.resolve_host(host_id)?;
        let rdp = r
            .host
            .data
            .rdp
            .clone()
            .ok_or_else(|| ClientError::invalid("this host has no RDP section"))?;
        if rdp.via_ssh || rdp.via_host_id.is_some() {
            return Err(ClientError::invalid("this host's RDP goes through SSH"));
        }
        if let Some(tid) = rdp.transport_id {
            r.transport = Some(store.require::<labterm_core::model::Transport>(tid)?);
        } else if r.host.data.ssh_config_id.is_some()
            && (r.ssh.gateway_id.is_some() || r.proxy.is_some() || !r.chain.is_empty())
        {
            return Err(ClientError::invalid(
                "this host is reached through a gateway, proxy or jump host: set its RDP section to go through SSH",
            ));
        }
        route_dialer(store, &r).await
    }

    async fn route_dialer(
        store: &Arc<Store>,
        r: &labterm_core::model::ResolvedHost,
    ) -> Result<Arc<dyn TransportDial>> {
        let Some(transport) = r.transport.as_ref() else {
            return Ok(Arc::new(DirectDial {
                pin: None,
                ip_version: IpVersion::parse(&r.host.data.ip_version),
            }));
        };
        let dial = crate::vpn::dialer(store, Some(r))
            .ok_or_else(|| ClientError::invalid("this host's VPN network isn't available here"))?;
        if transport.data.direct_first {
            let t = LanTarget {
                host: r.host.data.address.clone(),
                port: r.port(),
                ip_version: IpVersion::parse(&r.host.data.ip_version),
                extra_addresses: r.host.data.extra_addresses.clone(),
                known_hosts: KnownHosts::new(store.clone(), store.local_vault()?.id),
                post_quantum_kex: false,
            };
            if let LanCheck::Trusted(addr) = lan_check(&t).await {
                return Ok(Arc::new(DirectDial {
                    pin: Some(addr.ip()),
                    ip_version: IpVersion::Auto,
                }));
            }
        }
        Ok(Arc::new(WithFamily {
            inner: dial,
            ip_version: IpVersion::parse(&r.host.data.ip_version),
        }))
    }

    /// A VPN network's dialer with the host's IP version setting applied
    /// to every dial (the network resolves names itself).
    struct WithFamily {
        inner: Arc<dyn TransportDial>,
        ip_version: IpVersion,
    }

    impl TransportDial for WithFamily {
        fn label(&self) -> String {
            self.inner.label()
        }

        fn direct_first(&self) -> bool {
            self.inner.direct_first()
        }

        fn dial<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = labterm_core::error::Result<labterm_core::transport::BoxStream>,
                    > + Send
                    + 'a,
            >,
        > {
            self.inner.dial_family(host, port, self.ip_version)
        }
    }
}

#[cfg(feature = "vpn")]
pub use route::{host_dialer, rdp_dialer};

/// The SSH host a host's web links go through (its Web section's "through
/// SSH host"), with its label for the address bar. The caller connects it
/// and dials with [`SshDial::through`].
pub fn web_via(
    store: &labterm_core::store::Store,
    host_id: uuid::Uuid,
) -> crate::error::Result<Option<(uuid::Uuid, String)>> {
    let h = store.require::<labterm_core::model::Host>(host_id)?;
    let Some(via) = h.data.web.and_then(|w| w.via_host_id) else {
        return Ok(None);
    };
    let v = store.require::<labterm_core::model::Host>(via)?;
    let label = if v.data.label.is_empty() {
        v.data.address
    } else {
        v.data.label
    };
    Ok(Some((via, label)))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn http_server(reply: &'static [u8]) -> (u16, tokio::sync::mpsc::Receiver<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while find_head_end(&buf).is_none() {
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = tx.send(buf).await;
                    let _ = s.write_all(reply).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, rx)
    }

    /// Send `req` with the proxy's credential added after the request line.
    async fn ask(p: &WebProxy, req: &str) -> String {
        let (line, rest) = req.split_once("\r\n").unwrap();
        let req = format!(
            "{line}\r\nProxy-Authorization: {}\r\n{rest}",
            p.auth().header_value()
        );
        ask_raw(p.addr(), &req).await
    }

    async fn ask_raw(proxy: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).into_owned()
    }

    fn direct() -> Arc<dyn TransportDial> {
        Arc::new(DirectDial {
            pin: None,
            ip_version: Default::default(),
        })
    }

    /// A route that never answers.
    struct Hang;
    impl TransportDial for Hang {
        fn label(&self) -> String {
            "hang".into()
        }
        fn dial<'a>(
            &'a self,
            _: &'a str,
            _: u16,
        ) -> Pin<Box<dyn Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>>
        {
            Box::pin(std::future::pending())
        }
    }

    /// A route that fails at once and counts its tries.
    struct Refuse(AtomicU64);
    impl TransportDial for Refuse {
        fn label(&self) -> String {
            "refuse".into()
        }
        fn dial<'a>(
            &'a self,
            _: &'a str,
            _: u16,
        ) -> Pin<Box<dyn Future<Output = labterm_core::error::Result<BoxStream>> + Send + 'a>>
        {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Err(std::io::Error::other("refused").into()) })
        }
    }

    #[tokio::test]
    async fn fallback_tries_routes_in_order_and_sticks() {
        let (port, _rx) = http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let refuse = Arc::new(Refuse(AtomicU64::new(0)));
        let f = FallbackDial::with_timeout(
            vec![Arc::new(Hang), refuse.clone(), direct()],
            Duration::from_millis(100),
        );
        assert_eq!(f.label(), "hang, then refuse, then direct");
        f.dial("127.0.0.1", port).await.unwrap();
        assert_eq!(f.current().as_deref(), Some("direct"));
        assert_eq!(refuse.0.load(Ordering::Relaxed), 1);
        // The second connection goes straight to the route that worked.
        f.dial("127.0.0.1", port).await.unwrap();
        assert_eq!(refuse.0.load(Ordering::Relaxed), 1);

        let none = FallbackDial::with_timeout(vec![Arc::new(Hang)], Duration::from_millis(50));
        let e = none
            .dial("127.0.0.1", port)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("hang: timed out"), "{e}");
    }

    #[tokio::test]
    async fn http_request_is_rewritten_for_the_host() {
        let (port, mut seen) = http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let p = WebProxy::start(Target::new("127.0.0.1").allow(port, direct()))
            .await
            .unwrap();
        let got = ask(&p,
            &format!(
                "GET http://127.0.0.1:{port}/a?b=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic eDp5\r\nConnection: keep-alive\r\n\r\n"
            ),
        )
        .await;
        assert!(got.ends_with("ok"), "{got}");
        let head = String::from_utf8(seen.recv().await.unwrap()).unwrap();
        assert!(head.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Connection: close\r\n"));
        assert!(!head.to_ascii_lowercase().contains("proxy-"));
        assert!(!head.contains("keep-alive"));
        assert_eq!(p.stats().connections, 1);
    }

    #[tokio::test]
    async fn connect_tunnels_bytes() {
        let (port, mut seen) = http_server(b"pong").await;
        let p = WebProxy::start(Target::new("127.0.0.1").allow(port, direct()))
            .await
            .unwrap();
        let got = ask(
            &p,
            &format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\nping\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(got, "HTTP/1.1 200 Connection Established\r\n\r\npong");
        assert_eq!(seen.recv().await.unwrap(), b"ping\r\n\r\n");
    }

    #[tokio::test]
    async fn refuses_outside_the_scope() {
        let (port, _seen) = http_server(b"HTTP/1.1 200 OK\r\n\r\n").await;
        let p = WebProxy::start(Target::new("127.0.0.1").allow(port, direct()))
            .await
            .unwrap();
        // Another port of the same host.
        let other = if port == 65535 { 1 } else { port + 1 };
        let got = ask(&p, &format!("CONNECT 127.0.0.1:{other} HTTP/1.1\r\n\r\n")).await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        // Another host on the allowed port.
        let got = ask(&p, &format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n")).await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        let got = ask(
            &p,
            &format!("GET http://192.0.2.10:{port}/ HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 403"), "{got}");
        // What a web page's fetch to the proxy port sends.
        let got = ask(&p, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
        // Credentials in the URL.
        let got = ask(
            &p,
            &format!("GET http://u:p@127.0.0.1:{port}/ HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
        assert_eq!(p.stats().refused, 5);
    }

    #[tokio::test]
    async fn oversized_head_is_refused() {
        let (port, _seen) = http_server(b"").await;
        let p = WebProxy::start(Target::new("127.0.0.1").allow(port, direct()))
            .await
            .unwrap();
        let big = format!(
            "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEAD)
        );
        let got = ask(&p, &big).await;
        assert!(got.starts_with("HTTP/1.1 400"), "{got}");
    }

    #[tokio::test]
    async fn needs_its_credential() {
        let (port, _seen) = http_server(b"HTTP/1.1 200 OK\r\n\r\n").await;
        let p = WebProxy::start(Target::new("127.0.0.1").allow(port, direct()))
            .await
            .unwrap();
        let realm = &p.auth().realm;
        // Another app on the device, without the password: nothing, not
        // even whether the port is in scope.
        for req in [
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),
            format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n"),
            "CONNECT 192.0.2.10:443 HTTP/1.1\r\n\r\n".to_owned(),
            format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: Basic bGFidGVybTp3cm9uZw==\r\n\r\n"
            ),
        ] {
            let got = ask_raw(p.addr(), &req).await;
            assert!(got.starts_with("HTTP/1.1 407"), "{got}");
            assert!(
                got.contains(&format!("Proxy-Authenticate: Basic realm=\"{realm}\"\r\n")),
                "{got}"
            );
        }
        assert_eq!(p.stats().refused, 4);
        // With it, the same request goes through.
        let got = ask(&p, &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n")).await;
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
        // Each proxy has its own.
        let other = WebProxy::start(Target::new("127.0.0.1")).await.unwrap();
        assert_ne!(other.auth().password, p.auth().password);
        assert_ne!(other.auth().realm, p.auth().realm);
        assert!(!format!("{:?}", p.auth()).contains(&p.auth().password));
    }

    #[test]
    fn knows_its_own_challenge() {
        let auth = ProxyAuth::new();
        let addr: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        assert!(auth.is_challenge("127.0.0.1", 41234, &auth.realm, addr));
        // A page's own 401, or a host that is itself 127.0.0.1 on the
        // remote side but on another port, or with another realm.
        assert!(!auth.is_challenge("127.0.0.1", 41234, "Labterm web tab", addr));
        assert!(!auth.is_challenge("127.0.0.1", 8080, &auth.realm, addr));
        assert!(!auth.is_challenge("pve.example.com", 41234, &auth.realm, addr));
    }

    #[tokio::test]
    async fn stops_when_dropped() {
        let p = WebProxy::start(Target::new("127.0.0.1")).await.unwrap();
        let addr = p.addr();
        drop(p);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(TcpStream::connect(addr).await.is_err());
    }

    #[test]
    fn heads() {
        assert_eq!(
            parse_head(b"CONNECT [2001:db8::1]:8006 HTTP/1.1\r\n\r\n"),
            Ok(Request::Connect {
                host: "2001:db8::1".into(),
                port: 8006
            })
        );
        assert!(parse_head(b"CONNECT pve:0 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"GET https://pve/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_head(b"GET http://pve/ HTTP/2\r\n\r\n").is_err());
        // A WebSocket upgrade keeps its Connection header.
        let Ok(Request::Http { head, port, .. }) = parse_head(
            b"GET http://pve/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        ) else {
            panic!()
        };
        assert_eq!(port, 80);
        let head = String::from_utf8(head).unwrap();
        assert!(head.contains("Connection: Upgrade\r\n"));
        assert!(!head.contains("close"));
        let t = Target::new("PVE1.Example.com.").allow(8006, direct());
        assert!(t.route("pve1.example.com", 8006).is_some());
        assert!(t.route("pve1.example.com", 22).is_none());
    }

    #[test]
    fn classifies_replies() {
        assert_eq!(classify(b"HTTP/1.1 200 OK\r\n", "https"), Some("http"));
        assert_eq!(
            classify(
                b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port",
                "http"
            ),
            Some("https")
        );
        assert_eq!(
            classify(&[0x15, 0x03, 0x01, 0x00, 0x02], "http"),
            Some("https")
        );
        assert_eq!(classify(b"", "https"), Some("https"));
        assert_eq!(classify(b"", "http"), None);
        assert_eq!(classify(b"SSH-2.0-OpenSSH_9.9\r\n", "http"), None);
    }

    #[tokio::test]
    async fn finds_web_uis() {
        let (web, _a) = http_server(b"HTTP/1.1 200 OK\r\n\r\n").await;
        let (tls, _b) = http_server(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]).await;
        let (ssh, _c) = http_server(b"SSH-2.0-OpenSSH_9.9\r\n").await;
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let got = find(
            direct(),
            "127.0.0.1",
            &[
                (web, "https", "Grafana"),
                (tls, "http", ""),
                (ssh, "http", ""),
                (closed, "http", ""),
            ],
        )
        .await;
        assert_eq!(
            got,
            vec![
                Found {
                    port: web,
                    scheme: "http".into(),
                    label: "Grafana".into()
                },
                Found {
                    port: tls,
                    scheme: "https".into(),
                    label: String::new()
                },
            ]
        );
    }
}
