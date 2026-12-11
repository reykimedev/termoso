//! VPN networks (vault `transport` entities) as the Android UI edits them.
//! The embedded client and the sign-in live in `labterm_client::vpn`, shared
//! with the desktop app.

use std::sync::Arc;

use labterm_client::{transports, vpn};
use labterm_core::model::{Entity, ResolvedHost, Transport};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;

use crate::dto::{parse_id, parse_opt_id};
use crate::error::Result;

/// A network as the UI edits it. The setup key never travels back to the
/// UI: `has_setup_key` says whether one is stored, and a save with
/// `setup_key = None` keeps it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportItem {
    /// `None` for a network that is not stored yet.
    pub id: Option<String>,
    pub vault_id: String,
    pub label: String,
    /// `netbird`.
    pub provider: String,
    /// `None` = NetBird's cloud (`https://api.netbird.io`).
    pub management_url: Option<String>,
    /// Write-only: a new setup key, or `None` to keep the stored one.
    pub setup_key: Option<String>,
    pub has_setup_key: bool,
    /// Team vault: no setup key; each member signs in themselves.
    pub team: bool,
    /// This device has joined the network (signed in or registered).
    pub signed_in: bool,
    /// The account this device signs in as (remembered on this device
    /// only); `None` = whoever signs in.
    pub account: Option<String>,
    /// The login renews by itself (saved refresh token); without, this
    /// device signs in again when the server's login expiry runs out.
    #[uniffi(default = false)]
    pub renews: bool,
    /// Try a host's LAN address directly first, the network only when
    /// that doesn't answer.
    pub direct_first: bool,
    /// Seconds the network stays up after its last connection; `None` =
    /// the default (2 minutes), `0` = until disconnected.
    pub idle_secs: Option<u32>,
}

fn to_item(store: &Arc<Store>, e: Entity<Transport>) -> TransportItem {
    let status = vpn::status(store, &e);
    let mut item = TransportItem::from(e);
    item.team = status.team;
    if status.team {
        item.has_setup_key = false;
    }
    item.signed_in = status.signed_in;
    item.account = status.account;
    item.renews = status.renews;
    item
}

impl From<Entity<Transport>> for TransportItem {
    fn from(e: Entity<Transport>) -> Self {
        Self {
            id: Some(e.id.to_string()),
            vault_id: e.vault_id.to_string(),
            label: e.data.label,
            provider: e.data.provider,
            management_url: e.data.management_url,
            setup_key: None,
            has_setup_key: e.data.setup_key.is_some(),
            team: false,
            signed_in: false,
            account: None,
            renews: false,
            direct_first: e.data.direct_first,
            idle_secs: e.data.idle_secs,
        }
    }
}

pub(crate) fn list(store: &Arc<Store>, vault_id: Option<String>) -> Result<Vec<TransportItem>> {
    let vault = parse_opt_id(&vault_id)?;
    vpn::forget_orphans(store);
    Ok(transports::list(store, vault)?
        .into_iter()
        .map(|e| to_item(store, e))
        .collect())
}

/// Whether networks of a vault are joined by signing in (team vaults)
/// rather than with a setup key.
pub(crate) fn sign_in_only(store: &Store, vault_id: &str) -> Result<bool> {
    Ok(!transports::setup_key_allowed(store, parse_id(vault_id)?)?)
}

pub(crate) fn save(store: &Arc<Store>, item: TransportItem) -> Result<TransportItem> {
    let vault = parse_id(&item.vault_id)?;
    let id = parse_opt_id(&item.id)?;
    let saved = transports::save(
        store,
        vault,
        id,
        Transport {
            label: item.label,
            provider: item.provider,
            management_url: item.management_url,
            setup_key: item.setup_key,
            direct_first: item.direct_first,
            idle_secs: item.idle_secs,
        },
    )?;
    Ok(to_item(store, saved))
}

pub(crate) async fn delete(store: &Store, id: &str) -> Result<()> {
    Ok(vpn::delete(store, parse_id(id)?).await?)
}

pub(crate) fn set_device_name(name: &str) {
    vpn::set_device_name(name);
}

/// The network a host connects through when connecting needs a sign-in
/// first: no setup key and this device has not joined yet.
/// Get the host's network ready before connecting: starts it (renewing
/// an expired login by itself when it can) and returns it when this device
/// has to sign in first, never joined or the login expired for good.
pub(crate) async fn prepare(
    store: &Arc<Store>,
    resolved: &ResolvedHost,
) -> Result<Option<TransportItem>> {
    Ok(vpn::prepare(store, resolved)
        .await?
        .map(|e| to_item(store, e)))
}

/// App link the sign-in's browser tab ends on (see the Android manifest).
const RETURN_URL: &str = "labterm://vpn-signed-in";

/// Where to show a sign-in.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportSignIn {
    /// The identity provider's sign-in page.
    pub auth_url: String,
    /// Show the page in the app's own private web view and pass every URL
    /// it is about to load to `transport_sign_in_redirect`; this one never
    /// loads. `None`: open the page in a browser (Custom Tab) instead.
    pub redirect_url: Option<String>,
}

/// Start signing in to a network as `account` (`None` = anyone). The
/// account is remembered on this device. `in_app`: the app shows the page
/// in its own private web view and nothing listens on localhost. In a
/// browser outside the app, once it handed over the code it opens
/// [`RETURN_URL`], which brings the app back and closes the browser tab.
pub(crate) async fn sign_in_begin(
    store: &Arc<Store>,
    network_id: &str,
    account: Option<String>,
    in_app: bool,
) -> Result<TransportSignIn> {
    let mode = if in_app {
        vpn::SignInMode::InApp
    } else {
        vpn::SignInMode::Browser
    };
    let page = vpn::sign_in_begin(
        store,
        parse_id(network_id)?,
        account,
        Some(RETURN_URL),
        mode,
    )
    .await?;
    Ok(TransportSignIn {
        auth_url: page.auth_url,
        redirect_url: page.redirect_url,
    })
}

/// A URL the sign-in web view is about to load: true when it is the
/// sign-in's redirect (don't load it).
pub(crate) fn sign_in_redirect(network_id: &str, url: &str) -> bool {
    parse_id(network_id).is_ok_and(|id| vpn::sign_in_redirect(id, url))
}

/// Move a sign-in from the app's web view to a browser: returns the page
/// to open there.
pub(crate) fn sign_in_in_browser(network_id: &str) -> Result<String> {
    Ok(vpn::sign_in_in_browser(parse_id(network_id)?)?)
}

/// Wait for the browser to come back from [`sign_in_begin`]; returns the
/// signed-in email when the identity provider gives one.
pub(crate) async fn sign_in_finish(store: &Arc<Store>, network_id: &str) -> Result<Option<String>> {
    Ok(vpn::sign_in_finish(store, parse_id(network_id)?).await?)
}

/// Join a network now (signed in or with a setup key); it stops again when
/// no connection uses it for a while.
pub(crate) async fn connect(store: &Arc<Store>, network_id: &str) -> Result<()> {
    Ok(vpn::connect(store, parse_id(network_id)?).await?)
}

/// Whether this app has joined the network right now.
pub(crate) async fn is_running(network_id: &str) -> bool {
    match parse_id(network_id) {
        Ok(id) => vpn::is_running(id).await,
        Err(_) => false,
    }
}

/// Give up a sign-in (the user closed the browser).
pub(crate) fn sign_in_cancel(network_id: &str) {
    if let Ok(id) = parse_id(network_id) {
        vpn::sign_in_cancel(id);
    }
}

/// The dialer for a host set to use a NetBird network, if it is.
pub(crate) fn dialer(
    store: &Arc<Store>,
    resolved: Option<&ResolvedHost>,
) -> Option<Arc<dyn TransportDial>> {
    vpn::dialer(store, resolved)
}

/// Sign-out: stop every peer and forget this device's peer keys.
pub(crate) async fn forget(store: &Store) {
    vpn::forget(store).await;
}

/// Stop every peer now (app locked or sent away); they start again on the
/// next connection.
pub(crate) async fn stop_all() {
    vpn::stop_all().await;
}

/// A network's state on this device, for the details page and host badges
/// (see `labterm_client::vpn::VpnState`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TransportState {
    Off,
    Connecting,
    Connected,
    NeedsSignIn,
    Error {
        message: String,
    },
    /// This build has no embedded client.
    Unavailable,
}

impl From<vpn::VpnState> for TransportState {
    fn from(s: vpn::VpnState) -> Self {
        match s {
            vpn::VpnState::Off => Self::Off,
            vpn::VpnState::Connecting => Self::Connecting,
            vpn::VpnState::Connected => Self::Connected,
            vpn::VpnState::NeedsSignIn => Self::NeedsSignIn,
            vpn::VpnState::Error(message) => Self::Error { message },
        }
    }
}

/// One peer the device sees in a joined network.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportPeer {
    pub fqdn: String,
    pub ip: String,
    pub connected: bool,
    pub relayed: bool,
    pub latency_ms: u64,
    /// Unix seconds of the last handshake; 0 = none yet.
    pub handshake: i64,
    /// Networks reached through this peer ("0.0.0.0/0" = exit node).
    pub routes: Vec<String>,
}

/// A host that connects through a network.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportHost {
    pub id: String,
    pub label: String,
    pub address: String,
}

/// What the network details page shows.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportDetails {
    pub network: TransportItem,
    pub state: TransportState,
    /// This device's address and DNS name in the network; empty while not
    /// joined.
    pub ip: String,
    pub fqdn: String,
    pub management_connected: bool,
    pub signal_connected: bool,
    /// Why the live part is missing although the network is joined.
    pub live_error: Option<String>,
    pub peers: Vec<TransportPeer>,
    pub hosts: Vec<TransportHost>,
    /// NetBird's nameserver groups as this device applied them.
    pub dns: Vec<TransportDnsGroup>,
}

/// One nameserver group on the details page.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportDnsGroup {
    /// Match domains; empty = primary (every other name).
    pub domains: Vec<String>,
    pub servers: Vec<String>,
    /// Reachable through the network, so Labterm asks it itself.
    pub tunnel: bool,
}

/// The connection test's result for one host.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportHostTest {
    pub network: String,
    /// Time to get the network up; 0 = it was running.
    pub start_ms: u64,
    pub network_error: Option<String>,
    /// The name that resolved, and how: `address`, `nameserver`, `netbird`
    /// or `tailscale`.
    pub name: String,
    pub via: String,
    pub server: String,
    pub remote: String,
    pub connect_ms: u64,
    pub banner: String,
    pub error: Option<String>,
    /// The peer the connection goes through, and the route when the address
    /// isn't the peer's own.
    pub peer: Option<TransportPeer>,
    pub route: Option<String>,
}

fn peer_item(p: vpn::PeerDetails) -> TransportPeer {
    TransportPeer {
        fqdn: p.fqdn,
        ip: p.ip,
        connected: p.connected,
        relayed: p.relayed,
        latency_ms: p.latency_ms,
        handshake: p.handshake,
        routes: p.routes,
    }
}

/// Join the host's network, dial the host through it and read the SSH
/// banner. No login.
pub(crate) async fn test_host(store: &Arc<Store>, host_id: &str) -> Result<TransportHostTest> {
    let id = parse_id(host_id)?;
    let network = store
        .resolve_host(id)?
        .transport
        .map(|t| t.data.label)
        .unwrap_or_default();
    let t = vpn::test_host(store, id).await?;
    Ok(TransportHostTest {
        network,
        start_ms: t.start_ms,
        network_error: t.network_error,
        name: t.name,
        via: t.via,
        server: t.server,
        remote: t.remote,
        connect_ms: t.connect_ms,
        banner: t.banner,
        error: t.error,
        peer: t.peer.map(peer_item),
        route: t.route,
    })
}

/// A network in use on this device, for the status strip.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportActive {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub state: TransportState,
    /// Seconds until it stops by itself; `None` while a connection uses it
    /// or when it stays up until disconnected.
    pub stops_in_secs: Option<u64>,
}

/// A network that stopped by itself after its idle time.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TransportIdleStop {
    pub seq: u64,
    pub id: String,
    pub label: String,
    pub provider: String,
}

pub(crate) fn active(store: &Arc<Store>) -> Vec<TransportActive> {
    vpn::active(store)
        .into_iter()
        .map(|a| TransportActive {
            id: a.id.to_string(),
            label: a.label,
            provider: a.provider,
            state: a.state.into(),
            stops_in_secs: a.stops_in_secs,
        })
        .collect()
}

pub(crate) fn idle_stops_since(seq: u64) -> Vec<TransportIdleStop> {
    vpn::idle_stops_since(seq)
        .into_iter()
        .map(|s| TransportIdleStop {
            seq: s.seq,
            id: s.network.to_string(),
            label: s.label,
            provider: s.provider,
        })
        .collect()
}

/// Whether a host whose VPN network connects directly on the host's LAN
/// answers right now (see `labterm_client::reach::Reach`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum HostReachState {
    /// First check still running.
    Checking,
    /// On this LAN with its trusted host key: connects directly.
    Lan,
    /// Not on this LAN; answers through the running network.
    Vpn,
    /// Not on this LAN, and the network isn't running here (connecting starts it).
    VpnOff,
    /// Not on this LAN, and no answer through the running network.
    Unreachable,
}

/// One host's reachability badge.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostReachItem {
    pub host_id: String,
    pub state: HostReachState,
    /// The LAN address that answered (`192.0.2.10:22`).
    pub lan_address: Option<String>,
    /// A LAN address answered with another server key, so it isn't used.
    pub lan_untrusted: bool,
    /// What the name resolved to on this network (empty: it didn't).
    pub lan_resolved: Vec<String>,
    pub vpn_ms: Option<u64>,
    pub error: Option<String>,
    pub checked_secs_ago: Option<u64>,
    /// LAN ping round trip in microseconds.
    pub lan_us: Option<u64>,
    /// Round trips per path over the last hour (in memory only).
    pub stats: Vec<HostReachStats>,
}

/// Round trips on one path over the window; times in microseconds.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HostReachStats {
    /// `lan` or `vpn`.
    pub path: String,
    pub sent: u32,
    pub answered: u32,
    pub loss_percent: u32,
    pub min_us: Option<u64>,
    pub avg_us: Option<u64>,
    pub max_us: Option<u64>,
    pub window_secs: u64,
}

/// Badges for `host_ids` from the cache; stale ones are checked in the
/// background, so this returns at once. Hosts without one are left out.
pub(crate) fn host_reach(
    store: &Arc<Store>,
    host_ids: &[String],
    post_quantum_kex: bool,
) -> Vec<HostReachItem> {
    use labterm_client::reach::{self, Reach};
    let ids: Vec<_> = host_ids.iter().filter_map(|h| parse_id(h).ok()).collect();
    reach::states(store, &ids, post_quantum_kex, crate::app::RUNTIME.handle())
        .into_iter()
        .map(|r| HostReachItem {
            host_id: r.host_id.to_string(),
            state: match r.state {
                Reach::Checking => HostReachState::Checking,
                Reach::Lan => HostReachState::Lan,
                Reach::Vpn => HostReachState::Vpn,
                Reach::VpnOff => HostReachState::VpnOff,
                Reach::Unreachable => HostReachState::Unreachable,
            },
            lan_address: r.lan_address,
            lan_untrusted: r.lan_untrusted,
            lan_resolved: r.lan_resolved,
            vpn_ms: r.vpn_ms,
            error: r.error,
            checked_secs_ago: r.checked_secs_ago,
            lan_us: r.lan_us,
            stats: r
                .stats
                .into_iter()
                .map(|s| HostReachStats {
                    path: match s.path {
                        reach::PathKind::Lan => "lan",
                        reach::PathKind::Vpn => "vpn",
                    }
                    .to_owned(),
                    sent: s.sent,
                    answered: s.answered,
                    loss_percent: s.loss_percent,
                    min_us: s.min_us,
                    avg_us: s.avg_us,
                    max_us: s.max_us,
                    window_secs: s.window_secs,
                })
                .collect(),
        })
        .collect()
}

/// Check `host_id` again on the next [`host_reach`].
pub(crate) fn host_reach_recheck(host_id: &str) -> Result<()> {
    labterm_client::reach::recheck(parse_id(host_id)?);
    Ok(())
}

pub(crate) fn state(store: &Arc<Store>, network_id: &str) -> Result<TransportState> {
    Ok(vpn::state(store, parse_id(network_id)?).into())
}

pub(crate) async fn details(store: &Arc<Store>, network_id: &str) -> Result<TransportDetails> {
    let id = parse_id(network_id)?;
    let entity = store.require::<Transport>(id)?;
    let d = vpn::details(store, id).await?;
    let live = d.live.unwrap_or_default();
    Ok(TransportDetails {
        network: to_item(store, entity),
        state: d.state.into(),
        ip: live.ip,
        fqdn: live.fqdn,
        management_connected: live.management,
        signal_connected: live.signal,
        live_error: d.live_error,
        peers: live.peers.into_iter().map(peer_item).collect(),
        dns: live
            .dns
            .into_iter()
            .map(|g| TransportDnsGroup {
                domains: g.domains,
                servers: g.servers,
                tunnel: g.tunnel,
            })
            .collect(),
        hosts: d
            .hosts
            .into_iter()
            .map(|h| TransportHost {
                id: h.id.to_string(),
                label: h.label,
                address: h.address,
            })
            .collect(),
    })
}

pub(crate) async fn disconnect(network_id: &str) -> Result<()> {
    vpn::disconnect(parse_id(network_id)?).await;
    Ok(())
}

pub(crate) async fn sign_out(store: &Arc<Store>, network_id: &str) -> Result<()> {
    Ok(vpn::sign_out(store, parse_id(network_id)?).await?)
}
