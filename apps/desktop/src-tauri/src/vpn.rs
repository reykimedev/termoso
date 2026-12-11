//! VPN networks on desktop: the vault's `transport` entities and the
//! embedded client (`labterm_client::vpn`) that dials hosts set to use one.
//! Nothing is installed system-wide: the client runs in the app process and
//! stops when no connection uses it.
//!
//! The client is a Go library bundled next to the app (`vpn/` resources).
//! Windows has no build of it yet: there the networks can be edited, and
//! hosts set to use one say so when connecting.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use labterm_client::transports;
use labterm_client::vpn::SignInMode;
use labterm_core::model::{Entity, ResolvedHost, Transport};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;
use serde::{Deserialize, Serialize};
use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, Manager, Runtime, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use url::Url;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::state::AppState;

/// A network as the UI shows it. The setup key never goes back to the
/// webview: `hasSetupKey` says whether one is stored.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnNetwork {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    /// `netbird`.
    pub provider: String,
    /// `None` = the provider's cloud.
    pub management_url: Option<String>,
    pub has_setup_key: bool,
    /// Team vault: no setup key, each member signs in themselves.
    pub team: bool,
    /// This device has joined (signed in or registered with a key).
    pub signed_in: bool,
    /// The account this device signs in as (kept on this device only).
    pub account: Option<String>,
    /// The login renews by itself (saved refresh token); without, this
    /// device signs in again when the server's login expiry runs out.
    pub renews: bool,
    /// Try a host's LAN address directly first.
    pub direct_first: bool,
    /// Seconds the network stays up without a connection; `None` = the
    /// default (2 minutes), `0` = until disconnected.
    pub idle_secs: Option<u32>,
}

/// A network's state on this device, for the details page and host badges:
/// `off`, `connecting`, `connected`, `needs_sign_in`, `error` (with
/// `error`) or `unavailable` (no client in this build).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStateDto {
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One peer this device sees in a joined network.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnPeer {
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
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnHost {
    pub id: Uuid,
    pub label: String,
    pub address: String,
}

/// What the network details page shows.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnDetails {
    pub network: VpnNetwork,
    pub state: VpnStateDto,
    /// This device's address and DNS name in the network; empty while not
    /// joined.
    pub ip: String,
    pub fqdn: String,
    pub management_connected: bool,
    pub signal_connected: bool,
    pub live_error: Option<String>,
    pub peers: Vec<VpnPeer>,
    pub hosts: Vec<VpnHost>,
    /// NetBird's nameserver groups as this device applied them.
    pub dns: Vec<VpnDnsGroup>,
}

/// One nameserver group on the details page.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnDnsGroup {
    /// Match domains; empty = primary (every other name).
    pub domains: Vec<String>,
    pub servers: Vec<String>,
    /// Reachable through the network, so Labterm asks it itself.
    pub tunnel: bool,
}

/// The connection test's result for one host (`vpn_test_host`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnHostTest {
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
    pub peer: Option<VpnPeer>,
    pub route: Option<String>,
}

/// What the editor sends. `setupKey: null` keeps the stored key.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnNetworkForm {
    pub label: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub management_url: Option<String>,
    #[serde(default)]
    pub setup_key: Option<String>,
    #[serde(default)]
    pub direct_first: bool,
    #[serde(default)]
    pub idle_secs: Option<u32>,
}

mod client {
    pub use labterm_client::vpn::*;
}

/// Whether this build ships the VPN client library (Windows on Arm does
/// not yet), set by [`init`].
static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Point the client at the bundled library and name this device in the
/// networks. Runs once at startup, before any network is used.
pub fn init<R: Runtime>(app: &AppHandle<R>) {
    let path = library_path(app);
    let _ = AVAILABLE.set(path.as_ref().is_some_and(|p| p.is_file()));
    if let Some(path) = path {
        labterm_client::vpn::set_library_path(path.to_string_lossy().into_owned());
    }
    labterm_client::vpn::set_device_name(&crate::account::device_name());
    if let Ok(dir) = tauri::Manager::path(app).app_cache_dir() {
        labterm_client::vpn::set_data_dir(&dir.join("vpn").to_string_lossy());
    }
}

fn library_path<R: Runtime>(app: &AppHandle<R>) -> Option<std::path::PathBuf> {
    // A development build may point elsewhere (vpn/build.sh prints the
    // path). Release builds only load the library shipped with the app.
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("LABTERM_VPN_LIBRARY") {
        return Some(p.into());
    }
    // macOS: Contents/Frameworks, signed with the app (tauri.macos.conf.json).
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        let exe = std::env::current_exe().ok()?;
        Some(exe.parent()?.join("../Frameworks/liblabterm_netbird.dylib"))
    }
    // Linux and Windows: a resource next to the app (tauri.linux.conf.json,
    // tauri.windows.conf.json).
    #[cfg(not(target_os = "macos"))]
    {
        use tauri::Manager;
        let dir = app.path().resource_dir().ok()?;
        Some(dir.join("vpn").join(labterm_client::vpn::LIBRARY))
    }
}

fn to_network(store: &Arc<Store>, e: Entity<Transport>) -> VpnNetwork {
    let s = client::status(store, &e);
    VpnNetwork {
        id: e.id,
        vault_id: e.vault_id,
        label: e.data.label,
        provider: e.data.provider,
        management_url: e.data.management_url,
        has_setup_key: !s.team && e.data.setup_key.is_some(),
        team: s.team,
        signed_in: s.signed_in,
        account: s.account,
        renews: s.renews,
        direct_first: e.data.direct_first,
        idle_secs: e.data.idle_secs,
    }
}

/// The dialer for a host set to use a VPN network, if it is.
pub fn dialer(
    store: &Arc<Store>,
    resolved: Option<&ResolvedHost>,
) -> Option<Arc<dyn TransportDial>> {
    client::dialer(store, resolved)
}

/// Get the host's network ready before the dial. When this device has to
/// sign in first (never joined, or the login expired and could not renew
/// itself), open the sign-in now, as the account this device remembers
/// for it; the connection goes on once it is done.
pub async fn ensure_signed_in<R: Runtime>(
    app: &AppHandle<R>,
    store: &Arc<Store>,
    resolved: Option<&ResolvedHost>,
) -> Result<()> {
    let Some(resolved) = resolved else {
        return Ok(());
    };
    let Some(network) = client::prepare(store, resolved).await? else {
        return Ok(());
    };
    sign_in(app, store, network.id, client::account(store, network.id)).await?;
    Ok(())
}

/// Networks whose sign-in window is open. Closing a window that is still
/// listed cancels the sign-in (the user closed it); the app takes a window
/// off the list before it closes it itself.
static SIGN_IN_WINDOWS: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(Default::default);

fn sign_in_label(id: Uuid) -> String {
    format!("vpn-sign-in-{}", id.simple())
}

/// Close a network's sign-in window without cancelling its sign-in.
fn close_sign_in_window<R: Runtime>(app: &AppHandle<R>, id: Uuid) {
    SIGN_IN_WINDOWS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&id);
    if let Some(w) = app.get_webview_window(&sign_in_label(id)) {
        let _ = w.close();
    }
}

/// The sign-in page in a window of the app's own: a private web view with
/// in-memory cookies of its own (nothing shared with the system browser,
/// NetBird's own app or web link tabs), and the redirect back to the app
/// caught before it loads, so nothing listens on localhost.
fn open_sign_in_window<R: Runtime>(app: &AppHandle<R>, id: Uuid, url: &str) -> Result<()> {
    let start = Url::parse(url).map_err(|e| DesktopError::invalid(format!("sign-in page: {e}")))?;
    close_sign_in_window(app, id);
    let load_check = move |u: &Url| client::sign_in_redirect(id, u.as_str());
    let window = WebviewWindowBuilder::new(app, sign_in_label(id), WebviewUrl::External(start))
        .title("Labterm sign-in")
        .inner_size(520.0, 720.0)
        .incognito(true)
        .on_navigation(move |u| !client::sign_in_redirect(id, u.as_str()))
        // Where a web view doesn't ask about a redirect, catch it as it
        // starts loading: it has no listener to reach either way.
        .on_page_load(move |_, payload| {
            if matches!(payload.event(), PageLoadEvent::Started) {
                load_check(payload.url());
            }
        })
        .build()
        .map_err(|e| DesktopError::new("vpn", format!("can't open the sign-in window: {e}")))?;
    SIGN_IN_WINDOWS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id);
    window.on_window_event(move |e| {
        if matches!(e, WindowEvent::Destroyed)
            && SIGN_IN_WINDOWS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
        {
            client::sign_in_cancel(id);
        }
    });
    Ok(())
}

async fn sign_in<R: Runtime>(
    app: &AppHandle<R>,
    store: &Arc<Store>,
    id: Uuid,
    account: Option<String>,
) -> Result<Option<String>> {
    let page = client::sign_in_begin(store, id, account, None, SignInMode::InApp).await?;
    let shown = if page.redirect_url.is_some() {
        open_sign_in_window(app, id, &page.auth_url)
    } else {
        // Tailscale (no redirect to catch) or an older library: the system
        // browser shows the "signed in" page; the user switches back.
        open_in_browser(&page.auth_url)
    };
    if let Err(e) = shown {
        client::sign_in_cancel(id);
        return Err(e);
    }
    let done = client::sign_in_finish(store, id).await;
    close_sign_in_window(app, id);
    done
}

fn open_in_browser(url: &str) -> Result<()> {
    tauri_plugin_opener::open_url(url, None::<&str>)
        .map_err(|e| DesktopError::invalid(format!("could not open the browser: {e}")))
}

fn state_dto(store: &Arc<Store>, id: Uuid) -> VpnStateDto {
    if !available() {
        return VpnStateDto {
            state: "unavailable",
            error: None,
        };
    }
    let s = client::state(store, id);
    VpnStateDto {
        state: s.name(),
        error: s.error().map(str::to_owned),
    }
}

fn available() -> bool {
    AVAILABLE.get().copied().unwrap_or(false)
}

async fn details(store: &Arc<Store>, id: Uuid) -> Result<VpnDetails> {
    let entity = store.require::<Transport>(id)?;
    let hosts = transports::hosts_using(store, &entity)?
        .into_iter()
        .map(|h| VpnHost {
            id: h.id,
            label: h.label,
            address: h.address,
        })
        .collect();
    // Only the client fills in the live part.
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut out = VpnDetails {
        network: to_network(store, entity),
        state: state_dto(store, id),
        ip: String::new(),
        fqdn: String::new(),
        management_connected: false,
        signal_connected: false,
        live_error: None,
        peers: Vec::new(),
        hosts,
        dns: Vec::new(),
    };
    {
        let d = client::details(store, id).await?;
        out.live_error = d.live_error;
        if let Some(live) = d.live {
            out.ip = live.ip;
            out.fqdn = live.fqdn;
            out.management_connected = live.management;
            out.signal_connected = live.signal;
            out.peers = live.peers.into_iter().map(peer_dto).collect();
            out.dns = live
                .dns
                .into_iter()
                .map(|g| VpnDnsGroup {
                    domains: g.domains,
                    servers: g.servers,
                    tunnel: g.tunnel,
                })
                .collect();
        }
    }
    Ok(out)
}

fn peer_dto(p: client::PeerDetails) -> VpnPeer {
    VpnPeer {
        fqdn: p.fqdn,
        ip: p.ip,
        connected: p.connected,
        relayed: p.relayed,
        latency_ms: p.latency_ms,
        handshake: p.handshake,
        routes: p.routes,
    }
}

/// Vault locked or app sent away: stop every network; the next connection
/// starts them again.
pub async fn stop_all() {
    client::stop_all().await;
}

/// Signed out: stop every network and forget this device's peer keys.
pub async fn forget(store: &Store) {
    client::forget(store).await;
}

// ─────────────────────────────── commands ───────────────────────────────

/// Whether this build can join networks (`false` on Windows for now).
#[tauri::command]
pub async fn vpn_available() -> bool {
    available()
}

/// VPN networks of a vault (all vaults with `None`).
#[tauri::command]
pub async fn vpn_networks(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<VpnNetwork>> {
    let store = state.store()?;
    labterm_client::vpn::forget_orphans(&store);
    Ok(transports::list(&store, vault_id)?
        .into_iter()
        .map(|e| to_network(&store, e))
        .collect())
}

/// Whether networks of a vault are joined by signing in (team vaults)
/// rather than with a setup key.
#[tauri::command]
pub async fn vpn_sign_in_only(state: State<'_, AppState>, vault_id: Uuid) -> Result<bool> {
    Ok(!transports::setup_key_allowed(&*state.store()?, vault_id)?)
}

/// Add (`id = None`) or update a network.
#[tauri::command]
pub async fn vpn_network_save(
    state: State<'_, AppState>,
    vault_id: Uuid,
    id: Option<Uuid>,
    network: VpnNetworkForm,
) -> Result<VpnNetwork> {
    let store = state.store()?;
    let saved = transports::save(
        &store,
        vault_id,
        id,
        Transport {
            label: network.label,
            provider: network
                .provider
                .unwrap_or_else(|| labterm_proto::entities::TRANSPORT_NETBIRD.to_owned()),
            management_url: network.management_url,
            setup_key: network.setup_key,
            direct_first: network.direct_first,
            idle_secs: network.idle_secs,
        },
    )?;
    Ok(to_network(&store, saved))
}

/// Delete a network and what this device kept for it.
#[tauri::command]
pub async fn vpn_network_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    let store = state.store()?;
    client::delete(&store, id).await
}

/// Sign in to a network in the system browser as `account` (`None` =
/// whoever signs in); returns the signed-in email when the provider gives one.
#[tauri::command]
pub async fn vpn_sign_in<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    id: Uuid,
    account: Option<String>,
) -> Result<Option<String>> {
    let store = state.store()?;
    sign_in(&app, &store, id, account).await
}

/// Give up a sign-in that is waiting for the browser.
#[tauri::command]
pub async fn vpn_sign_in_cancel<R: Runtime>(app: AppHandle<R>, id: Uuid) {
    client::sign_in_cancel(id);
    close_sign_in_window(&app, id);
}

/// Continue a sign-in in the system browser instead of the app's window
/// (an identity provider that refuses embedded web views, or a passkey the
/// window can't reach). Only then does the sign-in listen on localhost,
/// briefly and for its own callback only. The system browser shares its
/// sign-ins with other apps.
#[tauri::command]
pub async fn vpn_sign_in_in_browser<R: Runtime>(app: AppHandle<R>, id: Uuid) -> Result<()> {
    let url = client::sign_in_in_browser(id)?;
    close_sign_in_window(&app, id);
    open_in_browser(&url)
}

/// Join a network now; it stops again when no connection uses it.
#[tauri::command]
pub async fn vpn_connect(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    let store = state.store()?;
    client::connect(&store, id).await
}

/// Ids of the networks this app has joined right now.
#[tauri::command]
pub async fn vpn_running(ids: Vec<Uuid>) -> Vec<Uuid> {
    let mut on = Vec::new();
    for id in ids {
        if client::is_running(id).await {
            on.push(id);
        }
    }
    on
}

/// A network in use on this device, for the status strip.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnActiveNetwork {
    pub id: Uuid,
    pub label: String,
    pub provider: String,
    #[serde(flatten)]
    pub state: VpnStateDto,
    /// Seconds until it stops by itself; `None` while a connection uses it
    /// or when it stays up until disconnected.
    pub stops_in_secs: Option<u64>,
}

/// A network that stopped by itself after its idle time.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnIdleStop {
    pub id: Uuid,
    pub label: String,
    pub provider: String,
}

/// What the status strip polls: the networks in use and the idle stops
/// since the caller's `seq`.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnActivity {
    pub networks: Vec<VpnActiveNetwork>,
    /// Stops after `since`, oldest first; empty on the first call.
    pub stops: Vec<VpnIdleStop>,
    /// Pass this back as `since` next time.
    pub seq: u64,
}

/// The networks in use and the idle stops after `since` (`None` on the
/// first call: no old notices). Cheap; the strip polls it.
#[tauri::command]
pub async fn vpn_activity(state: State<'_, AppState>, since: Option<u64>) -> Result<VpnActivity> {
    let store = state.store()?;
    {
        let mut seq = client::idle_stop_seq();
        let stops = match since {
            Some(s) => client::idle_stops_since(s)
                .into_iter()
                // A stop after reading `seq` must not show twice.
                .inspect(|s| seq = seq.max(s.seq))
                .map(|s| VpnIdleStop {
                    id: s.network,
                    label: s.label,
                    provider: s.provider,
                })
                .collect(),
            None => Vec::new(),
        };
        let networks = client::active(&store)
            .into_iter()
            .map(|a| VpnActiveNetwork {
                id: a.id,
                label: a.label,
                provider: a.provider,
                state: VpnStateDto {
                    state: a.state.name(),
                    error: a.state.error().map(str::to_owned),
                },
                stops_in_secs: a.stops_in_secs,
            })
            .collect();
        Ok(VpnActivity {
            networks,
            stops,
            seq,
        })
    }
}

/// Each network's state on this device, for badges and the networks page.
#[tauri::command]
pub async fn vpn_states(
    state: State<'_, AppState>,
    ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, VpnStateDto>> {
    let store = state.store()?;
    Ok(ids
        .into_iter()
        .map(|id| (id, state_dto(&store, id)))
        .collect())
}

/// The details page's data: state, this device's address, the peers it sees
/// and the hosts that use the network.
#[tauri::command]
pub async fn vpn_details(state: State<'_, AppState>, id: Uuid) -> Result<VpnDetails> {
    details(&state.store()?, id).await
}

/// The connection test for a host that uses a VPN network: join, dial,
/// read the SSH banner, hang up. No login.
#[tauri::command]
pub async fn vpn_test_host(state: State<'_, AppState>, host_id: Uuid) -> Result<VpnHostTest> {
    let store = state.store()?;
    {
        let label = store
            .resolve_host(host_id)?
            .transport
            .map(|t| t.data.label)
            .unwrap_or_default();
        let t = client::test_host(&store, host_id).await?;
        Ok(VpnHostTest {
            network: label,
            start_ms: t.start_ms,
            network_error: t.network_error,
            name: t.name,
            via: t.via,
            server: t.server,
            remote: t.remote,
            connect_ms: t.connect_ms,
            banner: t.banner,
            error: t.error,
            peer: t.peer.map(peer_dto),
            route: t.route,
        })
    }
}

/// One host's reachability badge (`labterm_client::reach::HostReach`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostReachDto {
    pub host_id: Uuid,
    /// `checking`, `lan`, `vpn`, `vpn_off` or `unreachable`.
    pub state: &'static str,
    pub lan_address: Option<String>,
    pub lan_untrusted: bool,
    /// What the name resolved to on this network (empty: it didn't).
    pub lan_resolved: Vec<String>,
    pub vpn_ms: Option<u64>,
    pub error: Option<String>,
    pub checked_secs_ago: Option<u64>,
    /// LAN ping round trip in microseconds.
    pub lan_us: Option<u64>,
    /// Round trips per path over the last hour, in memory only.
    pub stats: Vec<labterm_client::reach::PathStats>,
}

/// Reachability badges for hosts whose network connects directly on the
/// host's LAN (see `labterm_client::reach`): from a cache, checking stale
/// ones in the background, so lists can call it every few seconds. Hosts
/// without a badge are left out.
#[tauri::command]
pub async fn host_reach(state: State<'_, AppState>, ids: Vec<Uuid>) -> Result<Vec<HostReachDto>> {
    {
        let store = state.store()?;
        let pq = state.settings().map(|s| s.post_quantum_kex).unwrap_or(true);
        let rt = tokio::runtime::Handle::current();
        Ok(labterm_client::reach::states(&store, &ids, pq, &rt)
            .into_iter()
            .map(|r| HostReachDto {
                host_id: r.host_id,
                state: r.state.name(),
                lan_address: r.lan_address,
                lan_untrusted: r.lan_untrusted,
                lan_resolved: r.lan_resolved,
                vpn_ms: r.vpn_ms,
                error: r.error,
                checked_secs_ago: r.checked_secs_ago,
                lan_us: r.lan_us,
                stats: r.stats,
            })
            .collect())
    }
}

/// Forget a host's reachability so the next `host_reach` checks it again.
#[tauri::command]
pub fn host_reach_recheck(host_id: Uuid) {
    labterm_client::reach::recheck(host_id);
}

/// Leave a network now; the next connection through it joins again.
#[tauri::command]
pub async fn vpn_disconnect(id: Uuid) {
    client::disconnect(id).await;
}

/// Leave a network and forget this device's peer key: the next connection
/// asks to sign in again.
#[tauri::command]
pub async fn vpn_sign_out(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    let store = state.store()?;
    client::sign_out(&store, id).await
}
