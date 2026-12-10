//! Reachability of hosts whose VPN network connects directly on the host's
//! LAN when it can (`Transport::direct_first`, "direct at home"): the badge
//! on host rows and details that says whether the host answers right now
//! and which way a connection would go.
//!
//! The check only pings: first the LAN addresses the host's name resolves
//! to here, then, when none answers and the host's network already runs on
//! this device, the host through that network. It never opens a connection
//! to the SSH server, because a check every [`TTL`] that drops off before
//! logging in looks like a brute-force attack to guards such as CrowdSec,
//! which then ban this device's address. It never starts a network and
//! never restarts its idle timer. Whether a LAN address has the trusted
//! host key is decided when connecting ([`labterm_core::ssh::lan_check`]).
//!
//! Lists call [`states`] on every refresh; it answers from a cache at once
//! and checks in the background. Each host is checked at most once per
//! [`TTL`] (sooner when its address or its network's state changes), and at
//! most [`PARALLEL`] checks run at a time.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use labterm_core::ssh::{IpVersion, lan_addresses};
use labterm_core::store::Store;
use serde::Serialize;
use uuid::Uuid;

use crate::vpn::{self, VpnState};

/// How long a result stands before the host is checked again.
pub const TTL: Duration = Duration::from_secs(5);
/// Checks running at once, across all hosts.
/// Pings are cheap, and a list of 40 hosts should not wait for ten rounds of
/// slow ones before its last badges show.
pub const PARALLEL: usize = 16;
/// Ping through the network: a host behind a running network answers well
/// within this.
const VPN_TIMEOUT: Duration = Duration::from_secs(5);
/// Ping of one LAN address: on the same LAN an answer takes milliseconds.
const LAN_PING_TIMEOUT: Duration = Duration::from_millis(800);

/// What the last check found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    /// No result yet; the first check is running.
    Checking,
    /// A LAN address of the host answers ping: a connection goes direct
    /// (once the host key there matches).
    Lan,
    /// Not on this LAN; it answers through the running network.
    Vpn,
    /// Not on this LAN, and the network isn't running here: connecting
    /// starts it. Not checked further, so the badge can't keep it up.
    VpnOff,
    /// Not on this LAN, and it doesn't answer through the running network.
    Unreachable,
}

impl Reach {
    /// Stable name for the shells.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::Lan => "lan",
            Self::Vpn => "vpn",
            Self::VpnOff => "vpn_off",
            Self::Unreachable => "unreachable",
        }
    }
}

/// One host's badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostReach {
    pub host_id: Uuid,
    pub state: Reach,
    /// The address that answered on the LAN (`192.0.2.10:22`).
    pub lan_address: Option<String>,
    /// A LAN address answered, but with another host key, so it was not
    /// used (a different network on the same range). Always false since the
    /// badge only pings; kept for the shells until they drop it.
    pub lan_untrusted: bool,
    /// What the host's name resolved to on this network, LAN or not (empty:
    /// it didn't resolve), so the user sees why it isn't on this LAN.
    pub lan_resolved: Vec<String>,
    /// Ping round trip through the network, for [`Reach::Vpn`].
    pub vpn_ms: Option<u64>,
    /// Why the host didn't answer, for [`Reach::Unreachable`].
    pub error: Option<String>,
    /// Seconds since the check that produced this, `None` while checking.
    pub checked_secs_ago: Option<u64>,
}

/// What a result was computed for: a change means it no longer applies.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    address: String,
    port: u16,
    network: Uuid,
    network_running: bool,
}

#[derive(Debug, Clone)]
struct Found {
    state: Reach,
    lan_address: Option<String>,
    lan_untrusted: bool,
    lan_resolved: Vec<String>,
    vpn_ms: Option<u64>,
    error: Option<String>,
}

struct Entry {
    key: Key,
    at: Instant,
    found: Found,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<Uuid, Entry>,
    running: HashSet<Uuid>,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
static SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> =
    LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(PARALLEL)));

/// What a host needs checked, or `None` when it has no badge: no VPN
/// network, or one without "connect directly on the host's LAN", or a
/// connection that goes another way first (gateway, jump hosts).
struct Plan {
    key: Key,
    ip_version: IpVersion,
    extra_addresses: Vec<String>,
}

fn plan(store: &Arc<Store>, host_id: Uuid) -> Option<Plan> {
    let r = store.resolve_host(host_id).ok()?;
    let t = r.transport.as_ref()?;
    if !t.data.direct_first || r.gateway_id.is_some() || !r.chain.is_empty() {
        return None;
    }
    let address = r.host.data.address.trim().to_owned();
    if address.is_empty() {
        return None;
    }
    let port = r.port();
    Some(Plan {
        key: Key {
            address: address.clone(),
            port,
            network: t.id,
            network_running: vpn::state(store, t.id) == VpnState::Connected,
        },
        ip_version: IpVersion::parse(&r.host.data.ip_version),
        extra_addresses: r.host.data.extra_addresses.clone(),
    })
}

/// The badges for `host_ids` (hosts without one are left out), from the
/// cache; stale or missing ones are checked in the background on `rt`, so
/// this returns at once and the next call has the answer.
/// `_post_quantum_kex` is unused since the check stopped doing key
/// exchanges; the shells still pass it.
pub fn states(
    store: &Arc<Store>,
    host_ids: &[Uuid],
    _post_quantum_kex: bool,
    rt: &tokio::runtime::Handle,
) -> Vec<HostReach> {
    let mut out = Vec::new();
    let mut to_check = Vec::new();
    {
        let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        for &id in host_ids {
            let Some(p) = plan(store, id) else {
                continue;
            };
            let fresh = cache
                .entries
                .get(&id)
                .filter(|e| e.key == p.key)
                .map(|e| (e.at.elapsed(), e.found.clone()));
            out.push(match &fresh {
                Some((age, f)) => HostReach {
                    host_id: id,
                    state: f.state.clone(),
                    lan_address: f.lan_address.clone(),
                    lan_untrusted: f.lan_untrusted,
                    lan_resolved: f.lan_resolved.clone(),
                    vpn_ms: f.vpn_ms,
                    error: f.error.clone(),
                    checked_secs_ago: Some(age.as_secs()),
                },
                None => HostReach {
                    host_id: id,
                    state: Reach::Checking,
                    lan_address: None,
                    lan_untrusted: false,
                    lan_resolved: Vec::new(),
                    vpn_ms: None,
                    error: None,
                    checked_secs_ago: None,
                },
            });
            let stale = fresh.is_none_or(|(age, _)| age >= TTL);
            if stale && cache.running.insert(id) {
                to_check.push((id, p));
            }
        }
    }
    for (id, p) in to_check {
        rt.spawn(async move {
            let found = match SLOTS.clone().acquire_owned().await {
                Ok(_slot) => Some(check(&p).await),
                Err(_) => None,
            };
            let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            cache.running.remove(&id);
            if let Some(found) = found {
                cache.entries.insert(
                    id,
                    Entry {
                        key: p.key,
                        at: Instant::now(),
                        found,
                    },
                );
            }
        });
    }
    out
}

/// Drop `host_id`'s result so the next [`states`] checks it again (after a
/// connection failed, or the user asked).
pub fn recheck(host_id: Uuid) {
    CACHE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .entries
        .remove(&host_id);
}

async fn check(p: &Plan) -> Found {
    let (resolved, lan) = lan_addresses(&p.key.address, &p.extra_addresses, p.ip_version).await;
    let mut found = Found {
        state: Reach::VpnOff,
        lan_address: None,
        lan_untrusted: false,
        lan_resolved: resolved.iter().map(|ip| ip.to_string()).collect(),
        vpn_ms: None,
        error: None,
    };
    // All LAN addresses at once: a name with a dead address first (split
    // DNS, an old IPv6 lease) would otherwise cost a timeout per address.
    let mut pings = tokio::task::JoinSet::new();
    for ip in lan {
        pings.spawn(async move { labterm_ping::ping(ip, LAN_PING_TIMEOUT).await.map(|_| ip) });
    }
    while let Some(done) = pings.join_next().await {
        if let Ok(Ok(ip)) = done {
            found.state = Reach::Lan;
            found.lan_address = Some(std::net::SocketAddr::new(ip, p.key.port).to_string());
            return found;
        }
    }
    if !p.key.network_running {
        return found;
    }
    match vpn::probe_running(p.key.network, &p.key.address, p.key.port, VPN_TIMEOUT).await {
        // Stopped since the plan was made.
        None => {}
        Some(Ok(ms)) => {
            found.state = Reach::Vpn;
            found.vpn_ms = Some(ms);
        }
        Some(Err(e)) => {
            found.state = Reach::Unreachable;
            found.error = Some(e);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transports;
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::Transport;

    fn store_with_host(direct_first: bool) -> (Arc<Store>, Uuid) {
        let store = Arc::new(Store::open_in_memory(SymmetricKey::generate()).unwrap());
        let vault = store.local_vault().unwrap().id;
        let net = transports::save(
            &store,
            vault,
            None,
            Transport {
                label: "home".into(),
                provider: String::new(),
                management_url: Some("https://netbird.example.com".into()),
                setup_key: None,
                direct_first,
                idle_secs: None,
            },
        )
        .unwrap();
        let g = crate::hosts::save_group(&store, vault, None, "home", None).unwrap();
        crate::hosts::set_group_transport(&store, g.id, Some(net.id)).unwrap();
        let host = labterm_core::model::Host {
            label: "nas".into(),
            address: "192.0.2.10".into(),
            group_id: Some(g.id),
            ..Default::default()
        };
        let id = store.insert(vault, &host).unwrap();
        (store, id)
    }

    #[tokio::test]
    async fn only_direct_first_hosts_get_a_badge_and_vpn_off_is_not_dialled() {
        let rt = tokio::runtime::Handle::current();
        let (store, off) = store_with_host(false);
        assert!(states(&store, &[off], true, &rt).is_empty());

        let (store, host) = store_with_host(true);
        let first = states(&store, &[host], true, &rt);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].state, Reach::Checking);
        // 192.0.2.10 is documentation space, not a LAN address, and the
        // network isn't running: "via VPN", without starting it.
        let mut last = first;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            last = states(&store, &[host], true, &rt);
            if last[0].state != Reach::Checking {
                break;
            }
        }
        assert_eq!(last[0].state, Reach::VpnOff);
        assert!(!last[0].lan_untrusted);

        recheck(host);
        assert_eq!(states(&store, &[host], true, &rt)[0].state, Reach::Checking);
    }
}
