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
//!
//! Each check's round trips are also kept, in memory only, for the last
//! [`STATS_WINDOW`], so the badge can show min, average, max and loss per
//! path ([`PathStats`]). That adds no traffic: it is the same ping.

use std::collections::{HashMap, HashSet, VecDeque};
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
/// How far back the round-trip statistics reach. Kept in memory only: they
/// start fresh when the app restarts.
pub const STATS_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Upper bound on samples per path, so a list left open for a long time
/// with a short [`TTL`] can't grow without end (an hour at one check every
/// 5 s is 720).
const STATS_MAX_SAMPLES: usize = 1000;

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
    /// Ping round trip of the LAN address that answered, in microseconds
    /// (LAN answers are often well under a millisecond).
    pub lan_us: Option<u64>,
    /// Round-trip statistics per path over the last [`STATS_WINDOW`]; a
    /// path shows up once it was tried at least once.
    pub stats: Vec<PathStats>,
}

/// Which way a ping went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    /// To the host's LAN addresses, from this device.
    Lan,
    /// Through the host's VPN network.
    Vpn,
}

/// Round trips on one path over the window. Times are microseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathStats {
    pub path: PathKind,
    /// Checks on this path in the window.
    pub sent: u32,
    /// Of those, how many answered.
    pub answered: u32,
    /// Lost checks in percent, rounded.
    pub loss_percent: u32,
    pub min_us: Option<u64>,
    pub avg_us: Option<u64>,
    pub max_us: Option<u64>,
    /// Seconds the samples cover, from the oldest to now.
    pub window_secs: u64,
}

/// One check on one path: `None` = no answer in time.
#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    rtt_us: Option<u64>,
}

/// The samples of one host. Reset when the address, port or network
/// changes, since the old numbers were for another target.
#[derive(Default)]
struct History {
    target: Option<(String, u16, Uuid)>,
    paths: HashMap<PathKind, VecDeque<Sample>>,
}

impl History {
    fn record(&mut self, target: (String, u16, Uuid), path: PathKind, sample: Sample) {
        if self.target.as_ref() != Some(&target) {
            self.target = Some(target);
            self.paths.clear();
        }
        let q = self.paths.entry(path).or_default();
        q.push_back(sample);
        while q.len() > STATS_MAX_SAMPLES {
            q.pop_front();
        }
        prune(q, sample.at);
    }

    fn stats(&mut self, now: Instant) -> Vec<PathStats> {
        let mut out = Vec::new();
        for path in [PathKind::Lan, PathKind::Vpn] {
            if let Some(q) = self.paths.get_mut(&path) {
                prune(q, now);
                if let Some(s) = path_stats(path, q, now) {
                    out.push(s);
                }
            }
        }
        out
    }
}

fn prune(q: &mut VecDeque<Sample>, now: Instant) {
    while q
        .front()
        .is_some_and(|s| now.saturating_duration_since(s.at) > STATS_WINDOW)
    {
        q.pop_front();
    }
}

fn path_stats(path: PathKind, q: &VecDeque<Sample>, now: Instant) -> Option<PathStats> {
    let first = q.front()?;
    let rtts: Vec<u64> = q.iter().filter_map(|s| s.rtt_us).collect();
    let sent = q.len() as u32;
    let answered = rtts.len() as u32;
    let lost = sent - answered;
    Some(PathStats {
        path,
        sent,
        answered,
        loss_percent: (lost * 100 + sent / 2) / sent,
        min_us: rtts.iter().copied().min(),
        avg_us: (!rtts.is_empty())
            .then(|| (rtts.iter().sum::<u64>() + answered as u64 / 2) / answered as u64),
        max_us: rtts.iter().copied().max(),
        window_secs: now.saturating_duration_since(first.at).as_secs(),
    })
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
    lan_us: Option<u64>,
    /// What this check adds to the statistics: `None` for a path that
    /// wasn't tried (no LAN address to ping, network not running).
    lan_sample: Option<Option<u64>>,
    vpn_sample: Option<Option<u64>>,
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
    history: HashMap<Uuid, History>,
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
            let target = (p.key.address.clone(), p.key.port, p.key.network);
            let stats = match cache.history.get_mut(&id) {
                Some(h) if h.target.as_ref() == Some(&target) => h.stats(Instant::now()),
                _ => Vec::new(),
            };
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
                    lan_us: f.lan_us,
                    stats,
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
                    lan_us: None,
                    stats,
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
                let at = Instant::now();
                let target = (p.key.address.clone(), p.key.port, p.key.network);
                let history = cache.history.entry(id).or_default();
                for (path, sample) in [
                    (PathKind::Lan, found.lan_sample),
                    (PathKind::Vpn, found.vpn_sample),
                ] {
                    if let Some(rtt_us) = sample {
                        history.record(target.clone(), path, Sample { at, rtt_us });
                    }
                }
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
        lan_us: None,
        lan_sample: None,
        vpn_sample: None,
    };
    if !lan.is_empty() {
        // Lost unless an address answers below.
        found.lan_sample = Some(None);
    }
    // All LAN addresses at once: a name with a dead address first (split
    // DNS, an old IPv6 lease) would otherwise cost a timeout per address.
    let mut pings = tokio::task::JoinSet::new();
    for ip in lan {
        pings.spawn(async move {
            labterm_ping::ping(ip, LAN_PING_TIMEOUT)
                .await
                .map(|rtt| (ip, rtt))
        });
    }
    while let Some(done) = pings.join_next().await {
        if let Ok(Ok((ip, rtt))) = done {
            let us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
            found.state = Reach::Lan;
            found.lan_address = Some(std::net::SocketAddr::new(ip, p.key.port).to_string());
            found.lan_us = Some(us);
            found.lan_sample = Some(Some(us));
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
            found.vpn_sample = Some(Some(ms.saturating_mul(1000)));
        }
        Some(Err(e)) => {
            found.state = Reach::Unreachable;
            found.error = Some(e);
            found.vpn_sample = Some(None);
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

    fn at(base: Instant, secs: u64) -> Instant {
        base + Duration::from_secs(secs)
    }

    #[test]
    fn stats_count_min_avg_max_and_loss() {
        let base = Instant::now();
        let target = ("192.0.2.10".to_owned(), 22, Uuid::nil());
        let mut h = History::default();
        for (i, rtt) in [Some(1000), None, Some(3000), Some(2000)]
            .into_iter()
            .enumerate()
        {
            h.record(
                target.clone(),
                PathKind::Lan,
                Sample {
                    at: at(base, i as u64 * 30),
                    rtt_us: rtt,
                },
            );
        }
        let s = h.stats(at(base, 100));
        assert_eq!(s.len(), 1);
        let lan = &s[0];
        assert_eq!(lan.path, PathKind::Lan);
        assert_eq!((lan.sent, lan.answered, lan.loss_percent), (4, 3, 25));
        assert_eq!(
            (lan.min_us, lan.avg_us, lan.max_us),
            (Some(1000), Some(2000), Some(3000))
        );
        assert_eq!(lan.window_secs, 100);
    }

    #[test]
    fn stats_all_lost_has_no_round_trip() {
        let base = Instant::now();
        let mut h = History::default();
        let target = ("192.0.2.10".to_owned(), 22, Uuid::nil());
        for i in 0..3 {
            h.record(
                target.clone(),
                PathKind::Vpn,
                Sample {
                    at: at(base, i),
                    rtt_us: None,
                },
            );
        }
        let s = &h.stats(at(base, 3))[0];
        assert_eq!(s.path, PathKind::Vpn);
        assert_eq!((s.sent, s.answered, s.loss_percent), (3, 0, 100));
        assert_eq!((s.min_us, s.avg_us, s.max_us), (None, None, None));
    }

    #[test]
    fn stats_drop_samples_older_than_the_window() {
        let base = Instant::now();
        let mut h = History::default();
        let target = ("192.0.2.10".to_owned(), 22, Uuid::nil());
        h.record(
            target.clone(),
            PathKind::Lan,
            Sample {
                at: base,
                rtt_us: None,
            },
        );
        h.record(
            target.clone(),
            PathKind::Lan,
            Sample {
                at: at(base, STATS_WINDOW.as_secs()),
                rtt_us: Some(500),
            },
        );
        let s = &h.stats(at(base, STATS_WINDOW.as_secs() + 1))[0];
        assert_eq!((s.sent, s.answered, s.loss_percent), (1, 1, 0));
        // Nothing left once the window has passed the last one too.
        assert!(h.stats(at(base, 3 * STATS_WINDOW.as_secs())).is_empty());
    }

    #[test]
    fn stats_restart_when_the_target_changes() {
        let base = Instant::now();
        let mut h = History::default();
        let sample = Sample {
            at: base,
            rtt_us: Some(700),
        };
        h.record(
            ("192.0.2.10".into(), 22, Uuid::nil()),
            PathKind::Lan,
            sample,
        );
        h.record(
            ("192.0.2.11".into(), 22, Uuid::nil()),
            PathKind::Lan,
            sample,
        );
        let s = &h.stats(base)[0];
        assert_eq!(s.sent, 1);
        assert_eq!(h.target.as_ref().map(|t| t.0.as_str()), Some("192.0.2.11"));
    }

    #[test]
    fn stats_keep_at_most_the_sample_cap() {
        let base = Instant::now();
        let mut h = History::default();
        let target = ("192.0.2.10".to_owned(), 22, Uuid::nil());
        for _ in 0..STATS_MAX_SAMPLES + 10 {
            h.record(
                target.clone(),
                PathKind::Lan,
                Sample {
                    at: base,
                    rtt_us: Some(1),
                },
            );
        }
        assert_eq!(h.stats(base)[0].sent as usize, STATS_MAX_SAMPLES);
    }
}
