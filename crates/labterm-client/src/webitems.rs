//! Web links as items of their own ([`WebLinkItem`], kind `web_link`): a URL, the ways to reach
//! it tried in order, and the certificates it may present. They live in groups like hosts and
//! clusters and belong to no host (docs/WEB_LINKS.md).
//!
//! [`migrate`] turns the older shapes into items once per vault: links on hosts, links a group
//! or tag gave its hosts, and web-only hosts. The apps run it once they show these items.

use std::collections::{HashMap, HashSet};

use labterm_core::acl::VaultRules;
use labterm_core::model::{Entity, Group, Host, Tag, Transport, WebLinkItem, WebRoute};
use labterm_core::store::Store;
use labterm_proto::entities::{
    WEB_LINK_HTTP, WEB_LINK_HTTPS, WEB_ROUTE_DIRECT, WEB_ROUTE_SSH, WEB_ROUTE_VPN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::{clusters, hosts, weblinks};

/// Most routes one link may list.
pub const MAX_ROUTES: usize = 8;
/// Longest URL kept.
const MAX_URL: usize = 2048;
/// Longest label kept.
const MAX_LABEL: usize = 128;

/// Why a link can't go into a restricted group yet.
pub const RESTRICTED_GROUP: &str =
    "Web links can't go into a restricted group yet. Pick another group.";

/// A route as the editor and the tab show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteView {
    pub kind: String,
    pub transport_id: Option<Uuid>,
    pub host_id: Option<Uuid>,
    pub target: Option<String>,
    /// "direct", the VPN network's label, or "via <host>".
    pub label: String,
}

/// A link as lists show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebItemCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub url: String,
    /// Ways in, in the order they're tried; never empty (no route = direct).
    pub routes: Vec<RouteView>,
    pub cert_pins: Vec<String>,
    /// `None` = top level (also for a group that no longer exists).
    pub group_id: Option<Uuid>,
    pub tag_ids: Vec<Uuid>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    pub sort_order: i32,
}

/// What the editor sends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebItemForm {
    pub id: Option<Uuid>,
    /// Vault for a new link (`None` = the personal vault, else the local one).
    pub vault_id: Option<Uuid>,
    pub label: String,
    pub url: String,
    pub routes: Vec<WebRoute>,
    /// `None` keeps the stored pins.
    pub cert_pins: Option<Vec<String>>,
    pub group_id: Option<Uuid>,
    pub tag_ids: Vec<Uuid>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
}

/// Check and tidy a URL: `http` or `https`, a host, no user or password (logins stay in the
/// vault's identities), no fragment. Returns it as stored.
pub fn normalize_url(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.len() > MAX_URL {
        return Err(ClientError::invalid("web link: the address is too long"));
    }
    // `pve.example.com:8006` alone means https.
    let with_scheme = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let mut u = url::Url::parse(&with_scheme)
        .map_err(|_| ClientError::invalid("web link: not a web address"))?;
    if u.scheme() != WEB_LINK_HTTPS && u.scheme() != WEB_LINK_HTTP {
        return Err(ClientError::invalid(
            "web link: use an http or https address",
        ));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(ClientError::invalid("web link: the address needs a host"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(ClientError::invalid(
            "web link: leave the user and password out of the address",
        ));
    }
    u.set_fragment(None);
    Ok(u.to_string())
}

/// The host and port a link's tab may reach: the URL's, and nothing else.
pub fn endpoint(url: &str) -> Result<(String, u16)> {
    let u = url::Url::parse(url).map_err(|_| ClientError::invalid("web link: bad address"))?;
    let host = u
        .host_str()
        .ok_or_else(|| ClientError::invalid("web link: the address needs a host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = u
        .port_or_known_default()
        .ok_or_else(|| ClientError::invalid("web link: the address needs a port"))?;
    Ok((host, port))
}

fn check_routes(store: &Store, vault_id: Uuid, routes: &[WebRoute]) -> Result<Vec<WebRoute>> {
    if routes.len() > MAX_ROUTES {
        return Err(ClientError::invalid(format!(
            "web link: at most {MAX_ROUTES} ways in"
        )));
    }
    let mut out = Vec::with_capacity(routes.len());
    for r in routes {
        let mut r = r.clone();
        match r.kind.as_str() {
            WEB_ROUTE_DIRECT => {
                r.transport_id = None;
                r.host_id = None;
                r.target = None;
            }
            WEB_ROUTE_VPN => {
                let t = r
                    .transport_id
                    .ok_or_else(|| ClientError::invalid("web link: pick the VPN network"))?;
                let e = store
                    .get::<Transport>(t)?
                    .ok_or_else(|| ClientError::invalid("web link: that VPN network is gone"))?;
                if e.vault_id != vault_id {
                    return Err(ClientError::invalid(
                        "web link: the VPN network is in another vault",
                    ));
                }
                r.host_id = None;
                r.target = None;
            }
            WEB_ROUTE_SSH => {
                let h = r
                    .host_id
                    .ok_or_else(|| ClientError::invalid("web link: pick the SSH host"))?;
                let e = store
                    .get::<Host>(h)?
                    .ok_or_else(|| ClientError::invalid("web link: that SSH host is gone"))?;
                if e.vault_id != vault_id {
                    return Err(ClientError::invalid(
                        "web link: the SSH host is in another vault",
                    ));
                }
                r.transport_id = None;
                r.target = r
                    .target
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty());
                if let Some(t) = &r.target
                    && (t.len() > 253 || t.chars().any(|c| c.is_whitespace() || c == '/'))
                {
                    return Err(ClientError::invalid("web link: not a host name"));
                }
            }
            other => {
                return Err(ClientError::invalid(format!(
                    "web link: unknown way in \"{other}\""
                )));
            }
        }
        if !out.contains(&r) {
            out.push(r);
        }
    }
    Ok(out)
}

fn route_view(store: &Store, r: &WebRoute) -> RouteView {
    let label = match r.kind.as_str() {
        WEB_ROUTE_VPN => r
            .transport_id
            .and_then(|t| store.get::<Transport>(t).ok().flatten())
            .map(|t| t.data.label)
            .unwrap_or_else(|| "VPN network (gone)".into()),
        WEB_ROUTE_SSH => {
            let host = r
                .host_id
                .and_then(|h| store.get::<Host>(h).ok().flatten())
                .map(|h| {
                    if h.data.label.is_empty() {
                        h.data.address
                    } else {
                        h.data.label
                    }
                })
                .unwrap_or_else(|| "a host that is gone".into());
            format!("via {host}")
        }
        _ => "direct".into(),
    };
    RouteView {
        kind: r.kind.clone(),
        transport_id: r.transport_id,
        host_id: r.host_id,
        target: r.target.clone(),
        label,
    }
}

fn card(store: &Store, e: &Entity<WebLinkItem>) -> WebItemCard {
    let d = &e.data;
    let mut routes: Vec<RouteView> = d.routes.iter().map(|r| route_view(store, r)).collect();
    if routes.is_empty() {
        routes.push(route_view(
            store,
            &WebRoute {
                kind: WEB_ROUTE_DIRECT.into(),
                ..WebRoute::default()
            },
        ));
    }
    WebItemCard {
        id: e.id,
        vault_id: e.vault_id,
        label: d.label.clone(),
        url: d.url.clone(),
        routes,
        cert_pins: d.cert_pins.clone(),
        group_id: clusters::live_group(store, e.vault_id, d.group_id),
        tag_ids: d.tag_ids.clone(),
        icon: d.icon.clone(),
        color: d.color.clone(),
        notes: d.notes.clone(),
        sort_order: d.sort_order,
    }
}

/// The links of `vault_id`, or of every unlocked vault, in manual order. Links in a group a
/// vault policy hides are left out.
pub fn list(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<WebItemCard>> {
    let vaults: Vec<Uuid> = match vault_id {
        Some(v) => vec![v],
        None => store
            .vaults()?
            .into_iter()
            .filter(|v| v.unlocked)
            .map(|v| v.id)
            .collect(),
    };
    let mut out = Vec::new();
    for v in vaults {
        let rules = VaultRules::load(store, v)?;
        for e in store.list::<WebLinkItem>(Some(v))? {
            if rules.group(e.data.group_id) != Some(labterm_core::acl::Access::None) {
                out.push(card(store, &e));
            }
        }
    }
    out.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });
    Ok(out)
}

pub fn get(store: &Store, id: Uuid) -> Result<WebItemCard> {
    Ok(card(store, &store.require::<WebLinkItem>(id)?))
}

/// What a tab needs to open a link: the host and port the proxy serves,
/// and the routes to try in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkPlan {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub routes: Vec<RouteView>,
    pub cert_pins: Vec<String>,
}

/// The plan for link `id`: what a tab opens and the routes it tries.
pub fn plan(store: &Store, id: Uuid) -> Result<LinkPlan> {
    let c = get(store, id)?;
    let (host, port) = endpoint(&c.url)?;
    Ok(LinkPlan {
        url: c.url,
        host,
        port,
        routes: c.routes,
        cert_pins: c.cert_pins,
    })
}

impl LinkPlan {
    /// What a tab of this link may load: its host on its port.
    pub fn scope(&self) -> weblinks::Scope {
        let mut s = weblinks::Scope::new(&self.host);
        let scheme = if self.url.starts_with("http://") {
            WEB_LINK_HTTP
        } else {
            WEB_LINK_HTTPS
        };
        s.allow(scheme, self.port);
        s
    }

    /// Where an SSH route's host connects on to: its `target`, else the
    /// link's own host.
    pub fn ssh_to<'a>(&'a self, r: &'a RouteView) -> &'a str {
        r.target.as_deref().unwrap_or(&self.host)
    }
}

/// The route a tab goes with, found by [`pick_route`].
#[cfg(feature = "vpn")]
pub struct Picked<C> {
    pub dial: std::sync::Arc<dyn labterm_core::transport::TransportDial>,
    /// For the address bar: `direct`, `NetBird "home"`, `SSH via pve1`.
    pub via: String,
    /// The SSH connection the route goes through, kept open with the tab.
    pub conn: Option<C>,
    /// Connections opened for routes that then didn't answer: close them.
    pub spare: Vec<C>,
}

/// Try `plan`'s routes in order and take the first that reaches the link
/// ([`crate::webproxy::ROUTE_TIMEOUT`] each). An SSH route connects its
/// host with `ssh` first (prompts and all, no time limit), then tries the
/// link through it. The tab keeps the route that answered; a later failure
/// is a reload away from trying again.
#[cfg(feature = "vpn")]
pub async fn pick_route<C, E, F, Fut>(
    store: &std::sync::Arc<Store>,
    plan: &LinkPlan,
    mut ssh: F,
) -> std::result::Result<Picked<C>, (String, Vec<C>)>
where
    F: FnMut(Uuid) -> Fut,
    Fut: std::future::Future<
            Output = std::result::Result<(std::sync::Arc<labterm_core::ssh::SshClient>, C), E>,
        >,
    E: std::fmt::Display,
{
    use std::sync::Arc;

    use labterm_core::transport::TransportDial;

    use crate::webproxy::{DirectDial, ROUTE_TIMEOUT, SshDial};

    let mut tried = Vec::new();
    let mut spare = Vec::new();
    for r in &plan.routes {
        let (dial, conn): (Arc<dyn TransportDial>, Option<C>) = match r.kind.as_str() {
            WEB_ROUTE_VPN => match r
                .transport_id
                .and_then(|t| crate::vpn::transport_dialer(store, t))
            {
                Some(d) => (d, None),
                None => {
                    tried.push(format!("{}: not available here", r.label));
                    continue;
                }
            },
            WEB_ROUTE_SSH => {
                let Some(h) = r.host_id else { continue };
                match ssh(h).await {
                    Ok((client, c)) => {
                        let via = r.label.trim_start_matches("via ");
                        let d: Arc<dyn TransportDial> =
                            Arc::new(SshDial::through(client, via, plan.ssh_to(r)));
                        (d, Some(c))
                    }
                    Err(e) => {
                        tried.push(format!("{}: {e}", r.label));
                        continue;
                    }
                }
            }
            // A web item has no host and so no IP version setting: Auto,
            // both families raced, IPv6 first.
            _ => (
                Arc::new(DirectDial {
                    pin: None,
                    ip_version: Default::default(),
                }) as Arc<dyn TransportDial>,
                None,
            ),
        };
        let reached = tokio::time::timeout(ROUTE_TIMEOUT, dial.dial(&plan.host, plan.port)).await;
        match reached {
            Ok(Ok(_probe)) => {
                return Ok(Picked {
                    via: dial.label(),
                    dial,
                    conn,
                    spare,
                });
            }
            Ok(Err(e)) => tried.push(format!("{}: {e}", r.label)),
            Err(_) => tried.push(format!("{}: no answer", r.label)),
        }
        spare.extend(conn);
    }
    // Nothing reached: the caller closes `spare`.
    let msg = if tried.is_empty() {
        "this link has no route".to_owned()
    } else {
        format!("no route reached it ({})", tried.join("; "))
    };
    Err((msg, spare))
}

fn home_vault(store: &Store) -> Result<Uuid> {
    match store.personal_vault()? {
        Some(p) if p.unlocked => Ok(p.id),
        _ => Ok(store.local_vault()?.id),
    }
}

/// Refuse a link in a restricted group: it would stay under the vault key, so every member
/// would see an address the group is meant to hide.
pub(crate) fn check_group(store: &Store, group_id: Option<Uuid>) -> Result<()> {
    if clusters::group_restricted(store, group_id)? {
        return Err(ClientError::invalid(RESTRICTED_GROUP));
    }
    Ok(())
}

/// Add or edit a link.
pub fn save(store: &Store, form: &WebItemForm) -> Result<WebItemCard> {
    check_group(store, form.group_id)?;
    let (mut d, vault) = match form.id {
        Some(id) => {
            let e = store.require::<WebLinkItem>(id)?;
            (e.data, e.vault_id)
        }
        None => (
            WebLinkItem::default(),
            match form.vault_id {
                Some(v) => v,
                None => home_vault(store)?,
            },
        ),
    };
    d.label = form.label.trim().chars().take(MAX_LABEL).collect();
    if d.label.is_empty() {
        return Err(ClientError::invalid("Give the web link a name."));
    }
    d.url = normalize_url(&form.url)?;
    d.routes = check_routes(store, vault, &form.routes)?;
    if let Some(pins) = &form.cert_pins {
        d.cert_pins = crate::webcert::normalize(pins.clone())?;
    }
    if let Some(g) = form.group_id
        && store.require::<Group>(g)?.vault_id != vault
    {
        return Err(ClientError::invalid("group belongs to another vault"));
    }
    d.group_id = form.group_id;
    d.tag_ids = form.tag_ids.clone();
    d.icon = form.icon.clone();
    d.color = form.color.clone();
    d.notes = form.notes.clone();
    let id = match form.id {
        Some(id) => {
            store.update(id, &d)?;
            id
        }
        None => store.insert(vault, &d)?,
    };
    get(store, id)
}

pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    store.require::<WebLinkItem>(id)?;
    store.delete(id)?;
    Ok(())
}

/// Trust one more certificate key for a link (read over SSH or pasted).
pub fn add_pin(store: &Store, id: Uuid, pin: &str) -> Result<()> {
    let mut e = store.require::<WebLinkItem>(id)?;
    let mut pins = e.data.cert_pins.clone();
    pins.push(pin.to_owned());
    e.data.cert_pins = crate::webcert::normalize(pins)?;
    store.update(id, &e.data)?;
    Ok(())
}

/// [`migrate`] every unlocked vault you can edit; the apps call it before
/// listing links, so links another device or an older app left on hosts
/// move over too. A vault that fails is left for next time.
pub fn migrate_all(store: &Store) -> MigrationReport {
    let mut all = MigrationReport::default();
    for v in store.vaults().unwrap_or_default() {
        if !v.unlocked || !v.role.can_write() {
            continue;
        }
        if let Ok(r) = migrate(store, v.id) {
            all.created += r.created;
            all.hosts_removed += r.hosts_removed;
            all.skipped_hosts.extend(r.skipped_hosts);
        }
    }
    all
}

/// What a migration did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    /// Links written (already there from another device: not counted).
    pub created: u32,
    /// Web-only hosts removed after their links moved.
    pub hosts_removed: u32,
    /// Hosts whose links stayed: in a restricted group, or hidden from you.
    pub skipped_hosts: Vec<Uuid>,
}

/// Same id on every device for the same host and port, so two devices migrating at once write
/// the same items instead of two copies.
fn migrated_id(host_id: Uuid, scheme: &str, port: u16) -> Uuid {
    let mut h = Sha256::new();
    h.update(b"labterm/web_link/v1\0");
    h.update(host_id.as_bytes());
    h.update(scheme.as_bytes());
    h.update(port.to_be_bytes());
    let digest = h.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_random_bytes(bytes).into_uuid()
}

fn host_label(h: &Entity<Host>) -> String {
    if h.data.label.is_empty() {
        h.data.address.clone()
    } else {
        h.data.label.clone()
    }
}

/// Turn the web links of `vault_id` into [`WebLinkItem`]s, once:
///
/// - each link a host has (its own, and those its groups and tags give it) becomes an item in
///   the host's group, with the host's tags; a group's or tag's link becomes one item per host;
/// - a link that went through SSH goes through the host to `localhost`; any other first tries
///   the host's own way (its VPN network, else direct), then through the host itself;
/// - a web-only host's links take its Web section's way in, its icon and colour, and the host
///   goes once it has no other section.
///
/// The old lists are emptied afterwards. Hosts in a restricted group, and hosts hidden from
/// you, keep their links (see [`MigrationReport::skipped_hosts`]), and so do the groups and
/// tags they inherit from. Running it again changes nothing.
pub fn migrate(store: &Store, vault_id: Uuid) -> Result<MigrationReport> {
    let vault = store.vault(vault_id)?;
    if !vault.unlocked {
        return Err(ClientError::invalid("unlock the vault first"));
    }
    if !vault.role.can_write() {
        return Err(ClientError::invalid(
            "moving web links needs edit rights in this vault",
        ));
    }
    let rules = VaultRules::load(store, vault_id)?;
    let mut report = MigrationReport::default();
    let hosts_all: Vec<Entity<Host>> = store.list(Some(vault_id))?;
    let mut keep_groups: HashSet<Uuid> = HashSet::new();
    let mut keep_tags: HashSet<Uuid> = HashSet::new();
    let groups: Vec<Entity<Group>> = store.list(Some(vault_id))?;
    let parents: HashMap<Uuid, Option<Uuid>> =
        groups.iter().map(|g| (g.id, g.data.parent_id)).collect();

    for h in &hosts_all {
        let r = store.resolve_host(h.id)?;
        if r.web_links.is_empty() && h.data.web.is_none() {
            continue;
        }
        let restricted = store.row(h.id)?.is_some_and(|r| r.collection_id.is_some());
        if restricted || !rules.host_visible(h) {
            report.skipped_hosts.push(h.id);
            // Its groups and tags keep their links for it.
            let mut g = h.data.group_id;
            let mut hops = 0;
            while let Some(gid) = g {
                if !keep_groups.insert(gid) || hops > parents.len() {
                    break;
                }
                g = parents.get(&gid).copied().flatten();
                hops += 1;
            }
            keep_tags.extend(store.host_tag_ids(h)?);
            continue;
        }
        let web_only = hosts::is_web_only(&h.data);
        let tag_ids = store.host_tag_ids(h)?;
        let own_way: Vec<WebRoute> = if web_only {
            let web = h.data.web.clone().unwrap_or_default();
            match (web.via_host_id, web.transport_id) {
                (Some(via), _) => vec![WebRoute {
                    kind: WEB_ROUTE_SSH.into(),
                    host_id: Some(via),
                    ..WebRoute::default()
                }],
                (None, Some(t)) => vec![WebRoute {
                    kind: WEB_ROUTE_VPN.into(),
                    transport_id: Some(t),
                    ..WebRoute::default()
                }],
                (None, None) => Vec::new(),
            }
        } else {
            let first = match &r.transport {
                Some(t) => WebRoute {
                    kind: WEB_ROUTE_VPN.into(),
                    transport_id: Some(t.id),
                    ..WebRoute::default()
                },
                None => WebRoute {
                    kind: WEB_ROUTE_DIRECT.into(),
                    ..WebRoute::default()
                },
            };
            vec![
                first,
                WebRoute {
                    kind: WEB_ROUTE_SSH.into(),
                    host_id: Some(h.id),
                    ..WebRoute::default()
                },
            ]
        };
        for (i, l) in r.web_links.iter().enumerate() {
            let id = migrated_id(h.id, &l.scheme, l.port);
            if store.row(id)?.is_some() {
                continue;
            }
            let routes = if l.via_ssh && !web_only {
                vec![WebRoute {
                    kind: WEB_ROUTE_SSH.into(),
                    host_id: Some(h.id),
                    target: Some("localhost".into()),
                    ..WebRoute::default()
                }]
            } else {
                own_way.clone()
            };
            let link_label = if l.label.is_empty() {
                format!("{} {}", l.scheme, l.port)
            } else {
                l.label.clone()
            };
            let label = if web_only && r.web_links.len() == 1 {
                host_label(h)
            } else {
                format!("{} · {link_label}", host_label(h))
            };
            let item = WebLinkItem {
                label,
                url: weblinks::url(&h.data.address, l),
                routes,
                cert_pins: l.cert_pins.clone(),
                group_id: h.data.group_id,
                tag_ids: tag_ids.clone(),
                icon: if web_only { h.data.icon.clone() } else { None },
                color: if web_only { h.data.color.clone() } else { None },
                notes: if web_only && i == 0 {
                    h.data.notes.clone()
                } else {
                    String::new()
                },
                sort_order: h.data.sort_order,
            };
            store.put_with_id(vault_id, id, &item)?;
            report.created += 1;
        }
        if web_only {
            hosts::delete(store, h.id)?;
            report.hosts_removed += 1;
        } else if !h.data.web_links.is_empty() || h.data.web.is_some() {
            let mut d = h.data.clone();
            d.web_links.clear();
            d.web = None;
            store.update(h.id, &d)?;
        }
    }
    for g in groups {
        if !g.data.web_links.is_empty() && !keep_groups.contains(&g.id) {
            let mut d = g.data;
            d.web_links.clear();
            store.update(g.id, &d)?;
        }
    }
    for t in store.list::<Tag>(Some(vault_id))? {
        if !t.data.web_links.is_empty() && !keep_tags.contains(&t.id) {
            let mut d = t.data;
            d.web_links.clear();
            store.update(t.id, &d)?;
        }
    }
    // A cluster's Grafana button pointed at a host's link: now its item.
    for mut c in store.list::<labterm_core::model::Cluster>(Some(vault_id))? {
        let mut changed = false;
        for t in &mut c.data.tools {
            let (Some(h), Some(port)) = (t.host_id, t.link_port) else {
                continue;
            };
            let scheme = if t.link_scheme.is_empty() {
                WEB_LINK_HTTPS
            } else {
                t.link_scheme.as_str()
            };
            let id = migrated_id(h, scheme, port);
            if store.get::<WebLinkItem>(id)?.is_some() {
                t.web_link_id = Some(id);
                t.host_id = None;
                t.link_scheme.clear();
                t.link_port = None;
                changed = true;
            }
        }
        if changed {
            store.update(c.id, &c.data)?;
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::{HostWeb, SshConfig, WebLink};

    use super::*;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).expect("store")
    }

    #[cfg(feature = "vpn")]
    #[tokio::test]
    async fn pick_route_takes_the_first_that_answers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { while l.accept().await.is_ok() {} });
        let store = std::sync::Arc::new(store());
        let route = |kind: &str, host: Option<Uuid>| RouteView {
            kind: kind.into(),
            transport_id: None,
            host_id: host,
            target: None,
            label: kind.into(),
        };
        let plan = LinkPlan {
            url: format!("http://127.0.0.1:{port}/"),
            host: "127.0.0.1".into(),
            port,
            routes: vec![
                route(WEB_ROUTE_VPN, None),
                route(WEB_ROUTE_SSH, Some(Uuid::new_v4())),
                route(WEB_ROUTE_DIRECT, None),
            ],
            cert_pins: vec![],
        };
        let mut asked = 0;
        let picked = pick_route(&store, &plan, |_| {
            asked += 1;
            async { Err::<(std::sync::Arc<labterm_core::ssh::SshClient>, ()), _>("no login") }
        })
        .await
        .map_err(|(e, _)| e)
        .unwrap();
        assert_eq!(asked, 1);
        assert_eq!(picked.via, "direct");
        assert!(picked.conn.is_none());
        assert!(plan.scope().allows_str(&plan.url));

        let only_vpn = LinkPlan {
            routes: vec![route(WEB_ROUTE_VPN, None)],
            ..plan
        };
        let (e, spare) = pick_route(&store, &only_vpn, |_| async {
            Err::<(std::sync::Arc<labterm_core::ssh::SshClient>, ()), _>("unused")
        })
        .await
        .err()
        .unwrap();
        assert!(e.contains("not available here"), "{e}");
        assert!(spare.is_empty());
    }

    fn link(port: u16, via_ssh: bool) -> WebLink {
        WebLink {
            label: if port == 8006 {
                "Proxmox".into()
            } else {
                String::new()
            },
            scheme: WEB_LINK_HTTPS.into(),
            port,
            via_ssh,
            cert_pins: vec![format!("sha256/{}", "A".repeat(43) + "=")],
            ..WebLink::default()
        }
    }

    #[test]
    fn urls_are_checked_and_tidied() {
        assert_eq!(
            normalize_url("pve.example.com:8006").unwrap(),
            "https://pve.example.com:8006/"
        );
        assert_eq!(
            normalize_url(" http://192.0.2.1/ui#x ").unwrap(),
            "http://192.0.2.1/ui"
        );
        assert!(normalize_url("ftp://example.com").is_err());
        assert!(normalize_url("https://admin:pw@example.com").is_err());
        assert!(normalize_url("javascript:alert(1)").is_err());
        assert_eq!(
            endpoint("https://[2001:db8::1]:8443/").unwrap(),
            ("2001:db8::1".to_owned(), 8443)
        );
        assert_eq!(
            endpoint("http://nas.example.com/").unwrap(),
            ("nas.example.com".to_owned(), 80)
        );
    }

    #[test]
    fn save_checks_routes_and_lists_in_order() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let bastion = s
            .insert(
                v,
                &Host {
                    label: "bastion".into(),
                    address: "bastion.example.com".into(),
                    ..Host::default()
                },
            )
            .unwrap();
        let form = WebItemForm {
            vault_id: Some(v),
            label: "Grafana".into(),
            url: "https://grafana.example.com".into(),
            routes: vec![
                WebRoute {
                    kind: WEB_ROUTE_DIRECT.into(),
                    host_id: Some(bastion),
                    ..WebRoute::default()
                },
                WebRoute {
                    kind: WEB_ROUTE_SSH.into(),
                    host_id: Some(bastion),
                    ..WebRoute::default()
                },
            ],
            ..WebItemForm::default()
        };
        let c = save(&s, &form).unwrap();
        assert_eq!(c.url, "https://grafana.example.com/");
        assert_eq!(c.routes.len(), 2);
        assert_eq!(c.routes[0].host_id, None, "direct drops stray ids");
        assert_eq!(c.routes[1].label, "via bastion");

        let bad = WebItemForm {
            routes: vec![WebRoute {
                kind: WEB_ROUTE_SSH.into(),
                ..WebRoute::default()
            }],
            ..form.clone()
        };
        assert!(save(&s, &bad).is_err());
        let gone = WebItemForm {
            routes: vec![WebRoute {
                kind: WEB_ROUTE_VPN.into(),
                transport_id: Some(Uuid::new_v4()),
                ..WebRoute::default()
            }],
            ..form.clone()
        };
        assert!(save(&s, &gone).is_err());

        let none = save(
            &s,
            &WebItemForm {
                label: "NAS".into(),
                url: "http://192.0.2.5".into(),
                routes: vec![],
                ..form
            },
        )
        .unwrap();
        assert_eq!(none.routes[0].kind, WEB_ROUTE_DIRECT);
        assert_eq!(list(&s, Some(v)).unwrap().len(), 2);
    }

    #[test]
    fn migrate_moves_every_shape_once() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let g = s
            .insert(
                v,
                &Group {
                    label: "lab".into(),
                    web_links: vec![link(9090, false)],
                    ..Group::default()
                },
            )
            .unwrap();
        let transport = s
            .insert(
                v,
                &Transport {
                    label: "home".into(),
                    provider: "netbird".into(),
                    ..Transport::default()
                },
            )
            .unwrap();
        let cfg = s
            .insert(
                v,
                &SshConfig {
                    transport_id: Some(transport),
                    ..SshConfig::default()
                },
            )
            .unwrap();
        let pve = s
            .insert(
                v,
                &Host {
                    label: "pve".into(),
                    address: "pve.example.com".into(),
                    group_id: Some(g),
                    ssh_config_id: Some(cfg),
                    web_links: vec![link(8006, false), link(8443, true)],
                    ..Host::default()
                },
            )
            .unwrap();
        let bastion = s
            .insert(
                v,
                &Host {
                    label: "bastion".into(),
                    address: "bastion.example.com".into(),
                    ssh_config_id: Some(s.insert(v, &SshConfig::default()).unwrap()),
                    ..Host::default()
                },
            )
            .unwrap();
        let nas = s
            .insert(
                v,
                &Host {
                    label: "nas".into(),
                    address: "192.0.2.5".into(),
                    color: Some("#336699".into()),
                    web: Some(HostWeb {
                        via_host_id: Some(bastion),
                        ..HostWeb::default()
                    }),
                    web_links: vec![link(5001, false)],
                    ..Host::default()
                },
            )
            .unwrap();
        let k3s = s
            .insert(
                v,
                &labterm_core::model::Cluster {
                    label: "k3s".into(),
                    tools: vec![labterm_core::model::ClusterTool {
                        kind: "grafana".into(),
                        host_id: Some(pve),
                        link_scheme: "https".into(),
                        link_port: Some(8006),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
            )
            .unwrap();

        let report = migrate(&s, v).unwrap();
        assert_eq!(report.created, 4, "pve 8006 + 8443 + group 9090, nas 5001");
        // The cluster's Grafana button now opens the item.
        let tool = s
            .require::<labterm_core::model::Cluster>(k3s)
            .unwrap()
            .data
            .tools[0]
            .clone();
        assert_eq!(tool.web_link_id, Some(migrated_id(pve, "https", 8006)));
        assert_eq!(tool.host_id, None);
        assert_eq!(report.hosts_removed, 1);
        assert!(report.skipped_hosts.is_empty());

        let items = list(&s, Some(v)).unwrap();
        let by = |l: &str| items.iter().find(|i| i.label == l).unwrap();
        let p = by("pve · Proxmox");
        assert_eq!(p.url, "https://pve.example.com:8006/");
        assert_eq!(p.group_id, Some(g));
        assert_eq!(p.routes[0].kind, WEB_ROUTE_VPN);
        assert_eq!(p.routes[0].transport_id, Some(transport));
        assert_eq!(p.routes[1].kind, WEB_ROUTE_SSH);
        assert_eq!(p.routes[1].host_id, Some(pve));
        assert_eq!(p.cert_pins.len(), 1);
        let tunnel = by("pve · https 8443");
        assert_eq!(tunnel.routes.len(), 1);
        assert_eq!(tunnel.routes[0].target.as_deref(), Some("localhost"));
        assert!(items.iter().any(|i| i.label == "pve · https 9090"));
        let n = by("nas");
        assert_eq!(n.url, "https://192.0.2.5:5001/");
        assert_eq!(n.routes[0].host_id, Some(bastion));
        assert_eq!(n.color.as_deref(), Some("#336699"));

        assert!(s.get::<Host>(nas).unwrap().is_none());
        assert!(s.require::<Host>(pve).unwrap().data.web_links.is_empty());
        assert!(s.require::<Group>(g).unwrap().data.web_links.is_empty());

        // Again: nothing new.
        let again = migrate(&s, v).unwrap();
        assert_eq!(again.created, 0);
        assert_eq!(list(&s, Some(v)).unwrap().len(), 4);
    }

    #[test]
    fn migrated_ids_are_the_same_everywhere() {
        let h = Uuid::new_v4();
        assert_eq!(migrated_id(h, "https", 8006), migrated_id(h, "https", 8006));
        assert_ne!(migrated_id(h, "https", 8006), migrated_id(h, "http", 8006));
        // Labterm Web derives the same id (backend/webitems.ts `migratedId`).
        let fixed = Uuid::parse_str("0b2c8a4e-6f1d-4c3a-9e57-2d8b1f0a6c93").unwrap();
        assert_eq!(
            migrated_id(fixed, "https", 8006).to_string(),
            "2b7ab305-ac84-4128-a651-1a40adc67ca2"
        );
    }
}
