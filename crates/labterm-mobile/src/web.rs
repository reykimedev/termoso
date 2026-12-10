//! Browser tabs for host web links (`labterm_client::weblinks`) on Android.
//!
//! A [`WebTab`] runs a loopback proxy (`labterm_client::webproxy`) that only
//! reaches one host's link ports, the way the host's SSH connection goes:
//! LAN, VPN network, direct, or through SSH. The app's WebView sends its
//! traffic there (AndroidX `ProxyController`) and asks [`WebTab::allows`]
//! before it follows a link, so a page cannot take the tab anywhere else.

use std::sync::{Arc, Mutex};

use labterm_client::webitems::{self, LinkPlan, RouteView, WebItemCard, WebItemForm};
use labterm_client::weblinks::{self, Owner, Scope, WebLinkView};
use labterm_client::webproxy::{self, SshDial, Target, WebProxy};
use labterm_core::model::{ResolvedHost, WebLink, WebRoute};
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::dto::{parse_id, parse_opt_id};
use crate::error::{MobileError, Result};
use crate::settings::MobileSettings;

/// A web link as menus and editors show it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebLinkItem {
    /// Label, or `scheme port` when it has none (empty in an editor row).
    pub label: String,
    /// `https` or `http`.
    pub scheme: String,
    pub port: u16,
    /// Starts with `/`; empty for the root.
    pub path: String,
    pub via_ssh: bool,
    /// Only in an editor: hides the inherited link on this scheme and port.
    pub hidden: bool,
    /// What the tab loads; empty in an editor.
    pub url: String,
    /// Only in an editor: server keys trusted on this port although the
    /// device doesn't trust their certificate (`sha256/…`).
    pub cert_pins: Vec<String>,
}

/// One way to a web link item: `direct`, `vpn` or `ssh`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebRouteItem {
    pub kind: String,
    /// `vpn`: the VPN network.
    pub transport_id: Option<String>,
    /// `ssh`: the host whose connection it goes through.
    pub host_id: Option<String>,
    /// `ssh`: where that host connects on to (`localhost`); empty = the link's host.
    pub target: Option<String>,
    /// "direct", the network's name or "via <host>" (ignored when saving).
    pub label: String,
}

/// A web link item (vault kind `web_link`) as lists show it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebItem {
    pub id: String,
    pub vault_id: String,
    pub label: String,
    pub url: String,
    /// Tried in order; never empty (no route = direct).
    pub routes: Vec<WebRouteItem>,
    pub cert_pins: Vec<String>,
    pub group_id: Option<String>,
    pub tag_ids: Vec<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    pub sort_order: i32,
}

/// What the web link editor saves.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebItemDraft {
    /// `None` adds a link.
    pub id: Option<String>,
    /// For a new link; `None` = the personal vault, else the local one.
    pub vault_id: Option<String>,
    pub label: String,
    pub url: String,
    pub routes: Vec<WebRouteItem>,
    /// `None` keeps the stored pins.
    pub cert_pins: Option<Vec<String>>,
    pub group_id: Option<String>,
    pub tag_ids: Vec<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
}

impl From<RouteView> for WebRouteItem {
    fn from(r: RouteView) -> Self {
        Self {
            kind: r.kind,
            transport_id: r.transport_id.map(|u| u.to_string()),
            host_id: r.host_id.map(|u| u.to_string()),
            target: r.target,
            label: r.label,
        }
    }
}

impl From<WebItemCard> for WebItem {
    fn from(c: WebItemCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            label: c.label,
            url: c.url,
            routes: c.routes.into_iter().map(Into::into).collect(),
            cert_pins: c.cert_pins,
            group_id: c.group_id.map(|u| u.to_string()),
            tag_ids: c.tag_ids.iter().map(|u| u.to_string()).collect(),
            icon: c.icon,
            color: c.color,
            notes: c.notes,
            sort_order: c.sort_order,
        }
    }
}

/// Web link items; links still on hosts move over first.
pub(crate) fn items(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<WebItem>> {
    webitems::migrate_all(store);
    Ok(webitems::list(store, vault_id)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn item_save(store: &Store, d: WebItemDraft) -> Result<WebItem> {
    let mut routes = Vec::new();
    for r in d.routes {
        routes.push(WebRoute {
            kind: r.kind,
            transport_id: parse_opt_id(&r.transport_id)?,
            host_id: parse_opt_id(&r.host_id)?,
            target: r.target.filter(|t| !t.trim().is_empty()),
        });
    }
    let mut tag_ids = Vec::new();
    for t in &d.tag_ids {
        tag_ids.push(parse_id(t)?);
    }
    let form = WebItemForm {
        id: parse_opt_id(&d.id)?,
        vault_id: parse_opt_id(&d.vault_id)?,
        label: d.label,
        url: d.url,
        routes,
        cert_pins: d.cert_pins,
        group_id: parse_opt_id(&d.group_id)?,
        tag_ids,
        icon: d.icon,
        color: d.color,
        notes: d.notes,
    };
    Ok(webitems::save(store, &form)?.into())
}

pub(crate) fn item_delete(store: &Store, id: &str) -> Result<()> {
    Ok(webitems::delete(store, parse_id(id)?)?)
}

/// A certificate as the pin dialog shows it (`labterm_client::webcert`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebCertItem {
    pub pin: String,
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    pub fingerprint: String,
}

impl From<labterm_client::webcert::CertInfo> for WebCertItem {
    fn from(c: labterm_client::webcert::CertInfo) -> Self {
        Self {
            pin: c.pin,
            subject: c.subject,
            issuer: c.issuer,
            names: c.names,
            not_before: c.not_before,
            not_after: c.not_after,
            self_signed: c.self_signed,
            fingerprint: c.fingerprint,
        }
    }
}

impl From<WebLinkView> for WebLinkItem {
    fn from(v: WebLinkView) -> Self {
        Self {
            label: v.label,
            scheme: v.scheme,
            port: v.port,
            path: v.path,
            via_ssh: v.via_ssh,
            hidden: false,
            url: v.url,
            cert_pins: Vec::new(),
        }
    }
}

impl From<WebLink> for WebLinkItem {
    fn from(l: WebLink) -> Self {
        Self {
            label: l.label,
            scheme: l.scheme,
            port: l.port,
            path: l.path,
            via_ssh: l.via_ssh,
            hidden: l.hidden,
            url: String::new(),
            cert_pins: l.cert_pins,
        }
    }
}

impl From<WebLinkItem> for WebLink {
    fn from(i: WebLinkItem) -> Self {
        Self {
            label: i.label,
            scheme: i.scheme,
            port: i.port,
            path: i.path,
            via_ssh: i.via_ssh,
            hidden: i.hidden,
            cert_pins: i.cert_pins,
        }
    }
}

/// Whose list an editor shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WebLinkOwnerKind {
    Host,
    Group,
    Tag,
}

pub(crate) fn owner(kind: WebLinkOwnerKind, id: &str) -> Result<Owner> {
    let id = parse_id(id)?;
    Ok(match kind {
        WebLinkOwnerKind::Host => Owner::Host(id),
        WebLinkOwnerKind::Group => Owner::Group(id),
        WebLinkOwnerKind::Tag => Owner::Tag(id),
    })
}

/// A web UI "Find web UIs" saw answer.
#[derive(Debug, Clone, uniffi::Record)]
pub struct WebFoundItem {
    pub port: u16,
    pub scheme: String,
    /// Suggested label (`Proxmox VE`), often empty.
    pub label: String,
}

pub(crate) fn effective(store: &Store, host_id: Uuid) -> Result<Vec<WebLinkItem>> {
    Ok(weblinks::effective(store, host_id)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn own(store: &Store, owner: Owner) -> Result<Vec<WebLinkItem>> {
    Ok(weblinks::own(store, owner)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn save(
    store: &Store,
    owner: Owner,
    links: Vec<WebLinkItem>,
) -> Result<Vec<WebLinkItem>> {
    let links = links.into_iter().map(Into::into).collect();
    Ok(weblinks::set(store, owner, links)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) async fn find(store: Arc<Store>, host_id: Uuid) -> Result<Vec<WebFoundItem>> {
    let address = store.resolve_host(host_id)?.host.data.address;
    let dial = webproxy::host_dialer(&store, host_id).await?;
    Ok(webproxy::find(dial, &address, weblinks::COMMON_PORTS)
        .await
        .into_iter()
        .map(|f| WebFoundItem {
            port: f.port,
            scheme: f.scheme,
            label: f.label,
        })
        .collect())
}

/// Where a tab is in its life.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum WebTabState {
    /// Getting a way to the host; `stage` only while SSH connects.
    Connecting {
        detail: String,
        stage: ConnectStage,
        hop: Option<String>,
    },
    /// Point the WebView at `127.0.0.1:proxy_port` and load `url`.
    Ready {
        proxy_port: u16,
        /// The proxy's own credential: answer its 407 challenge (realm
        /// `proxy_realm`, from `127.0.0.1:proxy_port`) with it, and no
        /// other challenge. Other apps can reach the port but not this.
        proxy_user: String,
        proxy_password: String,
        proxy_realm: String,
        url: String,
        label: String,
        /// `LAN`, `direct`, `NetBird "home"`, `SSH`.
        via: String,
    },
    Failed {
        kind: String,
        message: String,
    },
    Closed,
}

/// Callbacks into Kotlin, from Rust worker threads.
#[uniffi::export(with_foreign)]
pub trait WebTabListener: Send + Sync {
    fn on_state(&self, state: WebTabState);
    /// Answer with [`WebTab::answer`] using the same `prompt_id`.
    fn on_prompt(&self, prompt_id: u64, request: PromptRequest);
}

struct TabUi {
    listener: Arc<dyn WebTabListener>,
    state: Arc<Mutex<WebTabState>>,
}

impl ConnectUi for TabUi {
    fn phase(&self, stage: ConnectStage, hop: Option<String>) {
        let state = WebTabState::Connecting {
            detail: stage_label(&stage, hop.as_deref()),
            stage,
            hop,
        };
        *self.state.lock().expect("state poisoned") = state.clone();
        self.listener.on_state(state);
    }

    fn prompt(&self, prompt_id: u64, request: PromptRequest) {
        self.listener.on_prompt(prompt_id, request);
    }
}

/// A web link item's tab: its plan and the SSH route the connection is for.
struct ItemLive {
    id: Uuid,
    plan: LinkPlan,
    ssh_route: Option<RouteView>,
}

struct Live {
    /// Set for a web link item's tab; host fields below are unused then.
    item: Option<ItemLive>,
    _proxy: WebProxy,
    scope: Scope,
    ssh: Option<(Arc<SshClient>, Vec<Arc<SshClient>>)>,
    /// For reading a certificate over SSH and pinning it.
    store: Arc<Store>,
    settings: MobileSettings,
    host_id: Uuid,
    vault_id: Option<Uuid>,
    address: String,
    /// The Web section's "through SSH host".
    via: Option<(Uuid, String)>,
}

struct Inner {
    conn: Arc<Connector>,
    listener: Arc<dyn WebTabListener>,
    state: Arc<Mutex<WebTabState>>,
    live: Mutex<Option<Live>>,
    stopped: CancellationToken,
}

impl Inner {
    fn set_state(&self, state: WebTabState) {
        *self.state.lock().expect("state poisoned") = state.clone();
        self.listener.on_state(state);
    }
}

/// One browser tab's way to its host. Drop-safe: dropping the last
/// reference closes the proxy and any SSH connection it opened.
#[derive(uniffi::Object)]
pub struct WebTab {
    inner: Arc<Inner>,
    runtime: tokio::runtime::Handle,
}

pub(crate) struct WebLaunch {
    pub store: Arc<Store>,
    pub secrets: Arc<SecretCache>,
    pub settings: MobileSettings,
    pub host_id: Uuid,
    /// A web link item instead of a host's link.
    pub item_id: Option<Uuid>,
    pub vault_id: Option<Uuid>,
    pub scheme: String,
    pub port: u16,
    pub listener: Arc<dyn WebTabListener>,
    pub account: Option<Arc<crate::account::AccountRuntime>>,
}

impl WebTab {
    pub(crate) fn launch(runtime: tokio::runtime::Handle, l: WebLaunch) -> Arc<Self> {
        let state = Arc::new(Mutex::new(WebTabState::Connecting {
            detail: stage_label(&ConnectStage::Connecting, None),
            stage: ConnectStage::Connecting,
            hop: None,
        }));
        let conn = Arc::new(
            Connector::new(
                l.store.clone(),
                l.secrets.clone(),
                Arc::new(TabUi {
                    listener: l.listener.clone(),
                    state: state.clone(),
                }),
            )
            .with_account(l.account.clone()),
        );
        let inner = Arc::new(Inner {
            conn,
            listener: l.listener.clone(),
            state,
            live: Mutex::new(None),
            stopped: CancellationToken::new(),
        });
        let tab = Arc::new(Self {
            inner: inner.clone(),
            runtime: runtime.clone(),
        });
        let (store, settings) = (l.store, l.settings);
        let (host_id, vault_id, scheme, port) = (l.host_id, l.vault_id, l.scheme, l.port);
        let item_id = l.item_id;
        runtime.spawn(async move {
            let opening = async {
                match item_id {
                    Some(id) => open_item(&inner, store, &settings, id).await,
                    None => open(&inner, store, &settings, host_id, vault_id, &scheme, port).await,
                }
            };
            let opened = tokio::select! {
                r = opening => r,
                _ = inner.stopped.cancelled() => Err(MobileError::Cancelled),
            };
            if inner.stopped.is_cancelled() {
                if let Ok((live, _)) = opened {
                    close_live(live).await;
                }
                inner.set_state(WebTabState::Closed);
                return;
            }
            match opened {
                Ok((live, ready)) => {
                    *inner.live.lock().expect("live poisoned") = Some(live);
                    inner.set_state(ready);
                }
                Err(e) => {
                    let e = inner.conn.map_error(e);
                    inner.set_state(WebTabState::Failed {
                        kind: e.kind(),
                        message: e.to_string(),
                    });
                }
            }
        });
        tab
    }
}

async fn open(
    inner: &Arc<Inner>,
    store: Arc<Store>,
    settings: &MobileSettings,
    host_id: Uuid,
    vault_id: Option<Uuid>,
    scheme: &str,
    port: u16,
) -> Result<(Live, WebTabState)> {
    let resolved = store.resolve_host_to_connect(host_id, vault_id)?;
    let links = resolved.web_links.clone();
    let link = links
        .iter()
        .find(|l| l.scheme == scheme && l.port == port)
        .cloned()
        .ok_or_else(|| MobileError::invalid("this host has no such web link"))?;
    let address = resolved.host.data.address.clone();

    let mut target = Target::new(&address);
    let mut scope = Scope::new(&address);
    let mut via = String::new();
    let web_via = webproxy::web_via(&store, resolved.host.id)?;
    let ssh = if let Some((via_id, via_label)) = web_via.clone() {
        // The Web section goes through another SSH host: every link is
        // dialled from there.
        let through = store.resolve_host_to_connect(via_id, vault_id)?;
        let conn = ssh_to(inner, settings, &through).await?;
        let dial: Arc<dyn TransportDial> =
            Arc::new(SshDial::through(conn.0.clone(), &via_label, &address));
        via = dial.label();
        for l in &links {
            target = target.allow(l.port, dial.clone());
            scope.allow(&l.scheme, l.port);
        }
        Some(conn)
    } else {
        // The host's own path (LAN, VPN network, direct) unless it can only
        // be reached through SSH (gateway, proxy, jump hosts).
        let direct: Option<Arc<dyn TransportDial>> =
            webproxy::host_dialer(&store, resolved.host.id).await.ok();
        let needs_ssh = |l: &WebLink| l.via_ssh || direct.is_none();

        // SSH only when the link being opened needs it; other SSH links stay
        // out of this tab rather than asking for a login unasked.
        let ssh = if needs_ssh(&link) {
            Some(ssh_to(inner, settings, &resolved).await?)
        } else {
            None
        };
        for l in &links {
            let dial: Arc<dyn TransportDial> = match (&ssh, needs_ssh(l), &direct) {
                (Some((c, _)), true, _) => Arc::new(SshDial::new(c.clone())),
                (_, false, Some(d)) => d.clone(),
                _ => continue,
            };
            if l.scheme == link.scheme && l.port == link.port {
                via = dial.label();
            }
            target = target.allow(l.port, dial);
            scope.allow(&l.scheme, l.port);
        }
        ssh
    };
    let proxy = WebProxy::start(target).await?;
    let ready = WebTabState::Ready {
        proxy_port: proxy.addr().port(),
        proxy_user: proxy.auth().user.clone(),
        proxy_password: proxy.auth().password.clone(),
        proxy_realm: proxy.auth().realm.clone(),
        url: weblinks::url(&address, &link),
        label: if link.label.is_empty() {
            format!("{} {}", link.scheme, link.port)
        } else {
            link.label.clone()
        },
        via,
    };
    Ok((
        Live {
            item: None,
            _proxy: proxy,
            scope,
            ssh,
            store: store.clone(),
            settings: settings.clone(),
            host_id: resolved.host.id,
            vault_id,
            address,
            via: web_via,
        },
        ready,
    ))
}

/// A web link item: its routes tried in order, the first that answers kept.
async fn open_item(
    inner: &Arc<Inner>,
    store: Arc<Store>,
    settings: &MobileSettings,
    item_id: Uuid,
) -> Result<(Live, WebTabState)> {
    let card = webitems::get(&store, item_id)?;
    let plan = webitems::plan(&store, item_id)?;
    let mut last_ssh: Option<RouteView> = None;
    let picked = webitems::pick_route(&store, &plan, |host| {
        last_ssh = plan
            .routes
            .iter()
            .find(|r| r.host_id == Some(host))
            .cloned();
        let (inner, store, settings) = (inner.clone(), store.clone(), settings.clone());
        async move {
            let resolved = store.resolve_host_to_connect(host, None)?;
            let conn = ssh_to(&inner, &settings, &resolved).await?;
            Ok::<_, MobileError>((conn.0.clone(), conn))
        }
    })
    .await;
    let picked = match picked {
        Ok(p) => p,
        Err((msg, spare)) => {
            for (c, _) in spare {
                let _ = c.disconnect().await;
            }
            return Err(MobileError::invalid(msg));
        }
    };
    for (c, _) in picked.spare {
        let _ = c.disconnect().await;
    }
    let ssh_route = picked.conn.as_ref().and(last_ssh);
    let proxy = WebProxy::start(Target::new(&plan.host).allow(plan.port, picked.dial)).await?;
    let ready = WebTabState::Ready {
        proxy_port: proxy.addr().port(),
        proxy_user: proxy.auth().user.clone(),
        proxy_password: proxy.auth().password.clone(),
        proxy_realm: proxy.auth().realm.clone(),
        url: plan.url.clone(),
        label: card.label,
        via: picked.via,
    };
    Ok((
        Live {
            scope: plan.scope(),
            address: plan.host.clone(),
            item: Some(ItemLive {
                id: item_id,
                plan,
                ssh_route,
            }),
            _proxy: proxy,
            ssh: picked.conn,
            store: store.clone(),
            settings: settings.clone(),
            host_id: Uuid::nil(),
            vault_id: None,
            via: None,
        },
        ready,
    ))
}

/// Connect `host`'s SSH, with the usual prompts.
async fn ssh_to(
    inner: &Arc<Inner>,
    settings: &MobileSettings,
    host: &ResolvedHost,
) -> Result<(Arc<SshClient>, Vec<Arc<SshClient>>)> {
    if host.protocol() != "ssh" {
        return Err(MobileError::invalid(
            "this web link goes through SSH, but the host has no SSH",
        ));
    }
    let target = SshTarget {
        host: host.host.data.address.clone(),
        port: host.port(),
        username: host.username().unwrap_or_default(),
    };
    connect_resolved(&inner.conn, settings, target, Some(host)).await
}

async fn close_live(live: Live) {
    if let Some((client, _jumps)) = live.ssh {
        let _ = client.disconnect().await;
    }
}

#[uniffi::export]
impl WebTab {
    pub fn state(&self) -> WebTabState {
        self.inner.state.lock().expect("state poisoned").clone()
    }

    /// Whether the WebView may load `url` in this tab. Anything else goes
    /// to the system browser (or nowhere, while the tab is not ready).
    pub fn allows(&self, url: String) -> bool {
        self.inner
            .live
            .lock()
            .expect("live poisoned")
            .as_ref()
            .is_some_and(|l| l.scope.allows_str(&url))
    }

    /// Whether the tab trusts the certificate (DER) the device refused for
    /// `url`: one of its link's pins names the certificate's key. Never a
    /// certificate merely seen before.
    pub fn trusts_cert(&self, url: String, der: Vec<u8>) -> bool {
        let live = self.inner.live.lock().expect("live poisoned");
        let Some(l) = live.as_ref() else {
            return false;
        };
        let port = url::Url::parse(&url)
            .ok()
            .filter(|u| u.scheme() == "https")
            .and_then(|u| u.port_or_known_default());
        match port {
            Some(port) if l.scope.allows_str(&url) => {
                let pins = match &l.item {
                    Some(i) => webitems::get(&l.store, i.id).map(|c| c.cert_pins).ok(),
                    None => weblinks::pins(&l.store, l.host_id, port).ok(),
                };
                pins.is_some_and(|p| labterm_client::webcert::trusts(&p, &der))
            }
            _ => false,
        }
    }

    /// Read the certificate the host shows on `port` over its SSH
    /// connection (whose host key was checked), connecting SSH when the tab
    /// has none yet. Blocks; call off the main thread.
    pub fn read_cert(&self, port: u16) -> Result<WebCertItem> {
        let item = {
            let live = self.inner.live.lock().expect("live poisoned");
            live.as_ref().and_then(|l| {
                l.item.as_ref().map(|i| {
                    (
                        i.plan.clone(),
                        i.ssh_route.clone(),
                        l.ssh.as_ref().map(|(c, _)| c.clone()),
                        l.store.clone(),
                        l.settings.clone(),
                    )
                })
            })
        };
        if let Some((plan, ssh_route, client, store, settings)) = item {
            return self.runtime.block_on(async {
                // Only over SSH, whose host key was checked: the tab's own
                // route, else the link's first SSH route (a connection of
                // its own, closed after).
                let (route, client, own) = match (ssh_route, client) {
                    (Some(r), Some(c)) => (r, c, None),
                    _ => {
                        let r = plan
                            .routes
                            .iter()
                            .find(|r| r.kind == "ssh")
                            .cloned()
                            .ok_or_else(|| {
                                MobileError::invalid(
                                    "this link has no route through SSH to read the certificate over: paste it instead",
                                )
                            })?;
                        let host = r
                            .host_id
                            .ok_or_else(|| MobileError::invalid("the route's host is gone"))?;
                        let resolved = store.resolve_host_to_connect(host, None)?;
                        let conn = ssh_to(&self.inner, &settings, &resolved).await?;
                        (r, conn.0.clone(), Some(conn.0))
                    }
                };
                let to = plan.ssh_to(&route).to_owned();
                let dial = SshDial::through(client, route.label.trim_start_matches("via "), &to);
                let info = labterm_client::webcert::fetch(&dial, &to, port).await;
                if let Some(c) = own {
                    let _ = c.disconnect().await;
                }
                Ok(info?.into())
            });
        }
        self.runtime.block_on(async {
            let (store, settings, host_id, vault_id, address, via, ssh) = {
                let live = self.inner.live.lock().expect("live poisoned");
                let l = live
                    .as_ref()
                    .ok_or_else(|| MobileError::invalid("this tab is closed"))?;
                (
                    l.store.clone(),
                    l.settings.clone(),
                    l.host_id,
                    l.vault_id,
                    l.address.clone(),
                    l.via.clone(),
                    l.ssh.as_ref().map(|(c, _)| c.clone()),
                )
            };
            let client = match ssh {
                Some(c) => c,
                None => {
                    let to = match &via {
                        Some((via_id, _)) => store.resolve_host_to_connect(*via_id, vault_id)?,
                        None => store.resolve_host_to_connect(host_id, vault_id)?,
                    };
                    if to.protocol() != "ssh" {
                        return Err(MobileError::invalid(
                            "this host has no SSH to read the certificate over: paste it in the link instead",
                        ));
                    }
                    let conn = ssh_to(&self.inner, &settings, &to).await?;
                    let client = conn.0.clone();
                    // Kept with the tab, so it closes with it.
                    let spare = {
                        let mut live = self.inner.live.lock().expect("live poisoned");
                        match live.as_mut() {
                            Some(l) if l.ssh.is_none() => {
                                l.ssh = Some(conn);
                                None
                            }
                            _ => Some(conn),
                        }
                    };
                    if let Some((c, _)) = spare {
                        let _ = c.disconnect().await;
                        return Err(MobileError::invalid("this tab is closed"));
                    }
                    client
                }
            };
            let dial: Box<dyn TransportDial> = match &via {
                Some((_, label)) => Box::new(SshDial::through(client, label, &address)),
                None => Box::new(SshDial::new(client)),
            };
            Ok(labterm_client::webcert::fetch(dial.as_ref(), &address, port)
                .await?
                .into())
        })
    }

    /// Trust `pin` (from [`Self::read_cert`]) on the host's HTTPS link at
    /// `port`; reload the page after.
    pub fn trust_cert(&self, port: u16, pin: String) -> Result<()> {
        let live = self.inner.live.lock().expect("live poisoned");
        let l = live
            .as_ref()
            .ok_or_else(|| MobileError::invalid("this tab is closed"))?;
        match &l.item {
            Some(i) => Ok(webitems::add_pin(&l.store, i.id, &pin)?),
            None => Ok(weblinks::add_pin(&l.store, l.host_id, port, &pin)?),
        }
    }

    /// Reply to a prompt raised through the listener.
    pub fn answer(&self, prompt_id: u64, answer: PromptAnswer) -> bool {
        self.inner.conn.answer(prompt_id, answer)
    }

    /// Close the proxy and the SSH connection it opened. (Not `close`:
    /// UniFFI's Kotlin objects already have `close()` from AutoCloseable.)
    pub fn stop(&self) {
        self.inner.conn.cancel_prompts();
        self.inner.stopped.cancel();
        let live = self.inner.live.lock().expect("live poisoned").take();
        if let Some(live) = live {
            self.runtime.spawn(close_live(live));
            self.inner.set_state(WebTabState::Closed);
        }
    }
}

impl Drop for WebTab {
    fn drop(&mut self) {
        self.stop();
    }
}
