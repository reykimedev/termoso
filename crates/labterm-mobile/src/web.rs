//! Browser tabs for host web links (`labterm_client::weblinks`) on Android.
//!
//! A [`WebTab`] runs a loopback proxy (`labterm_client::webproxy`) that only
//! reaches one host's link ports, the way the host's SSH connection goes:
//! LAN, VPN network, direct, or through SSH. The app's WebView sends its
//! traffic there (AndroidX `ProxyController`) and asks [`WebTab::allows`]
//! before it follows a link, so a page cannot take the tab anywhere else.

use std::sync::{Arc, Mutex};

use labterm_client::weblinks::{self, Owner, Scope, WebLinkView};
use labterm_client::webproxy::{self, SshDial, Target, WebProxy};
use labterm_core::model::{ResolvedHost, WebLink};
use labterm_core::ssh::{SshClient, SshTarget};
use labterm_core::store::Store;
use labterm_core::transport::TransportDial;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::connect::{
    ConnectStage, ConnectUi, Connector, PromptAnswer, PromptRequest, SecretCache, connect_resolved,
    stage_label,
};
use crate::dto::parse_id;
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

struct Live {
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
        runtime.spawn(async move {
            let opened = tokio::select! {
                r = open(&inner, store, &settings, host_id, vault_id, &scheme, port) => r,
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
            Some(port) if l.scope.allows_str(&url) => weblinks::pins(&l.store, l.host_id, port)
                .is_ok_and(|p| labterm_client::webcert::trusts(&p, &der)),
            _ => false,
        }
    }

    /// Read the certificate the host shows on `port` over its SSH
    /// connection (whose host key was checked), connecting SSH when the tab
    /// has none yet. Blocks; call off the main thread.
    pub fn read_cert(&self, port: u16) -> Result<WebCertItem> {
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
        Ok(weblinks::add_pin(&l.store, l.host_id, port, &pin)?)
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
