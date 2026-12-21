//! Browser tabs for host web links (`labterm_client::weblinks`).
//!
//! Each tab is a child web view inside the window that shows it, pointed at
//! its own loopback proxy (`labterm_client::webproxy`) that only reaches the
//! host's link ports, the way the host's SSH connection goes. The page runs
//! with a fresh in-memory profile (incognito): cookies go when the tab
//! closes or the vault locks, and nothing is shared with the app's own
//! webview or the system browser. A remote page gets no IPC (the app's
//! capabilities only cover the app's own pages).
//!
//! Navigation stays on the host's links; anything else (another site, a
//! new window, a download) is handed to the frontend, which offers to open
//! it in the system browser.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use labterm_client::webitems::{self, LinkPlan, RouteView, WebItemCard, WebItemForm};
use labterm_client::weblinks::{self, Owner, WebLinkView};
use labterm_client::webproxy::{self, SshDial, Target, WebProxy};
use labterm_core::model::WebLink;
use labterm_core::transport::TransportDial;
use serde::{Deserialize, Serialize};
use tauri::webview::{DownloadEvent, NewWindowResponse, PageLoadEvent};
use tauri::{
    AppHandle, Emitter, LogicalPosition, LogicalSize, Manager, Rect, Runtime, State, Webview,
    WebviewBuilder, WebviewUrl, Window,
};
use url::Url;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Frontend event for everything a web tab reports.
pub const WEB_EVENT: &str = "web://event";

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum WebEvent {
    /// The tab loaded (or started loading) this address.
    Navigated {
        pane_id: Uuid,
        url: String,
        loading: bool,
    },
    /// The page title changed.
    Title { pane_id: Uuid, title: String },
    /// The page wanted to leave the host (link, new window, download);
    /// the frontend asks before opening it in the system browser.
    External { pane_id: Uuid, url: String },
    /// The device doesn't trust the certificate at `url` and no pin of the
    /// link names it; the tab shows the web view's error page.
    CertRefused {
        pane_id: Uuid,
        url: String,
        port: u16,
    },
}

struct WebTab {
    webview: Webview,
    opened: WebOpened,
    start: Url,
    _proxy: WebProxy,
    /// SSH connection kept for links that go through SSH (and for reading
    /// a certificate over SSH).
    conn: Option<HostConnection>,
    source: Source,
}

/// What a tab shows: a host's link, or a web link item.
#[derive(Clone)]
enum Source {
    Host {
        host_id: Uuid,
        vault_id: Option<Uuid>,
        address: String,
        /// The Web section's "through SSH host".
        via_host: Option<(Uuid, String)>,
    },
    Item {
        item_id: Uuid,
        plan: LinkPlan,
        /// The SSH route `conn` belongs to.
        ssh_route: Option<RouteView>,
    },
}

/// Open web tabs, by pane id.
#[derive(Default)]
pub struct WebTabs {
    tabs: Mutex<HashMap<Uuid, WebTab>>,
}

fn label_for(pane_id: Uuid) -> String {
    format!("web-{}", pane_id.simple())
}

/// What the tab opened, for its address bar.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebOpened {
    pub url: String,
    pub label: String,
    /// `LAN`, `direct`, `NetBird "home"`, `SSH`.
    pub via: String,
}

/// Where the tab's web view sits, in the window's logical pixels.
#[derive(Debug, Clone, Copy, Deserialize)]
pub struct Bounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

fn rect(b: Bounds) -> Rect {
    Rect {
        position: LogicalPosition::new(b.x, b.y).into(),
        size: LogicalSize::new(b.width.max(1.0), b.height.max(1.0)).into(),
    }
}

/// Open `scheme`/`port` of a host's web links in a new child web view of
/// `window`.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn web_open(
    app: AppHandle,
    window: Window,
    state: State<'_, AppState>,
    tabs: State<'_, WebTabs>,
    pane_id: Uuid,
    host_id: Option<Uuid>,
    item_id: Option<Uuid>,
    vault_id: Option<Uuid>,
    scheme: Option<String>,
    port: Option<u16>,
    bounds: Bounds,
) -> Result<WebOpened> {
    // Already open: the pane moved (to another window or slot) and its new
    // place takes the web view over through `web_bounds`.
    if let Some(opened) = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .get(&pane_id)
        .map(|t| t.opened.clone())
    {
        return Ok(opened);
    }
    let store = state.store()?;
    let prepared = match (item_id, host_id) {
        (Some(id), _) => prepare_item(&app, &store, pane_id, id).await?,
        (None, Some(h)) => {
            let (scheme, port) = scheme.zip(port).ok_or_else(|| {
                DesktopError::invalid("a host's web link needs its scheme and port")
            })?;
            prepare_host(&app, &store, pane_id, h, vault_id, &scheme, port).await?
        }
        (None, None) => return Err(DesktopError::invalid("nothing to open")),
    };
    let Prepared {
        target,
        scope,
        start,
        label,
        via,
        conn,
        source,
    } = prepared;
    let port = start.port_or_known_default().unwrap_or_default();
    let address = start.host_str().unwrap_or_default().to_owned();

    let proxy = WebProxy::start(target).await?;
    let proxy_url = Url::parse(&proxy.url()).expect("loopback proxy URL");
    let nav_app = app.clone();
    let new_app = app.clone();
    let dl_app = app.clone();
    let load_app = app.clone();
    let title_app = app.clone();
    let check = cert_check(&app, source.clone(), scope.clone());
    let builder = WebviewBuilder::new(label_for(pane_id), WebviewUrl::External(start.clone()))
        .proxy_url(proxy_url)
        .incognito(true)
        .on_navigation(move |url| {
            if scope.allows(url) {
                return true;
            }
            let _ = nav_app.emit(
                WEB_EVENT,
                WebEvent::External {
                    pane_id,
                    url: url.to_string(),
                },
            );
            false
        })
        .on_new_window(move |url, _| {
            let _ = new_app.emit(
                WEB_EVENT,
                WebEvent::External {
                    pane_id,
                    url: url.to_string(),
                },
            );
            NewWindowResponse::Deny
        })
        .on_download(move |_, event| {
            if let DownloadEvent::Requested { url, .. } = event {
                let _ = dl_app.emit(
                    WEB_EVENT,
                    WebEvent::External {
                        pane_id,
                        url: url.to_string(),
                    },
                );
            }
            false
        })
        .on_page_load(move |_, payload| {
            let _ = load_app.emit(
                WEB_EVENT,
                WebEvent::Navigated {
                    pane_id,
                    url: payload.url().to_string(),
                    loading: matches!(payload.event(), PageLoadEvent::Started),
                },
            );
        })
        .on_document_title_changed(move |_, title| {
            let _ = title_app.emit(WEB_EVENT, WebEvent::Title { pane_id, title });
        });
    // WebView2 starts one browser per data folder, with one set of browser
    // arguments. The tab's proxy is such an argument, so sharing the app's
    // folder fails with 0x8007139F ("not in the correct state").
    #[cfg(windows)]
    let builder = builder.data_directory(win::tab_data_dir(&app, &tabs, pane_id)?);

    let r = rect(bounds);
    #[cfg(windows)]
    let before = win::containers(&window);
    let webview = match window.add_child(builder, r.position, r.size) {
        Ok(w) => w,
        Err(e) => {
            // wry leaves the empty window it made for the web view on top
            // of the pane when WebView2 fails, and it swallows every click.
            #[cfg(windows)]
            win::drop_orphans(&window, &before);
            if let Some(c) = conn {
                c.close().await;
            }
            return Err(DesktopError::new(
                "web",
                format!("can't open the web view: {e}"),
            ));
        }
    };
    hook_proxy_auth(&webview, pane_id, proxy.auth().clone(), proxy.addr());
    hook_certs(&app, &webview, pane_id, check);
    tracing::info!(%pane_id, host = %address, port, %via, "web tab opened");

    let opened = WebOpened {
        url: start.to_string(),
        label,
        via,
    };
    let old = tabs.tabs.lock().expect("web tabs poisoned").insert(
        pane_id,
        WebTab {
            webview,
            opened: opened.clone(),
            start,
            _proxy: proxy,
            conn,
            source,
        },
    );
    if let Some(old) = old {
        close_tab(old).await;
    }
    Ok(opened)
}

/// A tab's way in, before its web view exists.
struct Prepared {
    target: Target,
    scope: weblinks::Scope,
    start: Url,
    label: String,
    via: String,
    conn: Option<HostConnection>,
    source: Source,
}

/// A web link item: its routes tried in order, the first that answers kept.
async fn prepare_item(
    app: &AppHandle,
    store: &std::sync::Arc<labterm_core::store::Store>,
    pane_id: Uuid,
    item_id: Uuid,
) -> Result<Prepared> {
    let card = webitems::get(store, item_id)?;
    let plan = webitems::plan(store, item_id)?;
    let mut tried: Vec<RouteView> = Vec::new();
    let picked = webitems::pick_route(store, &plan, |host| {
        if let Some(r) = plan.routes.iter().find(|r| r.host_id == Some(host)) {
            tried.push(r.clone());
        }
        let app = app.clone();
        async move {
            let c = sessions::connect_host(&app, pane_id, host, None).await?;
            Ok::<_, DesktopError>((c.client.clone(), c))
        }
    })
    .await;
    let picked = match picked {
        Ok(p) => p,
        Err((msg, spare)) => {
            for c in spare {
                c.close().await;
            }
            return Err(DesktopError::invalid(msg));
        }
    };
    for c in picked.spare {
        c.close().await;
    }
    let ssh_route = picked.conn.as_ref().and_then(|_| tried.last().cloned());
    let start = Url::parse(&plan.url)
        .map_err(|e| DesktopError::invalid(format!("web link address: {e}")))?;
    Ok(Prepared {
        target: Target::new(&plan.host).allow(plan.port, picked.dial),
        scope: plan.scope(),
        start,
        label: card.label,
        via: picked.via,
        conn: picked.conn,
        source: Source::Item {
            item_id,
            plan,
            ssh_route,
        },
    })
}

/// One of a host's own links (from before links were items).
async fn prepare_host(
    app: &AppHandle,
    store: &std::sync::Arc<labterm_core::store::Store>,
    pane_id: Uuid,
    host_id: Uuid,
    vault_id: Option<Uuid>,
    scheme: &str,
    port: u16,
) -> Result<Prepared> {
    let resolved = store.resolve_host_to_connect(host_id, vault_id)?;
    let links = resolved.web_links.clone();
    let link: WebLink = links
        .iter()
        .find(|l| l.scheme == scheme && l.port == port)
        .cloned()
        .ok_or_else(|| DesktopError::invalid("this host has no such web link"))?;
    let address = resolved.host.data.address.clone();

    let mut target = Target::new(&address);
    let mut scope = weblinks::Scope::new(&address);
    let mut via = String::new();
    let via_host = webproxy::web_via(store, resolved.host.id)?;
    let conn = if let Some((via_id, via_label)) = via_host.clone() {
        // The Web section goes through another SSH host: every link is
        // dialled from there.
        let c = sessions::connect_host(app, pane_id, via_id, vault_id).await?;
        let dial: Arc<dyn TransportDial> =
            Arc::new(SshDial::through(c.client.clone(), &via_label, &address));
        via = dial.label();
        for l in &links {
            target = target.allow(l.port, dial.clone());
            scope.allow(&l.scheme, l.port);
        }
        Some(c)
    } else {
        // The host's own path (LAN, VPN network, direct) unless it can only
        // be reached through SSH (gateway, proxy, jump hosts).
        let direct: Option<Arc<dyn TransportDial>> =
            webproxy::host_dialer(store, resolved.host.id).await.ok();
        let needs_ssh = |l: &WebLink| l.via_ssh || direct.is_none();

        // Connect SSH only when the link being opened needs it; other SSH
        // links are left out of this tab rather than asking for a login
        // unasked.
        let conn = if needs_ssh(&link) {
            Some(sessions::connect_host(app, pane_id, host_id, vault_id).await?)
        } else {
            None
        };
        for l in &links {
            let dial: Arc<dyn TransportDial> = match (&conn, needs_ssh(l), &direct) {
                (Some(c), true, _) => Arc::new(SshDial::new(c.client.clone())),
                (_, false, Some(d)) => d.clone(),
                _ => continue,
            };
            if l.scheme == link.scheme && l.port == link.port {
                via = dial.label();
            }
            target = target.allow(l.port, dial);
            scope.allow(&l.scheme, l.port);
        }
        conn
    };

    let start = Url::parse(&weblinks::url(&address, &link))
        .map_err(|e| DesktopError::invalid(format!("web link address: {e}")))?;
    Ok(Prepared {
        target,
        scope,
        start,
        label: if link.label.is_empty() {
            format!("{} {}", link.scheme, link.port)
        } else {
            link.label.clone()
        },
        via,
        conn,
        source: Source::Host {
            host_id,
            vault_id,
            address,
            via_host,
        },
    })
}

async fn close_tab(tab: WebTab) {
    #[cfg(windows)]
    let pane = tab.webview.label().strip_prefix("web-").map(str::to_owned);
    let _ = tab.webview.close();
    #[cfg(windows)]
    if let Some(pane) = pane {
        win::remove_tab_data_later(tab.webview.app_handle(), pane);
    }
    if let Some(c) = tab.conn {
        c.close().await;
    }
}

/// Move, resize, show or hide a tab's web view as its pane moves. A pane
/// moved to another window takes its web view along.
#[tauri::command]
pub async fn web_bounds(
    window: Window,
    tabs: State<'_, WebTabs>,
    pane_id: Uuid,
    bounds: Bounds,
    visible: bool,
) -> Result<()> {
    let webview = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .get(&pane_id)
        .map(|t| t.webview.clone());
    let Some(webview) = webview else {
        return Ok(());
    };
    if webview.window().label() != window.label() {
        webview
            .reparent(&window)
            .map_err(|e| DesktopError::new("web", e.to_string()))?;
    }
    let res = if visible {
        webview
            .set_bounds(rect(bounds))
            .and_then(|_| webview.show())
    } else {
        webview.hide()
    };
    res.map_err(|e| DesktopError::new("web", e.to_string()))
}

/// `back`, `forward`, `reload` or `home` (the link's own address).
#[tauri::command]
pub async fn web_nav(tabs: State<'_, WebTabs>, pane_id: Uuid, action: String) -> Result<()> {
    let tab = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .get(&pane_id)
        .map(|t| (t.webview.clone(), t.start.clone()));
    let Some((webview, start)) = tab else {
        return Ok(());
    };
    let res = match action.as_str() {
        "back" => webview.eval("history.back()"),
        "forward" => webview.eval("history.forward()"),
        "reload" => webview.reload(),
        "home" => webview.navigate(start),
        _ => return Err(DesktopError::invalid("unknown navigation")),
    };
    res.map_err(|e| DesktopError::new("web", e.to_string()))
}

/// Close a tab: its web view, proxy and SSH connection.
#[tauri::command]
pub async fn web_close(tabs: State<'_, WebTabs>, pane_id: Uuid) -> Result<()> {
    let tab = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .remove(&pane_id);
    if let Some(tab) = tab {
        close_tab(tab).await;
        tracing::info!(%pane_id, "web tab closed");
    }
    Ok(())
}

/// Close every web tab (vault locked, signed out).
pub async fn close_all<R: Runtime>(app: &AppHandle<R>) {
    let Some(tabs) = app.try_state::<WebTabs>() else {
        return;
    };
    let all: Vec<WebTab> = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .drain()
        .map(|(_, t)| t)
        .collect();
    for t in all {
        close_tab(t).await;
    }
}

/// The links a host's menus offer (its own and inherited).
#[tauri::command]
pub async fn web_links(state: State<'_, AppState>, host_id: Uuid) -> Result<Vec<WebLinkView>> {
    weblinks::effective(&*state.store()?, host_id)
}

/// The links stored on a host, group or tag, for its editor.
#[tauri::command]
pub async fn web_links_own(state: State<'_, AppState>, owner: Owner) -> Result<Vec<WebLink>> {
    weblinks::own(&*state.store()?, owner)
}

/// Replace the links stored on a host, group or tag.
#[tauri::command]
pub async fn web_links_save(
    state: State<'_, AppState>,
    owner: Owner,
    links: Vec<WebLink>,
) -> Result<Vec<WebLink>> {
    weblinks::set(&*state.store()?, owner, links)
}

/// Whether a tab trusts a certificate (DER) its web view refused for a URL:
/// an HTTPS address the tab may load, whose link pins the certificate's key.
/// Pins are read fresh each time, so trusting one takes effect on reload.
type CertCheck = Arc<dyn Fn(&str, &[u8]) -> Option<bool> + Send + Sync>;

fn cert_check<R: Runtime>(app: &AppHandle<R>, source: Source, scope: weblinks::Scope) -> CertCheck {
    let app = app.clone();
    Arc::new(move |url: &str, der: &[u8]| {
        let port = Url::parse(url)
            .ok()
            .filter(|u| u.scheme() == "https" && scope.allows(u))
            .and_then(|u| u.port_or_known_default())?;
        let pins = app
            .try_state::<AppState>()
            .and_then(|s| s.store().ok())
            .and_then(|store| match &source {
                Source::Host { host_id, .. } => weblinks::pins(&store, *host_id, port).ok(),
                Source::Item { item_id, .. } => {
                    webitems::get(&store, *item_id).ok().map(|c| c.cert_pins)
                }
            })
            .unwrap_or_default();
        Some(labterm_client::webcert::trusts(&pins, der))
    })
}

fn refused<R: Runtime>(app: &AppHandle<R>, pane_id: Uuid, url: &str) {
    let port = Url::parse(url)
        .ok()
        .and_then(|u| u.port_or_known_default())
        .unwrap_or(443);
    tracing::info!(%pane_id, port, "web tab: certificate not trusted");
    let _ = app.emit(
        WEB_EVENT,
        WebEvent::CertRefused {
            pane_id,
            url: url.to_owned(),
            port,
        },
    );
}

/// Let the tab's web view take a certificate the device refuses when the
/// link pins it (WebKitGTK: `load-failed-with-tls-errors`).
#[cfg(target_os = "linux")]
fn hook_certs<R: Runtime>(
    app: &AppHandle<R>,
    webview: &Webview<R>,
    pane_id: Uuid,
    check: CertCheck,
) {
    let app = app.clone();
    let res = webview.with_webview(move |pw| {
        use webkit2gtk::gio::prelude::TlsCertificateExt;
        use webkit2gtk::{WebContextExt, WebViewExt};
        pw.inner()
            .connect_load_failed_with_tls_errors(move |wv, uri, cert, _flags| {
                let der = cert.certificate().map(|b| b.to_vec()).unwrap_or_default();
                let host = Url::parse(uri)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned));
                match (check(uri, &der), wv.context(), host) {
                    (Some(true), Some(ctx), Some(host)) => {
                        ctx.allow_tls_certificate_for_host(cert, &host);
                        wv.load_uri(uri);
                        true
                    }
                    _ => {
                        refused(&app, pane_id, uri);
                        false
                    }
                }
            });
    });
    if let Err(e) = res {
        tracing::warn!(%pane_id, "web tab: can't watch certificates: {e}");
    }
}

/// WebView2: `ServerCertificateErrorDetected`.
#[cfg(windows)]
fn hook_certs<R: Runtime>(
    app: &AppHandle<R>,
    webview: &Webview<R>,
    pane_id: Uuid,
    check: CertCheck,
) {
    let app = app.clone();
    let res = webview.with_webview(move |pw| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW, ICoreWebView2_14,
        };
        use webview2_com::{ServerCertificateErrorDetectedEventHandler, take_pwstr};
        use windows::core::{Interface, PWSTR};

        let handler =
            ServerCertificateErrorDetectedEventHandler::create(Box::new(move |_, args| {
                let Some(args) = args else {
                    return Ok(());
                };
                // SAFETY: COM calls on the event's own arguments, on the UI
                // thread that raised it.
                unsafe {
                    let uri = {
                        let mut u = PWSTR::null();
                        args.RequestUri(&mut u)?;
                        take_pwstr(u)
                    };
                    let pem = {
                        let mut p = PWSTR::null();
                        args.ServerCertificate()?.ToPemEncoding(&mut p)?;
                        take_pwstr(p)
                    };
                    let der = labterm_client::webcert::der_from_pem(&pem).unwrap_or_default();
                    if check(&uri, &der) == Some(true) {
                        args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW)?;
                    } else {
                        refused(&app, pane_id, &uri);
                    }
                }
                Ok(())
            }));
        // SAFETY: the controller is this web view's, alive for the call.
        let r: windows::core::Result<()> = unsafe {
            (|| {
                let core: ICoreWebView2_14 = pw.controller().CoreWebView2()?.cast()?;
                let mut token = 0i64;
                core.add_ServerCertificateErrorDetected(&handler, &mut token)
            })()
        };
        if let Err(e) = r {
            tracing::warn!(%pane_id, "web tab: can't watch certificates: {e}");
        }
    });
    if let Err(e) = res {
        tracing::warn!(%pane_id, "web tab: can't watch certificates: {e}");
    }
}

/// macOS: not yet (its builds are off for now); a refused certificate
/// stops the page as before.
#[cfg(not(any(target_os = "linux", windows)))]
fn hook_certs<R: Runtime>(_: &AppHandle<R>, _: &Webview<R>, _: Uuid, _: CertCheck) {}

/// The tab's proxy asks for its own password, so other local users and apps
/// can't use it. Answer only its challenge (its address and random realm);
/// a page's own login prompt is left to the web view as before.
///
/// WebKitGTK: `authenticate`, with `is_for_proxy`.
#[cfg(target_os = "linux")]
fn hook_proxy_auth<R: Runtime>(
    webview: &Webview<R>,
    pane_id: Uuid,
    auth: webproxy::ProxyAuth,
    addr: std::net::SocketAddr,
) {
    let res = webview.with_webview(move |pw| {
        use webkit2gtk::glib::translate::ToGlibPtr;
        use webkit2gtk::{AuthenticationRequestExt, WebViewExt};
        pw.inner().connect_authenticate(move |_, req| {
            let host = req.host().map(|h| h.to_string()).unwrap_or_default();
            let realm = req.realm().map(|r| r.to_string()).unwrap_or_default();
            let port = u16::try_from(req.port()).unwrap_or_default();
            if !req.is_for_proxy() || !auth.is_challenge(&host, port, &realm, addr) {
                // Not ours: the web view's own handling.
                return false;
            }
            let cred = webkit2gtk::Credential::new(
                &auth.user,
                &auth.password,
                webkit2gtk::CredentialPersistence::ForSession,
            );
            // SAFETY: both objects are alive for the call; the safe wrapper
            // has no `authenticate`.
            unsafe {
                webkit2gtk::ffi::webkit_authentication_request_authenticate(
                    req.to_glib_none().0,
                    cred.to_glib_none().0,
                );
            }
            true
        });
    });
    if let Err(e) = res {
        tracing::warn!(%pane_id, "web tab: can't answer the proxy: {e}");
    }
}

/// WebView2: `BasicAuthenticationRequested`, which also covers the proxy's
/// 407. Its URI is the page's, so the random realm tells the two apart.
#[cfg(windows)]
fn hook_proxy_auth<R: Runtime>(
    webview: &Webview<R>,
    pane_id: Uuid,
    auth: webproxy::ProxyAuth,
    _addr: std::net::SocketAddr,
) {
    let res = webview.with_webview(move |pw| {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_10;
        use webview2_com::{BasicAuthenticationRequestedEventHandler, take_pwstr};
        use windows::core::{HSTRING, Interface, PWSTR};

        let expected = format!("realm=\"{}\"", auth.realm);
        let handler = BasicAuthenticationRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else {
                return Ok(());
            };
            // SAFETY: COM calls on the event's own arguments, on the UI
            // thread that raised it.
            unsafe {
                let challenge = {
                    let mut c = PWSTR::null();
                    args.Challenge(&mut c)?;
                    take_pwstr(c)
                };
                if challenge.starts_with("Basic ") && challenge.contains(&expected) {
                    let response = args.Response()?;
                    response.SetUserName(&HSTRING::from(auth.user.as_str()))?;
                    response.SetPassword(&HSTRING::from(auth.password.as_str()))?;
                }
            }
            Ok(())
        }));
        // SAFETY: the controller is this web view's, alive for the call.
        let r: windows::core::Result<()> = unsafe {
            (|| {
                let core: ICoreWebView2_10 = pw.controller().CoreWebView2()?.cast()?;
                let mut token = 0i64;
                core.add_BasicAuthenticationRequested(&handler, &mut token)
            })()
        };
        if let Err(e) = r {
            tracing::warn!(%pane_id, "web tab: can't answer the proxy: {e}");
        }
    });
    if let Err(e) = res {
        tracing::warn!(%pane_id, "web tab: can't answer the proxy: {e}");
    }
}

/// macOS: not yet (its builds are off for now).
#[cfg(not(any(target_os = "linux", windows)))]
fn hook_proxy_auth<R: Runtime>(
    _: &Webview<R>,
    _: Uuid,
    _: webproxy::ProxyAuth,
    _: std::net::SocketAddr,
) {
}

/// Read the certificate the tab's host shows on `port`, over the host's SSH
/// connection (whose host key was checked): the tab's own, or a new one
/// kept with the tab.
#[tauri::command]
pub async fn web_cert_read(
    app: AppHandle,
    state: State<'_, AppState>,
    tabs: State<'_, WebTabs>,
    pane_id: Uuid,
    port: u16,
) -> Result<labterm_client::webcert::CertInfo> {
    let tab = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .get(&pane_id)
        .map(|t| (t.source.clone(), t.conn.as_ref().map(|c| c.client.clone())));
    let Some((source, client)) = tab else {
        return Err(DesktopError::invalid("this tab is closed"));
    };
    // Which host to read over, where it connects on to, and the label.
    let (to, vault_id, address, via) = match &source {
        Source::Host {
            host_id,
            vault_id,
            address,
            via_host,
        } => (
            via_host.as_ref().map_or(*host_id, |(id, _)| *id),
            *vault_id,
            address.clone(),
            via_host.as_ref().map(|(_, l)| l.clone()),
        ),
        Source::Item {
            plan, ssh_route, ..
        } => {
            // Only over SSH, whose host key was checked: the route the tab
            // uses, else the link's first SSH route.
            let r = ssh_route
                .as_ref()
                .or_else(|| plan.routes.iter().find(|r| r.kind == "ssh"))
                .ok_or_else(|| {
                    DesktopError::invalid(
                        "this link has no route through SSH to read the certificate over: paste it instead",
                    )
                })?;
            (
                r.host_id
                    .ok_or_else(|| DesktopError::invalid("the route's host is gone"))?,
                None,
                plan.ssh_to(r).to_owned(),
                Some(r.label.trim_start_matches("via ").to_owned()),
            )
        }
    };
    let tab_conn_fits = match &source {
        Source::Host { .. } => true,
        Source::Item { ssh_route, .. } => ssh_route.as_ref().and_then(|r| r.host_id) == Some(to),
    };
    let client = match client.filter(|_| tab_conn_fits) {
        Some(c) => c,
        None => {
            if state
                .store()?
                .resolve_host_to_connect(to, vault_id)?
                .protocol()
                != "ssh"
            {
                return Err(DesktopError::invalid(
                    "this host has no SSH to read the certificate over: paste it in the link instead",
                ));
            }
            let c = sessions::connect_host(&app, pane_id, to, vault_id).await?;
            let client = c.client.clone();
            // Kept with the tab when it has none; otherwise read over this
            // one and close it.
            let kept = {
                let mut all = tabs.tabs.lock().expect("web tabs poisoned");
                match all.get_mut(&pane_id) {
                    Some(t) if t.conn.is_none() => {
                        if let Source::Item {
                            plan, ssh_route, ..
                        } = &mut t.source
                        {
                            *ssh_route =
                                plan.routes.iter().find(|r| r.host_id == Some(to)).cloned();
                        }
                        t.conn = Some(c);
                        Ok(())
                    }
                    _ => Err(c),
                }
            };
            match kept {
                Ok(()) => {}
                Err(c)
                    if tabs
                        .tabs
                        .lock()
                        .expect("web tabs poisoned")
                        .contains_key(&pane_id) =>
                {
                    let dial =
                        SshDial::through(client.clone(), via.as_deref().unwrap_or("SSH"), &address);
                    let info = labterm_client::webcert::fetch(&dial, &address, port).await;
                    c.close().await;
                    return info;
                }
                Err(c) => {
                    c.close().await;
                    return Err(DesktopError::invalid("this tab is closed"));
                }
            }
            client
        }
    };
    let dial: Box<dyn TransportDial> = match &via {
        Some(label) => Box::new(SshDial::through(client, label, &address)),
        None => Box::new(SshDial::new(client)),
    };
    labterm_client::webcert::fetch(dial.as_ref(), &address, port).await
}

/// Trust `pin` on the tab's HTTPS link at `port`, then reload the page.
#[tauri::command]
pub async fn web_cert_trust(
    state: State<'_, AppState>,
    tabs: State<'_, WebTabs>,
    pane_id: Uuid,
    port: u16,
    pin: String,
) -> Result<()> {
    let tab = tabs
        .tabs
        .lock()
        .expect("web tabs poisoned")
        .get(&pane_id)
        .map(|t| (t.source.clone(), t.webview.clone()));
    let Some((source, webview)) = tab else {
        return Err(DesktopError::invalid("this tab is closed"));
    };
    match source {
        Source::Host { host_id, .. } => weblinks::add_pin(&*state.store()?, host_id, port, &pin)?,
        Source::Item { item_id, .. } => webitems::add_pin(&*state.store()?, item_id, &pin)?,
    }
    webview
        .reload()
        .map_err(|e| DesktopError::new("web", e.to_string()))
}

/// A pasted certificate (PEM) as the pin a link stores.
#[tauri::command]
pub async fn web_cert_paste(text: String) -> Result<labterm_client::webcert::CertInfo> {
    labterm_client::webcert::parse_pasted(&text)
}

/// Web link items (kind `web_link`); links still on hosts move over first.
#[tauri::command]
pub async fn web_items_list(
    state: State<'_, AppState>,
    vault_id: Option<Uuid>,
) -> Result<Vec<WebItemCard>> {
    let store = state.store()?;
    let moved = webitems::migrate_all(&store);
    if moved.created > 0 || moved.hosts_removed > 0 {
        tracing::info!(
            created = moved.created,
            hosts_removed = moved.hosts_removed,
            "web links moved into items"
        );
    }
    webitems::list(&store, vault_id)
}

#[tauri::command]
pub async fn web_item_save(state: State<'_, AppState>, form: WebItemForm) -> Result<WebItemCard> {
    webitems::save(&*state.store()?, &form)
}

#[tauri::command]
pub async fn web_item_delete(state: State<'_, AppState>, id: Uuid) -> Result<()> {
    webitems::delete(&*state.store()?, id)
}

/// "Find web UIs": probe the common ports through the host's path.
#[tauri::command]
pub async fn web_find(state: State<'_, AppState>, host_id: Uuid) -> Result<Vec<webproxy::Found>> {
    let store = state.store()?;
    let address = store.resolve_host(host_id)?.host.data.address;
    let dial = webproxy::host_dialer(&store, host_id).await?;
    Ok(webproxy::find(dial, &address, weblinks::COMMON_PORTS).await)
}

/// Windows: a WebView2 data folder per tab, and cleaning up after a web
/// view WebView2 refused.
#[cfg(windows)]
mod win {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use tauri::{AppHandle, Manager, Runtime, Window};
    use uuid::Uuid;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        DestroyWindow, FindWindowExW, GW_CHILD, GetWindow,
    };
    use windows::core::{PCWSTR, w};

    use super::WebTabs;
    use crate::error::{DesktopError, Result};

    /// Whether this run already cleared the folders earlier runs left.
    static SWEPT: Mutex<bool> = Mutex::new(false);

    fn base<R: Runtime>(app: &AppHandle<R>) -> Result<PathBuf> {
        app.path()
            .app_local_data_dir()
            .map(|d| d.join("web-tabs"))
            .map_err(|e| DesktopError::new("web", e.to_string()))
    }

    /// The tab's own WebView2 data folder. Pages run in private mode, so it
    /// only holds the browser's own files; folders of closed tabs that
    /// couldn't be removed then (the browser still had them open) go on the
    /// first tab of the next run.
    pub fn tab_data_dir<R: Runtime>(
        app: &AppHandle<R>,
        tabs: &WebTabs,
        pane_id: Uuid,
    ) -> Result<PathBuf> {
        let base = base(app)?;
        let mut swept = SWEPT.lock().expect("web data sweep poisoned");
        if !*swept {
            *swept = true;
            let open: HashSet<String> = tabs
                .tabs
                .lock()
                .expect("web tabs poisoned")
                .keys()
                .map(|id| id.simple().to_string())
                .collect();
            if let Ok(dirs) = std::fs::read_dir(&base) {
                for d in dirs.flatten() {
                    if !open.contains(&*d.file_name().to_string_lossy()) {
                        let _ = std::fs::remove_dir_all(d.path());
                    }
                }
            }
        }
        Ok(base.join(pane_id.simple().to_string()))
    }

    /// Remove a closed tab's folder once its browser lets go of it.
    pub fn remove_tab_data_later<R: Runtime>(app: &AppHandle<R>, pane: String) {
        let Ok(dir) = base(app).map(|b| b.join(pane)) else {
            return;
        };
        std::thread::spawn(move || {
            for _ in 0..10 {
                std::thread::sleep(Duration::from_secs(1));
                if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
                    return;
                }
            }
        });
    }

    /// The web view windows wry made in `window`, as raw handles.
    pub fn containers<R: Runtime>(window: &Window<R>) -> Vec<isize> {
        let Ok(parent) = window.hwnd() else {
            return Vec::new();
        };
        let parent = HWND(parent.0 as _);
        let mut found = Vec::new();
        let mut after: Option<HWND> = None;
        // SAFETY: plain window lookups; a handle that went away just ends
        // the walk.
        while let Ok(h) =
            unsafe { FindWindowExW(Some(parent), after, w!("WRY_WEBVIEW"), PCWSTR::null()) }
        {
            if h.is_invalid() {
                break;
            }
            found.push(h.0 as isize);
            after = Some(h);
        }
        found
    }

    /// Destroy the web view windows that appeared since `before` and hold
    /// no web view: what a failed `add_child` leaves on top of the pane.
    pub fn drop_orphans<R: Runtime>(window: &Window<R>, before: &[isize]) {
        let orphans: Vec<isize> = containers(window)
            .into_iter()
            .filter(|h| !before.contains(h))
            // SAFETY: lookup of a window this thread just listed.
            .filter(|&h| unsafe { GetWindow(HWND(h as _), GW_CHILD) }.is_err())
            .collect();
        if orphans.is_empty() {
            return;
        }
        tracing::warn!(
            count = orphans.len(),
            "web tab: removing the failed web view's window"
        );
        let _ = window.run_on_main_thread(move || {
            for h in orphans {
                // SAFETY: the window belongs to this (the UI) thread, which
                // made it; nothing else holds it.
                let _ = unsafe { DestroyWindow(HWND(h as _)) };
            }
        });
    }
}
