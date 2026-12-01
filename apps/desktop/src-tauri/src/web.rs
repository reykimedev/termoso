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
}

struct WebTab {
    webview: Webview,
    opened: WebOpened,
    start: Url,
    _proxy: WebProxy,
    /// SSH connection kept for links that go through SSH.
    conn: Option<HostConnection>,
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
    host_id: Uuid,
    vault_id: Option<Uuid>,
    scheme: String,
    port: u16,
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
    let conn = if let Some((via_id, via_label)) = webproxy::web_via(&store, resolved.host.id)? {
        // The Web section goes through another SSH host: every link is
        // dialled from there.
        let c = sessions::connect_host(&app, pane_id, via_id, vault_id).await?;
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
            webproxy::host_dialer(&store, resolved.host.id).await.ok();
        let needs_ssh = |l: &WebLink| l.via_ssh || direct.is_none();

        // Connect SSH only when the link being opened needs it; other SSH
        // links are left out of this tab rather than asking for a login
        // unasked.
        let conn = if needs_ssh(&link) {
            Some(sessions::connect_host(&app, pane_id, host_id, vault_id).await?)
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

    let proxy = WebProxy::start(target).await?;
    let start = Url::parse(&weblinks::url(&address, &link))
        .map_err(|e| DesktopError::invalid(format!("web link address: {e}")))?;
    let proxy_url = Url::parse(&proxy.url()).expect("loopback proxy URL");
    let nav_app = app.clone();
    let new_app = app.clone();
    let dl_app = app.clone();
    let load_app = app.clone();
    let title_app = app.clone();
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

    let r = rect(bounds);
    let webview = window
        .add_child(builder, r.position, r.size)
        .map_err(|e| DesktopError::new("web", format!("can't open the web view: {e}")))?;
    tracing::info!(%pane_id, host = %address, port, %via, "web tab opened");

    let opened = WebOpened {
        url: start.to_string(),
        label: if link.label.is_empty() {
            format!("{} {}", link.scheme, link.port)
        } else {
            link.label.clone()
        },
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
        },
    );
    if let Some(old) = old {
        close_tab(old).await;
    }
    Ok(opened)
}

async fn close_tab(tab: WebTab) {
    let _ = tab.webview.close();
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

/// "Find web UIs": probe the common ports through the host's path.
#[tauri::command]
pub async fn web_find(state: State<'_, AppState>, host_id: Uuid) -> Result<Vec<webproxy::Found>> {
    let store = state.store()?;
    let address = store.resolve_host(host_id)?.host.data.address;
    let dial = webproxy::host_dialer(&store, host_id).await?;
    Ok(webproxy::find(dial, &address, weblinks::COMMON_PORTS).await)
}
