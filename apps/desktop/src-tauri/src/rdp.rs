//! Remote desktop tabs for hosts with an RDP section (`labterm_client::rdp`).
//!
//! The session runs here; the tab draws what it reports on a canvas and
//! sends keys, mouse, size and clipboard text back. Screen updates go over a
//! binary channel (one rectangle per message), everything else as
//! `rdp://event` events. Graphical sessions are never recorded.
//!
//! Reach: the RDP section's "through SSH" (this host's SSH to `localhost`,
//! or another SSH host on to this address) keeps an SSH connection for the
//! tab; otherwise the host is dialled like its web links (VPN network, LAN
//! direct, straight).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use labterm_client::rdp::{self, Control, Event, Op, Pointer, Target};
use labterm_client::webproxy::{self, SshDial};
use labterm_core::model::Host;
use labterm_core::transport::TransportDial;
use serde::Serialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{DesktopError, Result};
use crate::sessions::{self, HostConnection};
use crate::state::AppState;

/// Frontend event for everything but screen updates.
pub const RDP_EVENT: &str = "rdp://event";

/// First byte of a screen update on the channel.
const FRAME: u8 = 1;

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum RdpEvent {
    /// The host has no pin yet: compare this certificate's fingerprint.
    Certificate {
        pane_id: Uuid,
        info: labterm_client::webcert::CertInfo,
    },
    Connected {
        pane_id: Uuid,
        width: u16,
        height: u16,
        security: String,
    },
    Resized {
        pane_id: Uuid,
        width: u16,
        height: u16,
    },
    /// `default`, `hidden` or `bitmap` (then `rgba` is base64 RGBA).
    Pointer {
        pane_id: Uuid,
        pointer: String,
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        rgba: Option<String>,
    },
    /// The remote side copied text.
    Clipboard { pane_id: Uuid, text: String },
    Closed {
        pane_id: Uuid,
        error: Option<String>,
    },
}

struct RdpTab {
    session: rdp::Session,
    host_id: Uuid,
    /// The certificate question waiting for the user, with its pin.
    question: Option<(oneshot::Sender<bool>, String)>,
    /// SSH kept open when the section goes through SSH.
    _ssh: Option<HostConnection>,
}

/// Open RDP tabs, by pane id.
#[derive(Default)]
pub struct RdpTabs {
    tabs: Mutex<HashMap<Uuid, RdpTab>>,
}

impl RdpTabs {
    fn with<T>(&self, pane_id: Uuid, f: impl FnOnce(&mut RdpTab) -> T) -> Result<T> {
        let mut tabs = self.tabs.lock().expect("rdp tabs poisoned");
        let tab = tabs
            .get_mut(&pane_id)
            .ok_or_else(|| DesktopError::invalid("this remote desktop is closed"))?;
        Ok(f(tab))
    }
}

/// What opening a tab did.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpOpened {
    /// No password is stored for the login: ask and open again with it.
    pub needs_password: bool,
    pub username: String,
    /// `LAN`, `direct`, `NetBird "home"`, `SSH`, `SSH via jump`.
    pub via: String,
    pub address: String,
    pub port: u16,
}

/// Open a host's remote desktop in the tab `pane_id`. `width`/`height` are
/// the tab's size in device pixels (used unless the section fixes a size).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn rdp_open(
    app: AppHandle,
    tabs: State<'_, RdpTabs>,
    pane_id: Uuid,
    host_id: Uuid,
    vault_id: Option<Uuid>,
    width: u16,
    height: u16,
    scale: u32,
    username: Option<String>,
    password: Option<String>,
    frames: Channel<InvokeResponseBody>,
) -> Result<RdpOpened> {
    if tabs
        .tabs
        .lock()
        .expect("rdp tabs poisoned")
        .contains_key(&pane_id)
    {
        return Err(DesktopError::invalid("this tab is already connected"));
    }
    let store = app.state::<AppState>().store()?;
    // Checks the vault the tab expects, like a terminal connect.
    let resolved = store.resolve_host_to_connect(host_id, vault_id)?;
    let host = resolved.host;
    let section = host
        .data
        .rdp
        .clone()
        .ok_or_else(|| DesktopError::invalid("this host has no RDP section"))?;
    let (stored_user, stored_password, domain) = rdp::login(&store, host_id)?;
    let username = username
        .map(|u| u.trim().to_owned())
        .filter(|u| !u.is_empty())
        .unwrap_or(stored_user);
    let password = match password {
        Some(p) => Some(Zeroizing::new(p)),
        None => stored_password,
    };
    let address = host.data.address.clone();
    let port = section.port.unwrap_or(rdp::DEFAULT_PORT);
    // TLS-only servers show their own login screen, so they may go without.
    let tls_only = section.security == labterm_core::model::RDP_SECURITY_TLS;
    let Some(password) = password.or_else(|| tls_only.then(|| Zeroizing::new(String::new())))
    else {
        return Ok(RdpOpened {
            needs_password: true,
            username,
            via: String::new(),
            address,
            port,
        });
    };
    if username.is_empty() && !tls_only {
        return Ok(RdpOpened {
            needs_password: true,
            username,
            via: String::new(),
            address,
            port,
        });
    }

    let (dial, ssh): (Arc<dyn TransportDial>, Option<HostConnection>) =
        if let Some(via) = section.via_host_id {
            let v = store.require::<Host>(via)?;
            let label = if v.data.label.is_empty() {
                v.data.address.clone()
            } else {
                v.data.label.clone()
            };
            let c = sessions::connect_host(&app, pane_id, via, Some(host.vault_id)).await?;
            (
                Arc::new(SshDial::through(c.client.clone(), &label, &address)),
                Some(c),
            )
        } else if section.via_ssh {
            let c = sessions::connect_host(&app, pane_id, host_id, Some(host.vault_id)).await?;
            (Arc::new(SshDial::new(c.client.clone())), Some(c))
        } else {
            (webproxy::rdp_dialer(&store, host_id).await?, None)
        };
    let via = dial.label();
    let (follow_size, (width, height)) = match (section.width, section.height) {
        (Some(w), Some(h)) => (false, (w, h)),
        _ => (true, rdp::fit_size(width, height)),
    };
    let target = Target {
        address: address.clone(),
        port,
        username: username.clone(),
        password,
        domain,
        security: section.security.clone(),
        width,
        height,
        scale: scale.clamp(100, 500),
        follow_size,
        pins: section.cert_pins.clone(),
    };
    let (tx, rx) = mpsc::channel(64);
    let session = rdp::start(dial, target, tx);
    tabs.tabs.lock().expect("rdp tabs poisoned").insert(
        pane_id,
        RdpTab {
            session,
            host_id,
            question: None,
            _ssh: ssh,
        },
    );
    tokio::spawn(forward(app.clone(), pane_id, rx, frames));
    Ok(RdpOpened {
        needs_password: false,
        username,
        via,
        address,
        port,
    })
}

/// Pass a session's events on to its tab until it closes.
async fn forward(
    app: AppHandle,
    pane_id: Uuid,
    mut rx: mpsc::Receiver<Event>,
    frames: Channel<InvokeResponseBody>,
) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    while let Some(ev) = rx.recv().await {
        let out = match ev {
            Event::Frame(f) => {
                let mut msg = Vec::with_capacity(16 + f.rgba.len());
                msg.extend_from_slice(&[FRAME, 0, 0, 0]);
                for v in [f.width, f.height, f.x, f.y, f.w, f.h] {
                    msg.extend_from_slice(&v.to_le_bytes());
                }
                msg.extend_from_slice(&f.rgba);
                if frames.send(InvokeResponseBody::Raw(msg)).is_err() {
                    // The tab is gone (reload): end the session.
                    close(&app, pane_id);
                }
                continue;
            }
            Event::Certificate { info, answer } => {
                let tabs = app.state::<RdpTabs>();
                let pin = info.pin.clone();
                let _ = tabs.with(pane_id, |t| t.question = Some((answer, pin)));
                RdpEvent::Certificate { pane_id, info }
            }
            Event::Connected {
                width,
                height,
                security,
            } => RdpEvent::Connected {
                pane_id,
                width,
                height,
                security: security.to_owned(),
            },
            Event::Resized { width, height } => RdpEvent::Resized {
                pane_id,
                width,
                height,
            },
            Event::Pointer(p) => match p {
                Pointer::Default | Pointer::Hidden => RdpEvent::Pointer {
                    pane_id,
                    pointer: if matches!(p, Pointer::Default) {
                        "default"
                    } else {
                        "hidden"
                    }
                    .to_owned(),
                    width: 0,
                    height: 0,
                    hotspot_x: 0,
                    hotspot_y: 0,
                    rgba: None,
                },
                Pointer::Bitmap {
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                    rgba,
                } => RdpEvent::Pointer {
                    pane_id,
                    pointer: "bitmap".to_owned(),
                    width,
                    height,
                    hotspot_x,
                    hotspot_y,
                    rgba: Some(b64.encode(rgba)),
                },
            },
            Event::Clipboard(text) => RdpEvent::Clipboard { pane_id, text },
            Event::Closed(error) => {
                app.state::<RdpTabs>()
                    .tabs
                    .lock()
                    .expect("rdp tabs poisoned")
                    .remove(&pane_id);
                RdpEvent::Closed { pane_id, error }
            }
        };
        let _ = app.emit(RDP_EVENT, out);
    }
}

fn close(app: &AppHandle, pane_id: Uuid) {
    let tab = app
        .state::<RdpTabs>()
        .tabs
        .lock()
        .expect("rdp tabs poisoned")
        .remove(&pane_id);
    drop(tab);
}

/// Keys and mouse from the tab.
#[tauri::command]
pub async fn rdp_input(tabs: State<'_, RdpTabs>, pane_id: Uuid, ops: Vec<Op>) -> Result<()> {
    tabs.with(pane_id, |t| t.session.send(Control::Input(ops)))?
}

/// The tab changed size (device pixels).
#[tauri::command]
pub async fn rdp_resize(
    tabs: State<'_, RdpTabs>,
    pane_id: Uuid,
    width: u16,
    height: u16,
    scale: u32,
) -> Result<()> {
    let (width, height) = rdp::fit_size(width, height);
    tabs.with(pane_id, |t| {
        t.session.send(Control::Resize {
            width,
            height,
            scale: scale.clamp(100, 500),
        })
    })?
}

/// Text on this device's clipboard, for pasting on the remote side.
#[tauri::command]
pub async fn rdp_clipboard(tabs: State<'_, RdpTabs>, pane_id: Uuid, text: String) -> Result<()> {
    if text.len() > rdp::MAX_CLIPBOARD {
        return Err(DesktopError::invalid("the clipboard text is too large"));
    }
    tabs.with(pane_id, |t| t.session.send(Control::LocalClipboard(text)))?
}

/// The user's answer to the certificate question; trusting stores the pin
/// on the host's RDP section.
#[tauri::command]
pub async fn rdp_trust(
    state: State<'_, AppState>,
    tabs: State<'_, RdpTabs>,
    pane_id: Uuid,
    accept: bool,
) -> Result<()> {
    let (question, host_id) = tabs.with(pane_id, |t| (t.question.take(), t.host_id))?;
    let Some((answer, pin)) = question else {
        return Err(DesktopError::invalid("nothing to confirm"));
    };
    if accept {
        // A member who may not edit the host still gets this session; the
        // question comes back next time.
        if let Err(e) = rdp::add_pin(&*state.store()?, host_id, &pin) {
            tracing::warn!(target: "labterm::rdp", %host_id, "rdp: pin not saved: {e}");
        }
    }
    let _ = answer.send(accept);
    Ok(())
}

/// The tab closed: end the session (gracefully, then for sure).
#[tauri::command]
pub async fn rdp_close(app: AppHandle, pane_id: Uuid) -> Result<()> {
    close(&app, pane_id);
    Ok(())
}
