//! Extra app windows that hold terminal tabs ("Open in new window").
//!
//! Sessions live here in Rust, so moving a tab between windows never
//! reconnects: the sending window serialises its screen, Rust holds the
//! session's output until the receiving window attaches, and the receiver picks
//! up the tab from a mailbox. Each pane has one owning window. When a window
//! goes away without handing its tabs back (a crash), its panes go to `main`.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, Runtime, State, WebviewUrl, WebviewWindow,
    Window,
};
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::state::AppState;

pub const MAIN: &str = "main";
/// Emitted to one window when tabs are waiting for it in the mailbox.
pub const HANDOFF_EVENT: &str = "window-handoff";
const LABEL_PREFIX: &str = "tabs-";
/// Handoffs waiting for one window; more means the receiver is not reading them.
const MAILBOX_MAX: usize = 64;

/// A pane as its window last reported it, so another window can rebuild it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TrackedPane {
    pub id: Uuid,
    /// The UI's own pane record (target, title, …); opaque to Rust.
    pub pane: Value,
}

#[derive(Default)]
pub struct Windows {
    /// Window label → tabs waiting for it (opaque UI payloads).
    mail: Mutex<HashMap<String, Vec<Value>>>,
    /// Pane id → owning window label.
    owners: Mutex<HashMap<Uuid, String>>,
    /// Window label → its panes, for the crash fallback.
    tracked: Mutex<HashMap<String, Vec<TrackedPane>>>,
}

impl Windows {
    fn post(&self, label: &str, handoff: Value) -> Result<()> {
        let mut mail = self.mail.lock().expect("mail poisoned");
        let queue = mail.entry(label.to_string()).or_default();
        if queue.len() >= MAILBOX_MAX {
            return Err(DesktopError::invalid(
                "too many tabs waiting for that window",
            ));
        }
        queue.push(handoff);
        Ok(())
    }

    fn take(&self, label: &str) -> Vec<Value> {
        self.mail
            .lock()
            .expect("mail poisoned")
            .remove(label)
            .unwrap_or_default()
    }

    /// Record that `label` now shows these panes.
    pub fn own(&self, label: &str, panes: impl IntoIterator<Item = Uuid>) {
        let mut owners = self.owners.lock().expect("owners poisoned");
        for id in panes {
            owners.insert(id, label.to_string());
        }
    }

    /// Window that shows this session; `None` when no window took it (SFTP and the like).
    pub fn owner(&self, id: Uuid) -> Option<String> {
        self.owners
            .lock()
            .expect("owners poisoned")
            .get(&id)
            .cloned()
    }

    /// Panes still owned by `label`, with what the window last said about them.
    fn orphans(&self, label: &str) -> Vec<TrackedPane> {
        let owned: Vec<Uuid> = self
            .owners
            .lock()
            .expect("owners poisoned")
            .iter()
            .filter(|(_, l)| l.as_str() == label)
            .map(|(id, _)| *id)
            .collect();
        let tracked = self
            .tracked
            .lock()
            .expect("tracked poisoned")
            .remove(label)
            .unwrap_or_default();
        tracked
            .into_iter()
            .filter(|p| owned.contains(&p.id))
            .collect()
    }

    fn forget_window(&self, label: &str) {
        self.mail.lock().expect("mail poisoned").remove(label);
        self.tracked.lock().expect("tracked poisoned").remove(label);
        self.owners
            .lock()
            .expect("owners poisoned")
            .retain(|_, l| l.as_str() != label);
    }
}

fn hold_all(state: &AppState, panes: &[Uuid]) {
    for id in panes {
        // A pane whose session already ended has nothing to hold.
        let _ = state.sessions.hold(*id);
    }
}

fn new_label() -> String {
    let id = Uuid::new_v4().simple().to_string();
    format!("{LABEL_PREFIX}{}", &id[..12])
}

fn build_window<R: Runtime>(app: &AppHandle<R>, label: &str) -> Result<WebviewWindow<R>> {
    let builder =
        tauri::WebviewWindowBuilder::new(app, label, WebviewUrl::App("index.html".into()))
            .title("Labterm")
            .inner_size(1100.0, 720.0)
            .min_inner_size(600.0, 400.0)
            .decorations(false)
            .shadow(false);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.transparent(true);
    // Same as main: WebView2 needs the native handler off for HTML5 drag-and-drop.
    #[cfg(windows)]
    let builder = builder.disable_drag_drop_handler();
    builder
        .build()
        .map_err(|e| DesktopError::invalid(format!("cannot open window: {e}")))
}

/// Open a new window for the given tab. `panes` are the sessions it carries;
/// their output is held until the new window attaches them. `at_cursor` puts the
/// window under the mouse (a tab dragged out of the strip).
///
/// Async on purpose: a synchronous command runs on the main thread, and building
/// a webview window there deadlocks on Windows (WebView2), so the window never
/// showed up there.
#[tauri::command]
pub async fn window_open<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    windows: State<'_, Windows>,
    panes: Vec<Uuid>,
    handoff: Value,
    at_cursor: Option<bool>,
) -> Result<String> {
    let label = new_label();
    windows.post(&label, handoff)?;
    hold_all(&state, &panes);
    windows.own(&label, panes.iter().copied());
    let window = match build_window(&app, &label) {
        Ok(w) => w,
        Err(e) => {
            windows.forget_window(&label);
            return Err(e);
        }
    };
    // Grab point a little inside the new title bar, like a browser tab torn off.
    if let (Some(true), Ok(p)) = (at_cursor, app.cursor_position()) {
        let _ = window.set_position(PhysicalPosition::new(p.x as i32 - 120, p.y as i32 - 16));
    }
    let _ = window.set_focus();
    Ok(label)
}

/// Where a tab dragged out of a window's tab strip was let go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DropSpot {
    /// Over the window it came from: the drag was cancelled there.
    Inside,
    /// Over another Labterm window.
    Window { label: String },
    /// Over no Labterm window.
    Outside,
    /// The cursor position is not available (some Wayland sessions).
    Unknown,
}

/// A window's frame on screen, in physical pixels.
#[derive(Debug, Clone)]
struct Frame {
    label: String,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
}

fn spot_at(caller: &str, frames: &[Frame], x: f64, y: f64) -> DropSpot {
    let hit = |f: &&Frame| {
        x >= f64::from(f.x)
            && y >= f64::from(f.y)
            && x < f64::from(f.x) + f64::from(f.w)
            && y < f64::from(f.y) + f64::from(f.h)
    };
    let hits: Vec<&Frame> = frames.iter().filter(hit).collect();
    // Without the stacking order, the window the drag started in wins an overlap.
    if hits.iter().any(|f| f.label == caller) {
        return DropSpot::Inside;
    }
    match hits.first() {
        Some(f) => DropSpot::Window {
            label: f.label.clone(),
        },
        None => DropSpot::Outside,
    }
}

/// Which Labterm window, if any, is under the mouse right now.
#[tauri::command]
pub fn window_drop_spot<R: Runtime>(app: AppHandle<R>, window: Window<R>) -> DropSpot {
    let Ok(p) = app.cursor_position() else {
        return DropSpot::Unknown;
    };
    let frames: Vec<Frame> = app
        .webview_windows()
        .into_iter()
        .filter(|(l, _)| l == MAIN || l.starts_with(LABEL_PREFIX))
        .filter(|(_, w)| w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(true))
        .filter_map(|(label, w)| {
            let pos = w.outer_position().ok()?;
            let size = w.outer_size().ok()?;
            Some(Frame {
                label,
                x: pos.x,
                y: pos.y,
                w: size.width,
                h: size.height,
            })
        })
        .collect();
    spot_at(window.label(), &frames, p.x, p.y)
}

/// Move tabs to another open window (back to `main`, or onto another window).
#[tauri::command]
pub fn window_send<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    windows: State<'_, Windows>,
    to: String,
    panes: Vec<Uuid>,
    handoff: Value,
) -> Result<()> {
    let target = app
        .get_webview_window(&to)
        .ok_or_else(|| DesktopError::not_found(format!("window {to}")))?;
    windows.post(&to, handoff)?;
    hold_all(&state, &panes);
    windows.own(&to, panes.iter().copied());
    let _ = target.emit_to(to.as_str(), HANDOFF_EVENT, ());
    if to == MAIN {
        let _ = target.unminimize();
        let _ = target.show();
    }
    let _ = target.set_focus();
    Ok(())
}

/// Tabs waiting for the calling window.
#[tauri::command]
pub fn window_take(window: Window, windows: State<'_, Windows>) -> Vec<Value> {
    windows.take(window.label())
}

/// The calling window's panes, kept so `main` can take them over after a crash.
#[tauri::command]
pub fn window_track(window: Window, windows: State<'_, Windows>, panes: Vec<TrackedPane>) {
    if window.label() == MAIN {
        return;
    }
    windows
        .tracked
        .lock()
        .expect("tracked poisoned")
        .insert(window.label().to_string(), panes);
}

/// Labels of the open tab windows other than the caller, for "Move to window".
#[tauri::command]
pub fn window_list<R: Runtime>(app: AppHandle<R>, window: Window<R>) -> Vec<String> {
    let mut out: Vec<String> = app
        .webview_windows()
        .into_keys()
        .filter(|l| l != window.label() && (l == MAIN || l.starts_with(LABEL_PREFIX)))
        .collect();
    out.sort();
    out
}

/// A window is gone. Closing `main` closes the tab windows too (the app is
/// quitting); a tab window that did not hand its tabs back gives them to `main`.
pub fn on_destroyed<R: Runtime>(app: &AppHandle<R>, label: &str) {
    let windows = app.state::<Windows>();
    if label == MAIN {
        for (l, w) in app.webview_windows() {
            if l.starts_with(LABEL_PREFIX) {
                let _ = w.destroy();
            }
        }
        return;
    }
    if !label.starts_with(LABEL_PREFIX) {
        return;
    }
    let orphans = windows.orphans(label);
    windows.forget_window(label);
    if orphans.is_empty() {
        return;
    }
    let Some(main) = app.get_webview_window(MAIN) else {
        return;
    };
    let state = app.state::<AppState>();
    let live: Vec<TrackedPane> = orphans
        .into_iter()
        .filter(|p| state.sessions.info(p.id).is_ok())
        .collect();
    if live.is_empty() {
        return;
    }
    let ids: Vec<Uuid> = live.iter().map(|p| p.id).collect();
    hold_all(&state, &ids);
    windows.own(MAIN, ids);
    tracing::info!(
        window = label,
        panes = live.len(),
        "tab window closed without handing back, moving its sessions to main"
    );
    if windows
        .post(MAIN, serde_json::json!({ "orphans": live }))
        .is_ok()
    {
        let _ = main.emit_to(MAIN, HANDOFF_EVENT, ());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_is_per_window_and_drains() {
        let w = Windows::default();
        w.post("tabs-a", serde_json::json!(1)).unwrap();
        w.post("tabs-a", serde_json::json!(2)).unwrap();
        assert!(w.take("tabs-b").is_empty());
        assert_eq!(
            w.take("tabs-a"),
            vec![serde_json::json!(1), serde_json::json!(2)]
        );
        assert!(w.take("tabs-a").is_empty());
    }

    #[test]
    fn mailbox_is_bounded() {
        let w = Windows::default();
        for i in 0..MAILBOX_MAX {
            w.post("main", serde_json::json!(i)).unwrap();
        }
        assert!(w.post("main", serde_json::json!("one too many")).is_err());
    }

    #[test]
    fn orphans_are_tracked_panes_the_window_still_owns() {
        let w = Windows::default();
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        w.own("tabs-x", [a, b]);
        w.own("main", [c]);
        let pane = |id| TrackedPane {
            id,
            pane: serde_json::json!({}),
        };
        w.tracked
            .lock()
            .unwrap()
            .insert("tabs-x".into(), vec![pane(a), pane(b), pane(c)]);
        // b went back to main before the window died.
        w.own("main", [b]);
        let ids: Vec<Uuid> = w.orphans("tabs-x").into_iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![a]);
    }

    #[test]
    fn drop_spot_prefers_the_source_window() {
        let f = |label: &str, x, y| Frame {
            label: label.into(),
            x,
            y,
            w: 800,
            h: 600,
        };
        let frames = [f("main", 0, 0), f("tabs-a", 400, 300)];
        assert_eq!(spot_at("main", &frames, 500.0, 400.0), DropSpot::Inside);
        assert_eq!(
            spot_at("tabs-a", &frames, 100.0, 100.0),
            DropSpot::Window {
                label: "main".into()
            }
        );
        assert_eq!(spot_at("main", &frames, 1300.0, 100.0), DropSpot::Outside);
        // Right and bottom edges are outside.
        assert_eq!(spot_at("tabs-a", &frames, 800.0, 10.0), DropSpot::Outside);
    }

    #[test]
    fn labels_are_tab_windows() {
        let l = new_label();
        assert!(l.starts_with(LABEL_PREFIX));
        assert_ne!(l, new_label());
    }
}
