//! Remember the main window's size, position and maximized state between launches.
//!
//! The window-state plugin only writes its file on a clean exit. On Windows the app is
//! often ended without one (hidden in the tray at log-off, killed by the installer on
//! update), so the window came back at its default size every time. We also write the
//! file a moment after the window stops moving or resizing, and when it is closed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager, Runtime, Window, WindowEvent, plugin::TauriPlugin};
use tauri_plugin_window_state::{AppHandleExt, StateFlags};

/// Only the main window: tab windows ("Open in new window") come and go.
const MAIN: &str = "main";
/// Wait this long after the last move/resize before writing, so a drag writes once.
const SAVE_DELAY: Duration = Duration::from_millis(800);

/// Not `VISIBLE`: a window hidden in the tray must still open on the next launch.
/// Not `DECORATIONS`: the main window draws its own title bar.
fn flags() -> StateFlags {
    StateFlags::SIZE | StateFlags::POSITION | StateFlags::MAXIMIZED | StateFlags::FULLSCREEN
}

pub fn plugin<R: Runtime>() -> TauriPlugin<R> {
    tauri_plugin_window_state::Builder::new()
        .with_state_flags(flags())
        .with_filter(|label| label == MAIN)
        .build()
}

static GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn on_window_event<R: Runtime>(window: &Window<R>, event: &WindowEvent) {
    if window.label() != MAIN {
        return;
    }
    match event {
        WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
            schedule_save(window.app_handle().clone())
        }
        // Close-to-tray hides the window instead of exiting: write now.
        WindowEvent::CloseRequested { .. } => save(window.app_handle()),
        _ => {}
    }
}

fn schedule_save<R: Runtime>(app: AppHandle<R>) {
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(SAVE_DELAY).await;
        if GENERATION.load(Ordering::SeqCst) == generation {
            save(&app);
        }
    });
}

fn save<R: Runtime>(app: &AppHandle<R>) {
    if let Err(e) = app.save_window_state(flags()) {
        tracing::debug!(error = %e, "window state not saved");
    }
}
