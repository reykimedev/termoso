//! A real RDP server, when one is named (not in CI):
//!
//! ```sh
//! LABTERM_RDP_TEST='192.0.2.40:3389 alice secret' \
//!   cargo test -p labterm-client --features rdp --test rdp_live -- --nocapture
//! ```
//!
//! Connects, confirms the certificate, waits for the desktop, types, moves
//! the mouse, resizes, sends clipboard text and closes.
#![cfg(feature = "rdp")]

use std::sync::Arc;
use std::time::Duration;

use labterm_client::rdp::{self, Control, Event, Op, Target};
use labterm_client::webproxy::DirectDial;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[tokio::test]
async fn live_rdp_server() {
    let Ok(spec) = std::env::var("LABTERM_RDP_TEST") else {
        eprintln!("LABTERM_RDP_TEST not set; skipped");
        return;
    };
    let mut parts = spec.split_whitespace();
    let addr = parts.next().unwrap();
    let (host, port) = addr.rsplit_once(':').unwrap();
    let user = parts.next().unwrap().to_owned();
    let pass = parts.next().unwrap_or_default().to_owned();
    let security = std::env::var("LABTERM_RDP_SECURITY").unwrap_or_default();
    let (tx, mut rx) = mpsc::channel(64);
    let session = rdp::start(
        Arc::new(DirectDial {
            pin: None,
            ip_version: labterm_core::ssh::IpVersion::Auto,
        }),
        Target {
            address: host.to_owned(),
            port: port.parse().unwrap(),
            username: user,
            password: Zeroizing::new(pass),
            domain: None,
            security,
            width: 1024,
            height: 768,
            scale: 100,
            follow_size: true,
            pins: Vec::new(),
        },
        tx,
    );
    let mut frames = 0usize;
    let mut pixels = 0usize;
    let mut colours = std::collections::HashSet::new();
    let mut size = (0, 0);
    let mut typed: Option<tokio::time::Instant> = None;
    // The desktop as the updates paint it, for LABTERM_RDP_DUMP (a .ppm).
    let mut screen: Vec<u8> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    loop {
        if typed.is_some_and(|t| tokio::time::Instant::now() >= t) {
            typed = None;
            // Click into the window, then type `echo hi` and Enter.
            let mut ops = vec![
                Op::Move { x: 200, y: 200 },
                Op::Button {
                    button: 0,
                    down: true,
                },
                Op::Button {
                    button: 0,
                    down: false,
                },
            ];
            for code in [0x12, 0x2e, 0x23, 0x18, 0x39, 0x23, 0x17, 0x1c] {
                ops.push(Op::Key { code, down: true });
                ops.push(Op::Key { code, down: false });
            }
            session.send(Control::Input(ops)).unwrap();
            session
                .send(Control::Resize {
                    width: 1280,
                    height: 720,
                    scale: 100,
                })
                .unwrap();
        }
        let wait = typed.map_or(deadline, |t| t.min(deadline));
        let ev = match tokio::time::timeout_at(wait, rx.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => break,
            Err(_) if tokio::time::Instant::now() < deadline => continue,
            Err(_) => {
                session.send(Control::Close).unwrap();
                continue;
            }
        };
        match ev {
            Event::Certificate { info, answer } => {
                eprintln!("certificate {} ({})", info.fingerprint, info.subject);
                answer.send(true).unwrap();
            }
            Event::Connected {
                width,
                height,
                security,
            } => {
                eprintln!("connected {width}x{height} over {security}");
                size = (width, height);
                typed = Some(tokio::time::Instant::now() + Duration::from_secs(5));
                session
                    .send(Control::LocalClipboard("hello from labterm".into()))
                    .unwrap();
            }
            Event::Frame(f) => {
                frames += 1;
                let (w, h) = (usize::from(f.width), usize::from(f.height));
                if screen.len() != w * h * 3 {
                    screen = vec![0; w * h * 3];
                }
                for row in 0..usize::from(f.h) {
                    for col in 0..usize::from(f.w) {
                        let src = (row * usize::from(f.w) + col) * 4;
                        let dst = ((usize::from(f.y) + row) * w + usize::from(f.x) + col) * 3;
                        screen[dst..dst + 3].copy_from_slice(&f.rgba[src..src + 3]);
                    }
                }
                pixels += usize::from(f.w) * usize::from(f.h);
                for px in f.rgba.chunks(4).step_by(97) {
                    colours.insert([px[0], px[1], px[2]]);
                }
            }
            Event::Resized { width, height } => {
                eprintln!("resized to {width}x{height}");
                size = (width, height);
            }
            Event::Pointer(_) => {}
            Event::Clipboard(t) => eprintln!("remote clipboard: {t:?}"),
            Event::Closed(why) => {
                eprintln!("closed: {why:?}");
                break;
            }
        }
    }
    eprintln!(
        "{frames} updates, {pixels} pixels, {} colours, desktop {}x{}",
        colours.len(),
        size.0,
        size.1
    );
    if let Ok(path) = std::env::var("LABTERM_RDP_DUMP")
        && !screen.is_empty()
    {
        let mut out = format!("P6 {} {} 255\n", size.0, size.1).into_bytes();
        out.extend_from_slice(&screen);
        std::fs::write(path, out).unwrap();
    }
    assert!(size.0 > 0, "never connected");
    assert!(frames > 0, "no screen updates");
    assert!(colours.len() > 1, "the screen is one colour");
}
