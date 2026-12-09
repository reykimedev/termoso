//! Remote desktop (RDP) sessions: the connection behind a host's RDP tab.
//!
//! The session runs in this process on IronRDP. It dials the host the way
//! the host's other connections go ([`crate::webproxy::host_dialer`], or an
//! SSH tunnel) and hands the shell decoded screen updates; the shell sends
//! keys, mouse, text clipboard and size changes back. Nothing listens on a
//! local port and no password is written anywhere.
//!
//! Trust: RDP servers mostly use a self-signed certificate, so it is checked
//! against the host's pins (`HostRdp::cert_pins`, SPKI SHA-256 like web link
//! pins), never against the system's CAs or names. A host without pins asks
//! the user to compare the fingerprint before anything else is sent; that
//! first-use confirmation is allowed for RDP only. A key that isn't pinned
//! on a host that has pins stops the session. The TLS handshake signatures
//! are verified, so the session is bound to the pinned key, and NLA
//! (CredSSP) binds the login to it as well.
//!
//! Step one: screen, keyboard, mouse, text clipboard and resize. No audio,
//! drives, printers or smart cards are offered to the server.

use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest,
    FileContentsResponse, FormatDataRequest, FormatDataResponse, LockDataId,
};
use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{ClientConnector, ConnectionResult, Credentials, DesktopSize};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use labterm_core::transport::{BoxStream, TransportDial};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::rustls;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{DigitallySignedStruct, SignatureScheme};
use zeroize::Zeroizing;

use crate::error::{ClientError, Result};
use crate::webcert::{self, CertInfo};

/// Default RDP port.
pub const DEFAULT_PORT: u16 = 3389;
/// Time to reach the host and finish the TLS handshake.
const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Time the user has to compare a fingerprint.
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(300);
/// Text clipboard larger than this is not sent either way.
pub const MAX_CLIPBOARD: usize = 1024 * 1024;

/// What a session connects to, resolved from a host and its vault login.
pub struct Target {
    /// The host's address as configured (also the TLS server name).
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: Zeroizing<String>,
    pub domain: Option<String>,
    /// `""`, `nla` or `tls` (`HostRdp::security`).
    pub security: String,
    /// Desktop size in pixels.
    pub width: u16,
    pub height: u16,
    /// Desktop scale in percent (100 = 96 dpi).
    pub scale: u32,
    /// Whether the size follows the tab (resizes are sent to the server).
    pub follow_size: bool,
    /// Trusted server keys; empty = ask on first connect.
    pub pins: Vec<String>,
}

/// One rectangle of the screen that changed, RGBA.
#[derive(Debug, Clone)]
pub struct Frame {
    /// Size of the whole desktop.
    pub width: u16,
    pub height: u16,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    /// `w * h * 4` bytes, row by row, alpha opaque.
    pub rgba: Vec<u8>,
}

/// The server's mouse pointer.
#[derive(Debug, Clone)]
pub enum Pointer {
    Default,
    Hidden,
    /// RGBA (straight alpha) image with its hotspot.
    Bitmap {
        width: u16,
        height: u16,
        hotspot_x: u16,
        hotspot_y: u16,
        rgba: Vec<u8>,
    },
}

/// What a session reports.
#[derive(Debug)]
pub enum Event {
    /// The host has no pin yet: show the certificate and answer whether to
    /// trust it (and store its pin). Nothing else is sent until answered.
    Certificate {
        info: CertInfo,
        answer: oneshot::Sender<bool>,
    },
    /// Logged in; the desktop has this size.
    Connected {
        width: u16,
        height: u16,
        /// `NLA` or `TLS`.
        security: &'static str,
    },
    /// The desktop changed size (resize or reactivation).
    Resized {
        width: u16,
        height: u16,
    },
    Frame(Frame),
    Pointer(Pointer),
    /// The remote side copied text.
    Clipboard(String),
    /// The session ended: `None` when the user or server closed it.
    Closed(Option<String>),
}

/// Input from the tab, in desktop pixels and PC scancodes.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Op {
    /// Set 1 scancode; `0xE0xx` for extended keys.
    Key {
        code: u16,
        down: bool,
    },
    /// A character typed without a known key (IME, dead keys).
    Unicode {
        ch: char,
        down: bool,
    },
    Move {
        x: u16,
        y: u16,
    },
    /// Web button numbers: 0 left, 1 middle, 2 right, 3 back, 4 forward.
    Button {
        button: u8,
        down: bool,
    },
    /// Wheel steps (120 per notch); positive = up / right.
    Wheel {
        vertical: bool,
        units: i16,
    },
    /// Let go of every key and button (the tab lost focus).
    ReleaseAll,
}

/// What the shell sends a running session.
#[derive(Debug)]
pub enum Control {
    Input(Vec<Op>),
    /// The tab's size in device pixels, and its scale in percent.
    Resize {
        width: u16,
        height: u16,
        scale: u32,
    },
    /// Text on this device's clipboard, offered to the remote side.
    LocalClipboard(String),
    Close,
    Clipboard(ClipboardMessage),
}

/// A running session; dropping it ends the session.
pub struct Session {
    control: mpsc::UnboundedSender<Control>,
    task: tokio::task::JoinHandle<()>,
}

impl Session {
    /// Send keys, mouse, a size change, clipboard text or a close.
    pub fn send(&self, c: Control) -> Result<()> {
        self.control
            .send(c)
            .map_err(|_| ClientError::invalid("the remote desktop session has ended"))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.control.send(Control::Close);
        // Give a graceful shutdown a moment, then stop for sure.
        let task = self.task.abort_handle();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            task.abort();
        });
    }
}

/// Start a session to `target` over `dial`. Events arrive on `events`; the
/// last one is always [`Event::Closed`].
pub fn start(dial: Arc<dyn TransportDial>, target: Target, events: mpsc::Sender<Event>) -> Session {
    let (control, rx) = mpsc::unbounded_channel();
    let clip_tx = control.clone();
    let task = tokio::spawn(async move {
        let end = run(dial, target, &events, rx, clip_tx).await;
        let _ = events.send(Event::Closed(end.err())).await;
    });
    Session { control, task }
}

async fn run(
    dial: Arc<dyn TransportDial>,
    target: Target,
    events: &mpsc::Sender<Event>,
    mut control: mpsc::UnboundedReceiver<Control>,
    clip_tx: mpsc::UnboundedSender<Control>,
) -> std::result::Result<(), String> {
    let local_text = Arc::new(Mutex::new(None::<String>));
    let started = std::time::Instant::now();
    let (result, framed, security) = connect(
        dial.as_ref(),
        &target,
        events,
        Box::new(Clipboard {
            tx: clip_tx,
            events: events.clone(),
            local: local_text.clone(),
        }),
    )
    .await?;
    tracing::info!(
        target: "labterm::rdp",
        host = %target.address,
        port = target.port,
        via = %dial.label(),
        security,
        ms = started.elapsed().as_millis() as u64,
        "rdp: connected"
    );
    let size = result.desktop_size;
    let _ = events
        .send(Event::Connected {
            width: size.width,
            height: size.height,
            security,
        })
        .await;
    let end = active(result, framed, &target, events, &mut control, &local_text).await;
    tracing::info!(
        target: "labterm::rdp",
        host = %target.address,
        port = target.port,
        ms = started.elapsed().as_millis() as u64,
        ok = end.is_ok(),
        "rdp: session closed"
    );
    end
}

// ───────────────────────────── stream ─────────────────────────────

/// IronRDP's tokio framing wants a `Sync` stream; a dialled stream is only
/// `Send`. The mutex is never contended: each half is polled by one task.
struct SyncStream(Mutex<BoxStream>);

impl SyncStream {
    fn inner(self: Pin<&mut Self>) -> Pin<&mut BoxStream> {
        Pin::new(self.get_mut().0.get_mut().expect("rdp stream poisoned"))
    }
}

impl AsyncRead for SyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner().poll_read(cx, buf)
    }
}

impl AsyncWrite for SyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.inner().poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner().poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.inner().poll_shutdown(cx)
    }
}

type Tls = tokio_rustls::client::TlsStream<SyncStream>;
type Upgraded = ironrdp_tokio::TokioFramed<Tls>;

// ───────────────────────────── TLS ─────────────────────────────

/// Takes the server's certificate as it is, keeps it for the pin check
/// after the handshake, and verifies the handshake signatures with its key
/// (so the connection really is with whoever holds that key).
#[derive(Debug)]
struct PinLater {
    seen: Mutex<Option<Vec<u8>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinLater {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        *self.seen.lock().expect("rdp cert poisoned") = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// rustls deprecates ring for lacking post-quantum key exchange; the
// workspace keeps ring on purpose (see webcert.rs).
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

async fn tls(stream: SyncStream, address: &str) -> Result<(Tls, Vec<u8>)> {
    let provider = Arc::new(ring_provider());
    let verifier = Arc::new(PinLater {
        seen: Mutex::new(None),
        provider: provider.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::invalid(format!("TLS: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let host = address.trim().trim_start_matches('[').trim_end_matches(']');
    // Names aren't checked (only the pinned key is); the name is only SNI.
    let name = ServerName::try_from(host.to_owned())
        .unwrap_or_else(|_| ServerName::try_from("rdp.invalid").expect("static name"));
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|e| ClientError::invalid(format!("TLS with the RDP server failed: {e}")))?;
    let der = verifier
        .seen
        .lock()
        .expect("rdp cert poisoned")
        .take()
        .ok_or_else(|| ClientError::invalid("the RDP server showed no certificate"))?;
    Ok((tls, der))
}

/// The certificate's public key as CredSSP binds it (the BIT STRING of the
/// SubjectPublicKeyInfo).
fn credssp_public_key(der: &[u8]) -> Result<Vec<u8>> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, c) = X509Certificate::from_der(der)
        .map_err(|_| ClientError::invalid("the RDP server's certificate can't be read"))?;
    Ok(c.public_key().subject_public_key.data.to_vec())
}

/// Whether the session may go on with this certificate: pinned, or
/// confirmed by the user now (the first connect of a host without pins).
pub async fn check_certificate(
    pins: &[String],
    der: &[u8],
    events: &mpsc::Sender<Event>,
) -> Result<()> {
    if webcert::trusts(pins, der) {
        return Ok(());
    }
    let info = webcert::info(der)?;
    if !pins.is_empty() {
        return Err(ClientError::invalid(format!(
            "the RDP server's certificate changed (key {}); the session was stopped. \
             If the server got a new certificate, remove the old pin in the host's RDP section",
            info.pin
        )));
    }
    let (tx, rx) = oneshot::channel();
    events
        .send(Event::Certificate { info, answer: tx })
        .await
        .map_err(|_| ClientError::invalid("closed"))?;
    match tokio::time::timeout(CONFIRM_TIMEOUT, rx).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) | Ok(Err(_)) => Err(ClientError::invalid(
            "the RDP server's certificate was not trusted",
        )),
        Err(_) => Err(ClientError::invalid(
            "nobody confirmed the RDP server's certificate",
        )),
    }
}

// ───────────────────────────── connect ─────────────────────────────

/// Client name sent to the server (shown in its session list).
const CLIENT_NAME: &str = "Labterm";

fn config(t: &Target) -> ironrdp_connector::Config {
    use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, client_codecs_capabilities};
    use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
    use labterm_core::model::{RDP_SECURITY_NLA, RDP_SECURITY_TLS};
    ironrdp_connector::Config {
        desktop_size: DesktopSize {
            width: t.width,
            height: t.height,
        },
        monitor_layout: None,
        desktop_scale_factor: t.scale,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_standard_rdp_security: false,
        enable_tls: t.security != RDP_SECURITY_NLA,
        enable_credssp: t.security != RDP_SECURITY_TLS,
        credentials: Credentials::UsernamePassword {
            username: t.username.clone(),
            password: t.password.to_string(),
        },
        domain: t.domain.clone(),
        client_build: 0,
        client_name: CLIENT_NAME.to_owned(),
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(ironrdp_connector::BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: client_codecs_capabilities(&[]).unwrap_or_default(),
        }),
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        // TLS-only servers (xrdp) take the login from here instead of
        // showing their own login screen.
        autologon: !t.password.is_empty(),
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    }
}

/// CredSSP's Kerberos needs a KDC; step one logs in with NTLM only.
struct NoKdc;

impl ironrdp_tokio::NetworkClient for NoKdc {
    async fn send(
        &mut self,
        _: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!(
            "Kerberos (KDC) logins are not supported yet"
        ))
    }
}

fn rdp_err(what: &str, e: impl std::fmt::Display) -> ClientError {
    ClientError::invalid(format!("{what}: {e}"))
}

async fn connect(
    dial: &dyn TransportDial,
    t: &Target,
    events: &mpsc::Sender<Event>,
    clipboard: Box<dyn CliprdrBackend>,
) -> std::result::Result<(ConnectionResult, Upgraded, &'static str), String> {
    let inner = async {
        let stream = dial.dial(&t.address, t.port).await.map_err(|e| {
            ClientError::invalid(format!("can't reach {}:{}: {e}", t.address, t.port))
        })?;
        let mut framed = ironrdp_tokio::TokioFramed::new(SyncStream(Mutex::new(stream)));
        let drdynvc = ironrdp_dvc::DrdynvcClient::new()
            .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
        let mut connector =
            ClientConnector::new(config(t), SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0))
                .with_static_channel(drdynvc)
                .with_static_channel(ironrdp_cliprdr::Cliprdr::new(clipboard));
        let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector)
            .await
            .map_err(|e| rdp_err("RDP negotiation", e))?;
        let (stream, leftover) = framed.into_inner();
        Ok::<_, ClientError>((stream, leftover, connector, should_upgrade))
    };
    let (stream, leftover, mut connector, should_upgrade) =
        tokio::time::timeout(DIAL_TIMEOUT, inner)
            .await
            .map_err(|_| format!("{}:{} didn't answer in time", t.address, t.port))?
            .map_err(|e| e.to_string())?;
    let (tls, der) = tokio::time::timeout(DIAL_TIMEOUT, tls(stream, &t.address))
        .await
        .map_err(|_| "the TLS handshake with the RDP server timed out".to_owned())?
        .map_err(|e| e.to_string())?;
    check_certificate(&t.pins, &der, events)
        .await
        .map_err(|e| e.to_string())?;
    let nla = connector.should_perform_credssp();
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new_with_leftover(tls, leftover);
    let public_key = credssp_public_key(&der).map_err(|e| e.to_string())?;
    let result = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut NoKdc,
        ironrdp_connector::ServerName::new(t.address.clone()),
        public_key,
        None,
    )
    .await
    .and_then(|o| o.into_connected())
    .map_err(|e| login_error(&e))?;
    Ok((result, framed, if nla { "NLA" } else { "TLS" }))
}

/// A connector error in words a user can act on.
fn login_error(e: &ironrdp_connector::ConnectorError) -> String {
    let text = e.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("logon") || lower.contains("credential") || lower.contains("access denied") {
        format!("the RDP server refused the login: {text}")
    } else if lower.contains("negotiation") {
        format!(
            "the RDP server doesn't offer the security this host asks for \
             (NLA or TLS in its RDP section): {text}"
        )
    } else {
        format!("RDP login failed: {text}")
    }
}

// ───────────────────────────── session ─────────────────────────────

fn session_err(what: &str, e: impl std::fmt::Display) -> String {
    format!("{what}: {e}")
}

/// The part of the decoded desktop inside `r`, RGBA rows.
fn region(image: &DecodedImage, r: &ironrdp_pdu::geometry::InclusiveRectangle) -> Option<Frame> {
    let (iw, ih) = (image.width(), image.height());
    if iw == 0 || ih == 0 {
        return None;
    }
    let x = r.left.min(iw - 1);
    let y = r.top.min(ih - 1);
    let right = r.right.min(iw - 1);
    let bottom = r.bottom.min(ih - 1);
    if right < x || bottom < y {
        return None;
    }
    let (w, h) = (right - x + 1, bottom - y + 1);
    let stride = image.stride();
    let bpp = image.bytes_per_pixel();
    let data = image.data();
    let mut rgba = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
    for row in y..=bottom {
        let start = usize::from(row) * stride + usize::from(x) * bpp;
        let line = &data[start..start + usize::from(w) * bpp];
        for px in line.chunks_exact(bpp) {
            rgba.extend_from_slice(&[px[0], px[1], px[2], 0xff]);
        }
    }
    Some(Frame {
        width: iw,
        height: ih,
        x,
        y,
        w,
        h,
        rgba,
    })
}

/// Smallest rectangle holding both.
fn union(
    a: Option<ironrdp_pdu::geometry::InclusiveRectangle>,
    b: &ironrdp_pdu::geometry::InclusiveRectangle,
) -> ironrdp_pdu::geometry::InclusiveRectangle {
    match a {
        None => b.clone(),
        Some(a) => ironrdp_pdu::geometry::InclusiveRectangle {
            left: a.left.min(b.left),
            top: a.top.min(b.top),
            right: a.right.max(b.right),
            bottom: a.bottom.max(b.bottom),
        },
    }
}

fn pointer_rgba(p: &ironrdp_graphics::pointer::DecodedPointer) -> Vec<u8> {
    // IronRDP hands premultiplied alpha; canvases take straight alpha.
    let mut out = p.bitmap_data.clone();
    for px in out.as_chunks_mut::<4>().0 {
        let a = u16::from(px[3]);
        if a != 0 && a != 255 {
            for c in &mut px[..3] {
                *c = ((u16::from(*c) * 255 + a / 2) / a).min(255) as u8;
            }
        }
    }
    out
}

fn to_operation(op: &Op) -> Option<Operation> {
    Some(match *op {
        Op::Key { code, down } => {
            let sc = Scancode::from_u16(code);
            if down {
                Operation::KeyPressed(sc)
            } else {
                Operation::KeyReleased(sc)
            }
        }
        Op::Unicode { ch, down } => {
            if down {
                Operation::UnicodeKeyPressed(ch)
            } else {
                Operation::UnicodeKeyReleased(ch)
            }
        }
        Op::Move { x, y } => Operation::MouseMove(MousePosition { x, y }),
        Op::Button { button, down } => {
            let b = MouseButton::from_web_button(button)?;
            if down {
                Operation::MouseButtonPressed(b)
            } else {
                Operation::MouseButtonReleased(b)
            }
        }
        Op::Wheel { vertical, units } => Operation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: units,
        }),
        Op::ReleaseAll => return None,
    })
}

/// Turn tab input into fast-path events, keeping track of what is held.
pub fn input_events(db: &mut Database, ops: &[Op]) -> Vec<FastPathInputEvent> {
    let mut out = Vec::new();
    let mut batch = Vec::new();
    for op in ops {
        if matches!(op, Op::ReleaseAll) {
            out.extend(db.apply(std::mem::take(&mut batch)));
            out.extend(db.release_all());
        } else if let Some(o) = to_operation(op) {
            batch.push(o);
        }
    }
    out.extend(db.apply(batch));
    out
}

#[allow(clippy::too_many_arguments)]
async fn active(
    result: ConnectionResult,
    framed: Upgraded,
    t: &Target,
    events: &mpsc::Sender<Event>,
    control: &mut mpsc::UnboundedReceiver<Control>,
    local_text: &Arc<Mutex<Option<String>>>,
) -> std::result::Result<(), String> {
    let (mut reader, mut writer) = ironrdp_tokio::split_tokio_framed(framed);
    let size = result.desktop_size;
    let mut image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
    let activation = result.activation_factory;
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let mut db = Database::new();
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut closing = false;

    loop {
        let outputs = tokio::select! {
            frame = reader.read_pdu() => {
                let (action, payload) = match frame {
                    Ok(f) => f,
                    // The server hangs up after a graceful shutdown.
                    Err(_) if closing => return Ok(()),
                    Err(e) => return Err(session_err("connection lost", e)),
                };
                stage
                    .process(&mut image, action, &payload, None)
                    .map_err(|e| session_err("RDP", e))?
            }
            c = control.recv() => {
                let c = c.unwrap_or(Control::Close);
                match c {
                    Control::Input(ops) => {
                        let ev = input_events(&mut db, &ops);
                        if ev.is_empty() {
                            Vec::new()
                        } else {
                            stage
                                .process_fastpath_input(&mut image, &ev)
                                .map_err(|e| session_err("RDP input", e))?
                        }
                    }
                    Control::Resize { width, height, scale } => {
                        if !t.follow_size {
                            Vec::new()
                        } else {
                            let (w, h) = MonitorLayoutEntry::adjust_display_size(
                                u32::from(width),
                                u32::from(height),
                            );
                            match stage.encode_resize(w, h, Some(scale), None) {
                                Some(frame) => vec![ActiveStageOutput::ResponseFrame(
                                    frame.map_err(|e| session_err("RDP resize", e))?,
                                )],
                                // The server can't resize live (no display
                                // control): the tab scales the picture.
                                None => Vec::new(),
                            }
                        }
                    }
                    Control::LocalClipboard(text) => {
                        if text.len() > MAX_CLIPBOARD {
                            Vec::new()
                        } else {
                            *local_text.lock().expect("clipboard poisoned") = Some(text);
                            clipboard_send(
                                &mut stage,
                                ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(
                                    ClipboardFormatId::CF_UNICODETEXT,
                                )]),
                            )?
                        }
                    }
                    Control::Clipboard(m) => clipboard_send(&mut stage, m)?,
                    Control::Close => {
                        closing = true;
                        stage.graceful_shutdown().map_err(|e| session_err("RDP", e))?
                    }
                }
            }
            _ = tick.tick() => {
                match stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() {
                    Some(c) => match c.drive_timeouts() {
                        Ok(m) => {
                            let frame = stage
                                .process_svc_processor_messages(m)
                                .map_err(|e| session_err("RDP clipboard", e))?;
                            if frame.is_empty() {
                                Vec::new()
                            } else {
                                vec![ActiveStageOutput::ResponseFrame(frame)]
                            }
                        }
                        Err(_) => Vec::new(),
                    },
                    None => Vec::new(),
                }
            }
        };

        let mut dirty = None;
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => writer
                    .get_inner_mut()
                    .0
                    .write_all(&frame)
                    .await
                    .map_err(|e| session_err("connection lost", e))?,
                ActiveStageOutput::GraphicsUpdate(r) => dirty = Some(union(dirty, &r)),
                ActiveStageOutput::PointerDefault => {
                    let _ = events.send(Event::Pointer(Pointer::Default)).await;
                }
                ActiveStageOutput::PointerHidden => {
                    let _ = events.send(Event::Pointer(Pointer::Hidden)).await;
                }
                ActiveStageOutput::PointerPosition { .. } => {}
                ActiveStageOutput::PointerBitmap(p) => {
                    let _ = events
                        .send(Event::Pointer(Pointer::Bitmap {
                            width: p.width,
                            height: p.height,
                            hotspot_x: p.hotspot_x,
                            hotspot_y: p.hotspot_y,
                            rgba: pointer_rgba(&p),
                        }))
                        .await;
                }
                ActiveStageOutput::DeactivateAll => {
                    // Deactivation-reactivation (a resize the server applied,
                    // or a reconnect inside the session).
                    let mut seq = activation.create();
                    let mut buf = ironrdp_core::WriteBuf::new();
                    loop {
                        let written = ironrdp_tokio::single_sequence_step_read(
                            &mut reader,
                            &mut seq,
                            &mut buf,
                        )
                        .await
                        .map_err(|e| session_err("RDP reactivation", e))?;
                        if written.size().is_some() {
                            writer
                                .get_inner_mut()
                                .0
                                .write_all(buf.filled())
                                .await
                                .map_err(|e| session_err("connection lost", e))?;
                        }
                        if let ConnectionActivationState::Finalized {
                            desktop_size,
                            share_id,
                            enable_server_pointer,
                            pointer_software_rendering,
                            static_channel_chunk_size,
                            ..
                        } = seq.connection_activation_state()
                        {
                            image = DecodedImage::new(
                                PixelFormat::RgbA32,
                                desktop_size.width,
                                desktop_size.height,
                            );
                            if !stage.reactivate(
                                seq.io_channel_id(),
                                seq.user_channel_id(),
                                share_id,
                                enable_server_pointer,
                                pointer_software_rendering,
                                static_channel_chunk_size,
                            ) {
                                return Err("the RDP server reactivated with bad settings".into());
                            }
                            dirty = None;
                            let _ = events
                                .send(Event::Resized {
                                    width: desktop_size.width,
                                    height: desktop_size.height,
                                })
                                .await;
                            break;
                        }
                    }
                }
                ActiveStageOutput::Terminate(reason) => {
                    use ironrdp_session::GracefulDisconnectReason as R;
                    return match reason {
                        R::UserInitiated => Ok(()),
                        R::ServerInitiated => Err("the server ended the session".to_owned()),
                        R::Other(why) => Err(format!("the server ended the session: {why}")),
                    };
                }
                ActiveStageOutput::ServerRedirection(_) => {
                    return Err(
                        "the server redirected the session to another server (not supported yet)"
                            .to_owned(),
                    );
                }
                ActiveStageOutput::LogonErrors(e) => {
                    tracing::debug!(target: "labterm::rdp", ?e, "rdp: logon notice");
                }
                _ => {}
            }
        }
        if let Some(r) = dirty
            && let Some(f) = region(&image, &r)
        {
            events
                .send(Event::Frame(f))
                .await
                .map_err(|_| "the tab closed".to_owned())?;
        }
    }
}

// ───────────────────────────── clipboard ─────────────────────────────

fn clipboard_send(
    stage: &mut ActiveStage,
    m: ClipboardMessage,
) -> std::result::Result<Vec<ActiveStageOutput>, String> {
    let Some(c) = stage.get_svc_processor_mut::<ironrdp_cliprdr::CliprdrClient>() else {
        return Ok(Vec::new());
    };
    let msgs = match m {
        ClipboardMessage::SendInitiateCopy(formats) => c.initiate_copy(&formats),
        ClipboardMessage::SendFormatData(r) => c.submit_format_data(r),
        ClipboardMessage::SendInitiatePaste(f) => c.initiate_paste(f),
        // Text only in step one: no files.
        ClipboardMessage::SendFileContentsRequest(_)
        | ClipboardMessage::SendFileContentsResponse(_)
        | ClipboardMessage::SendInitiateFileCopy(_) => return Ok(Vec::new()),
        ClipboardMessage::Error(e) => {
            tracing::debug!(target: "labterm::rdp", "clipboard: {e}");
            return Ok(Vec::new());
        }
    }
    .map_err(|e| session_err("RDP clipboard", e))?;
    let frame = stage
        .process_svc_processor_messages(msgs)
        .map_err(|e| session_err("RDP clipboard", e))?;
    Ok(if frame.is_empty() {
        Vec::new()
    } else {
        vec![ActiveStageOutput::ResponseFrame(frame)]
    })
}

/// Text clipboard both ways. Remote copies are fetched as Unicode text and
/// reported; requests for local text are answered with what the tab last
/// offered.
#[derive(Debug)]
struct Clipboard {
    tx: mpsc::UnboundedSender<Control>,
    events: mpsc::Sender<Event>,
    local: Arc<Mutex<Option<String>>>,
}

ironrdp_core::impl_as_any!(Clipboard);

impl Clipboard {
    fn send(&self, m: ClipboardMessage) {
        let _ = self.tx.send(Control::Clipboard(m));
    }
}

impl CliprdrBackend for Clipboard {
    fn temporary_directory(&self) -> &str {
        ""
    }
    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::empty()
    }
    fn on_ready(&mut self) {}
    fn on_request_format_list(&mut self) {
        let formats = if self.local.lock().expect("clipboard poisoned").is_some() {
            vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            Vec::new()
        };
        self.send(ClipboardMessage::SendInitiateCopy(formats));
    }
    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        if formats
            .iter()
            .any(|f| f.id() == ClipboardFormatId::CF_UNICODETEXT)
        {
            self.send(ClipboardMessage::SendInitiatePaste(
                ClipboardFormatId::CF_UNICODETEXT,
            ));
        }
    }
    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let text = self.local.lock().expect("clipboard poisoned").clone();
        let response = match text {
            Some(t) if request.format == ClipboardFormatId::CF_UNICODETEXT => {
                FormatDataResponse::new_unicode_string(&t)
            }
            _ => FormatDataResponse::new_error(),
        };
        self.send(ClipboardMessage::SendFormatData(response));
    }
    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() || response.data().len() > MAX_CLIPBOARD * 2 {
            return;
        }
        if let Ok(text) = response.to_unicode_string() {
            let text = text.trim_end_matches('\0').to_owned();
            let _ = self.events.try_send(Event::Clipboard(text));
        }
    }
    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
}

/// A desktop size the server takes: within the RDP limits, width even.
pub fn fit_size(width: u16, height: u16) -> (u16, u16) {
    let (w, h) = MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
    let clamp = |v: u32| {
        u16::try_from(v.clamp(
            u32::from(crate::hosts::RDP_MIN_SIZE),
            u32::from(crate::hosts::RDP_MAX_SIZE),
        ))
        .unwrap_or(crate::hosts::RDP_MAX_SIZE)
    };
    (clamp(w) & !1, clamp(h))
}

/// Trust `pin` for the host's RDP port from now on (the user confirmed the
/// fingerprint on first connect).
pub fn add_pin(store: &labterm_core::store::Store, host_id: uuid::Uuid, pin: &str) -> Result<()> {
    let mut h = store.require::<labterm_core::model::Host>(host_id)?;
    let Some(rdp) = h.data.rdp.as_mut() else {
        return Err(ClientError::invalid("this host has no RDP section"));
    };
    if !rdp.cert_pins.iter().any(|p| p == pin) {
        rdp.cert_pins.push(pin.to_owned());
        rdp.cert_pins = webcert::normalize(std::mem::take(&mut rdp.cert_pins))?;
        store.update(h.id, &h.data)?;
    }
    Ok(())
}

/// The login an RDP section uses: its identity's username, password and
/// domain. `None` password when none is stored (the tab asks).
pub fn login(
    store: &labterm_core::store::Store,
    host_id: uuid::Uuid,
) -> Result<(String, Option<Zeroizing<String>>, Option<String>)> {
    let h = store.require::<labterm_core::model::Host>(host_id)?;
    let rdp = h
        .data
        .rdp
        .ok_or_else(|| ClientError::invalid("this host has no RDP section"))?;
    let Some(iid) = rdp.identity_id else {
        return Ok((String::new(), None, None));
    };
    let i = store.require::<labterm_core::model::Identity>(iid)?;
    Ok((
        i.data.username.clone(),
        i.data
            .password
            .clone()
            .filter(|p| !p.is_empty())
            .map(Zeroizing::new),
        i.data.domain.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = include_str!("../tests/data/web-cert.pem");

    #[test]
    fn keys_and_buttons_become_fast_path_events() {
        let mut db = Database::new();
        let ev = input_events(
            &mut db,
            &[
                Op::Key {
                    code: 0x1d,
                    down: true,
                },
                Op::Key {
                    code: 0xe053,
                    down: true,
                },
                Op::Move { x: 10, y: 20 },
                Op::Button {
                    button: 0,
                    down: true,
                },
            ],
        );
        assert_eq!(ev.len(), 4);
        assert!(db.is_key_pressed(Scancode::from_u16(0xe053)));
        assert!(db.is_mouse_button_pressed(MouseButton::Left));
        // Losing focus lets go of everything held.
        let up = input_events(&mut db, &[Op::ReleaseAll]);
        assert_eq!(up.len(), 3, "two keys and a button");
        assert!(!db.is_key_pressed(Scancode::from_u16(0x1d)));
        // Unknown buttons are ignored.
        assert!(
            input_events(
                &mut db,
                &[Op::Button {
                    button: 9,
                    down: true
                }]
            )
            .is_empty()
        );
    }

    #[test]
    fn ops_read_what_the_tab_sends() {
        let ops: Vec<Op> = serde_json::from_str(
            r#"[{"t":"key","code":57427,"down":true},{"t":"wheel","vertical":true,"units":-120},{"t":"releaseAll"}]"#,
        )
        .unwrap();
        assert_eq!(
            ops[0],
            Op::Key {
                code: 0xe053,
                down: true
            }
        );
        assert_eq!(ops[2], Op::ReleaseAll);
    }

    #[test]
    fn a_dirty_rectangle_is_cut_out_of_the_desktop() {
        let mut image = DecodedImage::new(PixelFormat::RgbA32, 4, 3);
        let r = ironrdp_pdu::geometry::InclusiveRectangle {
            left: 1,
            top: 1,
            right: 9,
            bottom: 1,
        };
        let f = region(&image, &r).unwrap();
        assert_eq!((f.x, f.y, f.w, f.h), (1, 1, 3, 1), "clipped to the desktop");
        assert_eq!(f.rgba.len(), 3 * 4);
        assert!(f.rgba.chunks(4).all(|p| p[3] == 0xff));
        let u = union(
            Some(r.clone()),
            &ironrdp_pdu::geometry::InclusiveRectangle {
                left: 0,
                top: 0,
                right: 1,
                bottom: 2,
            },
        );
        assert_eq!((u.left, u.top, u.right, u.bottom), (0, 0, 9, 2));
        image = DecodedImage::new(PixelFormat::RgbA32, 0, 0);
        assert!(region(&image, &r).is_none());
    }

    #[test]
    fn sizes_fit_what_servers_take() {
        assert_eq!(fit_size(1281, 801), (1280, 801));
        assert_eq!(fit_size(10, 10), (200, 200));
        let (w, h) = fit_size(20000, 20000);
        assert!(w <= 8192 && h <= 8192);
    }

    #[tokio::test]
    async fn certificates_are_pinned_or_confirmed() {
        let der = webcert::der_from_pem(PEM).unwrap();
        let pin = webcert::pin_of(&der).unwrap();
        let (tx, mut rx) = mpsc::channel(4);

        // Pinned: nobody is asked.
        check_certificate(std::slice::from_ref(&pin), &der, &tx)
            .await
            .unwrap();
        assert!(rx.try_recv().is_err());

        // Another key pinned: stopped, nobody is asked.
        let other = format!("sha256/{}", "A".repeat(43) + "=");
        let err = check_certificate(&[other], &der, &tx).await.unwrap_err();
        assert!(err.to_string().contains("changed"));
        assert!(rx.try_recv().is_err());

        // No pins: the user compares the fingerprint.
        let ask = tokio::spawn({
            let tx = tx.clone();
            let der = der.clone();
            async move { check_certificate(&[], &der, &tx).await }
        });
        let Some(Event::Certificate { info, answer }) = rx.recv().await else {
            panic!("expected a question");
        };
        assert_eq!(info.pin, pin);
        answer.send(true).unwrap();
        ask.await.unwrap().unwrap();

        let ask = tokio::spawn({
            let tx = tx.clone();
            async move { check_certificate(&[], &der, &tx).await }
        });
        let Some(Event::Certificate { answer, .. }) = rx.recv().await else {
            panic!("expected a question");
        };
        answer.send(false).unwrap();
        assert!(ask.await.unwrap().is_err());
    }
}
