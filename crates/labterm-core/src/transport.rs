//! Dialling through an overlay network that the app runs itself, in
//! userspace (NetBird today, Tailscale later), for hosts whose SSH settings
//! name a [`crate::model::Transport`].
//!
//! The providers live in their own crates behind cargo features; core only
//! knows this hook. What a provider hands back is a plain byte stream: the
//! SSH handshake, host-key check and authentication run on top of it exactly
//! as for a direct TCP connection, against the host's configured name and
//! port, so the network only ever carries ciphertext.

use std::future::Future;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::Result;

/// A connected byte stream from a transport.
pub trait TransportStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> TransportStream for T {}

/// Boxed [`TransportStream`].
pub type BoxStream = Box<dyn TransportStream>;

/// Opens TCP connections inside one overlay network.
pub trait TransportDial: Send + Sync {
    /// Shown in the connect progress (`NetBird "home"`).
    fn label(&self) -> String;

    /// Try a LAN address directly first ("direct at home", see
    /// `ssh::direct`): the network is only used when the host isn't on
    /// this LAN with its trusted host key.
    fn direct_first(&self) -> bool {
        false
    }

    /// Connect to `host:port` inside the network, starting the network on
    /// demand.
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send + 'a>>;

    /// [`TransportDial::dial`] with the host's IP version setting: which
    /// address families a name may connect over and which goes first. A
    /// transport that resolves names itself races the addresses the way
    /// [`crate::net::dial_any`] does; the default ignores the setting.
    fn dial_family<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        ip_version: crate::ssh::IpVersion,
    ) -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send + 'a>> {
        let _ = ip_version;
        self.dial(host, port)
    }

    /// [`TransportDial::dial_family`] over all of a host's addresses: its
    /// main address first, then its extra ones. A transport that can race
    /// several names does; the default dials the main address only.
    fn dial_addresses<'a>(
        &'a self,
        hosts: &'a [String],
        port: u16,
        ip_version: crate::ssh::IpVersion,
    ) -> Pin<Box<dyn Future<Output = Result<BoxStream>> + Send + 'a>> {
        match hosts.first() {
            Some(h) => self.dial_family(h, port, ip_version),
            None => Box::pin(async { Err(crate::CoreError::Invalid("no address to dial".into())) }),
        }
    }
}

/// The host's main address and its usable extra ones, for
/// [`TransportDial::dial_addresses`]. Extras are trimmed and unbracketed,
/// empty ones and the main address itself dropped, at most
/// [`crate::net::MAX_EXTRA_ADDRESSES`].
pub fn host_list(main: &str, extras: &[String]) -> Vec<String> {
    let mut out = vec![main.to_string()];
    for e in extras
        .iter()
        .filter_map(|e| crate::net::clean_address(e))
        .take(crate::net::MAX_EXTRA_ADDRESSES)
    {
        if !out.iter().any(|h| h == e) {
            out.push(e.to_string());
        }
    }
    out
}
