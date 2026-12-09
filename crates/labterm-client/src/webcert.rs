//! Certificate pins for web links.
//!
//! A browser tab checks a site's certificate itself. When the device doesn't
//! trust it (a self-signed Proxmox, a router, a private CA), the tab asks
//! here: the link's pins name the server keys it trusts on that port anyway.
//! A pin is `sha256/<base64>` of the certificate's public key (SPKI), so it
//! survives a renewal with the same key. Pins come from the host's verified
//! SSH connection ([`fetch`]) or are pasted; a certificate is never trusted
//! because it was seen first.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::error::{ClientError, Result};

const PREFIX: &str = "sha256/";
/// Pins per link: the current key and a few spare or rotated ones.
pub const MAX_PINS: usize = 8;

/// What the pin dialog shows about a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    /// The pin for this certificate's key.
    pub pin: String,
    pub subject: String,
    pub issuer: String,
    /// DNS names and addresses the certificate is for.
    pub names: Vec<String>,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    /// SHA-256 of the whole certificate, colon hex, to compare by eye.
    pub fingerprint: String,
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>> {
    X509Certificate::from_der(der)
        .map(|(_, c)| c)
        .map_err(|_| ClientError::invalid("not a certificate"))
}

/// The pin for a DER certificate's public key.
pub fn pin_of(der: &[u8]) -> Result<String> {
    let c = parse(der)?;
    Ok(format!(
        "{PREFIX}{}",
        B64.encode(Sha256::digest(c.public_key().raw))
    ))
}

/// Whether one of `pins` names this DER certificate's key.
pub fn trusts(pins: &[String], der: &[u8]) -> bool {
    !pins.is_empty() && pin_of(der).is_ok_and(|p| pins.contains(&p))
}

/// What a DER certificate says, for the pin dialog.
pub fn info(der: &[u8]) -> Result<CertInfo> {
    let c = parse(der)?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => names.push((*d).to_owned()),
                GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        names.push(std::net::Ipv4Addr::from(a).to_string());
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        names.push(std::net::Ipv6Addr::from(a).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let fingerprint = Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    Ok(CertInfo {
        pin: pin_of(der)?,
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        names,
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
        self_signed: c.subject() == c.issuer(),
        fingerprint,
    })
}

/// The DER of the first certificate in `pem`.
pub fn der_from_pem(pem: &str) -> Option<Vec<u8>> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.trim().as_bytes()).ok()?;
    (p.label == "CERTIFICATE").then_some(p.contents)
}

/// A pasted certificate (PEM, possibly with others after it: the first is
/// the server's) or pin, as the pin to store.
pub fn parse_pasted(text: &str) -> Result<CertInfo> {
    let t = text.trim();
    if t.starts_with("-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(t.as_bytes())
            .map_err(|_| ClientError::invalid("not a PEM certificate"))?;
        if pem.label != "CERTIFICATE" {
            return Err(ClientError::invalid("not a PEM certificate"));
        }
        return info(&pem.contents);
    }
    Err(ClientError::invalid(
        "paste the certificate (-----BEGIN CERTIFICATE-----)",
    ))
}

/// Check and tidy a link's pins before they are stored.
pub fn normalize(pins: Vec<String>) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for p in pins {
        let p = p.trim();
        let ok = p
            .strip_prefix(PREFIX)
            .and_then(|b| B64.decode(b).ok())
            .is_some_and(|h| h.len() == 32);
        if !ok {
            return Err(ClientError::invalid(format!(
                "web link: \"{p}\" is not a certificate pin"
            )));
        }
        if !out.iter().any(|x| x == p) {
            out.push(p.to_owned());
        }
    }
    if out.len() > MAX_PINS {
        return Err(ClientError::invalid(format!(
            "at most {MAX_PINS} certificate pins per link"
        )));
    }
    Ok(out)
}

/// Read the certificate `host:port` presents, over `dial` (the host's SSH
/// connection, whose host key was checked). Nothing is sent after the TLS
/// handshake.
#[cfg(feature = "webproxy")]
pub async fn fetch(
    dial: &dyn labterm_core::transport::TransportDial,
    host: &str,
    port: u16,
) -> Result<CertInfo> {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio_rustls::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio_rustls::rustls::{self, DigitallySignedStruct, SignatureScheme};

    /// Takes whatever the server shows: only to read it, never to trust it.
    #[derive(Debug)]
    struct Record(Mutex<Option<Vec<u8>>>, Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for Record {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            *self.0.lock().expect("cert record poisoned") = Some(end_entity.to_vec());
            // Stop here: the handshake isn't needed past the certificate.
            Err(rustls::Error::General("certificate read".into()))
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("certificate read".into()))
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("certificate read".into()))
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.1.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = Arc::new(ring_provider());
    let record = Arc::new(Record(Mutex::new(None), provider.clone()));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::invalid(format!("TLS: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(record.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        .map_err(|_| ClientError::invalid("invalid host name"))?;
    let stream = dial.dial(host, port).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // The handshake fails on purpose once the certificate is in.
    let _ = tokio::time::timeout(Duration::from_secs(15), connector.connect(name, stream)).await;
    let der = record
        .0
        .lock()
        .expect("cert record poisoned")
        .take()
        .ok_or_else(|| ClientError::invalid(format!("{host}:{port} didn't show a certificate")))?;
    info(&der)
}

// rustls 0.23.48 deprecates the ring provider because ring has no post-quantum key
// exchange. The workspace keeps ring on purpose (no C toolchain for Android and wasm),
// so the allow lives in one place per file until we move to a PQ-capable provider.
#[cfg(feature = "webproxy")]
#[allow(deprecated)]
fn ring_provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
    tokio_rustls::rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::*;

    // A self-signed P-256 certificate for pve.example.com and 192.0.2.10 (openssl).
    const PEM: &str = include_str!("../tests/data/web-cert.pem");

    #[test]
    fn pins_paste_and_match() {
        let i = parse_pasted(PEM).unwrap();
        assert!(i.pin.starts_with("sha256/"));
        assert!(i.self_signed);
        assert!(i.names.iter().any(|n| n == "pve.example.com"));
        let (_, pem) = x509_parser::pem::parse_x509_pem(PEM.as_bytes()).unwrap();
        assert!(trusts(std::slice::from_ref(&i.pin), &pem.contents));
        assert!(!trusts(&[], &pem.contents));
        assert!(!trusts(&["sha256/AAAA".into()], &pem.contents));
        assert_eq!(
            normalize(vec![i.pin.clone(), i.pin.clone()]).unwrap(),
            vec![i.pin]
        );
        assert!(normalize(vec!["sha1/abc".into()]).is_err());
        assert!(parse_pasted("hello").is_err());
    }
}
