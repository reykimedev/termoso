//! Relay tickets: a short-lived, single-use permission to open one TCP connection.
//!
//! The relay signs a ticket after it has checked the user's Authentik ID token and the allowlist,
//! and checks it again when the WebSocket opens. Format: `base64url(claims json).base64url(signature)`.
//! Not a JWT on purpose: one algorithm, no header to negotiate, nothing to misconfigure.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Ticket format version; bump when the claims change shape.
/// 2: `ip` became `ips`, the allowed addresses in dial order.
pub const TICKET_VERSION: u8 = 2;
/// Most addresses one ticket may allow; the relay races them in order.
pub const MAX_TICKET_IPS: usize = 8;
/// Longest lifetime a ticket may have, whatever the relay is configured with.
pub const MAX_TICKET_SECONDS: u64 = 60;
/// Upper bound on an encoded ticket, checked before any decoding.
pub const MAX_TICKET_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// Format version, [`TICKET_VERSION`].
    pub v: u8,
    /// The user, from the Authentik ID token (`sub`).
    pub sub: String,
    /// The user's groups, for the audit log.
    pub groups: Vec<String>,
    /// What the client asked for, `host:port`.
    pub target: String,
    /// The addresses the relay resolved and allowed, in dial order (1 to [`MAX_TICKET_IPS`]).
    /// The connection goes to one of them and nowhere else.
    pub ips: Vec<IpAddr>,
    pub port: u16,
    /// The web app's origin the ticket was issued to.
    pub origin: String,
    /// Expiry, seconds since the Unix epoch.
    pub exp: u64,
    /// Ticket id; the relay remembers it until `exp` so a ticket works once.
    pub jti: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("ticket is malformed")]
    Malformed,
    #[error("ticket signature does not verify")]
    BadSignature,
    #[error("ticket has expired")]
    Expired,
    #[error("ticket lifetime is longer than allowed")]
    TooLong,
    #[error("ticket version {0} is not supported")]
    Version(u8),
    #[error("ticket was issued to another origin")]
    WrongOrigin,
}

/// Signs `claims` and returns the encoded ticket.
pub fn sign(key: &SigningKey, claims: &Claims) -> String {
    let body = serde_json::to_vec(claims).expect("claims serialize");
    let sig = key.sign(&body);
    format!("{}.{}", B64.encode(&body), B64.encode(sig.to_bytes()))
}

/// Checks the signature, version, lifetime and origin, and returns the claims.
/// Single use (`jti`) is the caller's job, because only the relay holds that state.
pub fn verify(
    key: &VerifyingKey,
    ticket: &str,
    origin: &str,
    now: u64,
) -> Result<Claims, TicketError> {
    if ticket.len() > MAX_TICKET_LEN {
        return Err(TicketError::Malformed);
    }
    let (body_b64, sig_b64) = ticket.split_once('.').ok_or(TicketError::Malformed)?;
    let body = B64.decode(body_b64).map_err(|_| TicketError::Malformed)?;
    let sig_bytes: [u8; 64] = B64
        .decode(sig_b64)
        .map_err(|_| TicketError::Malformed)?
        .try_into()
        .map_err(|_| TicketError::Malformed)?;
    // Signature first: nothing in an unverified body is trusted, not even its version.
    key.verify(&body, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| TicketError::BadSignature)?;
    let claims: Claims = serde_json::from_slice(&body).map_err(|_| TicketError::Malformed)?;
    if claims.v != TICKET_VERSION {
        return Err(TicketError::Version(claims.v));
    }
    if claims.ips.is_empty() || claims.ips.len() > MAX_TICKET_IPS {
        return Err(TicketError::Malformed);
    }
    if claims.exp <= now {
        return Err(TicketError::Expired);
    }
    if claims.exp - now > MAX_TICKET_SECONDS {
        return Err(TicketError::TooLong);
    }
    if claims.origin != origin {
        return Err(TicketError::WrongOrigin);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::{OsRng, RngCore as _};

    // ed25519-dalek 3 wants a rand_core 0.10 RNG; the workspace's OsRng is 0.6.
    fn new_key() -> SigningKey {
        let mut secret = ed25519_dalek::SecretKey::default();
        OsRng.fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    fn claims(exp: u64) -> Claims {
        Claims {
            v: TICKET_VERSION,
            sub: "mike".into(),
            groups: vec!["ssh-users".into()],
            target: "nas.lan.example.com:22".into(),
            ips: vec![
                "2001:db8::10".parse().unwrap(),
                "192.0.2.10".parse().unwrap(),
            ],
            port: 22,
            origin: "https://hatch.example.com".into(),
            exp,
            jti: "4f2a".into(),
        }
    }

    const ORIGIN: &str = "https://hatch.example.com";

    #[test]
    fn round_trip() {
        let key = new_key();
        let t = sign(&key, &claims(1_030));
        assert_eq!(
            verify(&key.verifying_key(), &t, ORIGIN, 1_000),
            Ok(claims(1_030))
        );
    }

    #[test]
    fn rejects_other_key() {
        let t = sign(&new_key(), &claims(1_030));
        let other = new_key().verifying_key();
        assert_eq!(
            verify(&other, &t, ORIGIN, 1_000),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn rejects_changed_body() {
        let key = new_key();
        let t = sign(&key, &claims(1_030));
        let (_, sig) = t.split_once('.').unwrap();
        let mut forged = claims(1_030);
        forged.ips.push("192.0.2.99".parse().unwrap());
        let body = B64.encode(serde_json::to_vec(&forged).unwrap());
        let t2 = format!("{body}.{sig}");
        assert_eq!(
            verify(&key.verifying_key(), &t2, ORIGIN, 1_000),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn rejects_expired_long_and_wrong_origin() {
        let key = new_key();
        let vk = key.verifying_key();
        assert_eq!(
            verify(&vk, &sign(&key, &claims(1_000)), ORIGIN, 1_000),
            Err(TicketError::Expired)
        );
        assert_eq!(
            verify(&vk, &sign(&key, &claims(2_000)), ORIGIN, 1_000),
            Err(TicketError::TooLong)
        );
        assert_eq!(
            verify(
                &vk,
                &sign(&key, &claims(1_030)),
                "https://evil.example.com",
                1_000
            ),
            Err(TicketError::WrongOrigin)
        );
    }

    #[test]
    fn address_count_is_bounded() {
        let key = new_key();
        let vk = key.verifying_key();
        let mut none = claims(1_030);
        none.ips.clear();
        assert_eq!(
            verify(&vk, &sign(&key, &none), ORIGIN, 1_000),
            Err(TicketError::Malformed)
        );
        let mut full = claims(1_030);
        full.ips = (0..MAX_TICKET_IPS)
            .map(|i| format!("2001:db8::{:x}", 0xffff - i).parse().unwrap())
            .collect();
        let t = sign(&key, &full);
        assert!(t.len() <= MAX_TICKET_LEN, "a full ticket fits: {}", t.len());
        assert_eq!(verify(&vk, &t, ORIGIN, 1_000), Ok(full.clone()));
        full.ips.push("192.0.2.1".parse().unwrap());
        assert_eq!(
            verify(&vk, &sign(&key, &full), ORIGIN, 1_000),
            Err(TicketError::Malformed)
        );
    }

    #[test]
    fn rejects_old_version() {
        let key = new_key();
        let mut old = claims(1_030);
        old.v = 1;
        assert_eq!(
            verify(&key.verifying_key(), &sign(&key, &old), ORIGIN, 1_000),
            Err(TicketError::Version(1))
        );
    }

    #[test]
    fn rejects_garbage() {
        let vk = new_key().verifying_key();
        for t in ["", ".", "abc", "a.b", &"x".repeat(MAX_TICKET_LEN + 1)] {
            assert_eq!(
                verify(&vk, t, ORIGIN, 1_000),
                Err(TicketError::Malformed),
                "{t}"
            );
        }
    }
}
