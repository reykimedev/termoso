//! Relay tickets: a short-lived, single-use permission to open one TCP connection.
//!
//! The relay signs a ticket after it has checked the user's Authentik ID token and the allowlist,
//! and checks it again when the WebSocket opens. Format: `base64url(claims json).base64url(signature)`.
//! Not a JWT on purpose: one algorithm, no header to negotiate, nothing to misconfigure.
//!
//! The signature is ML-DSA-87 (CNSA 2.0, `docs/CNSA2.md`), with the context string
//! [`SIGN_CONTEXT`]. Only the relay signs and checks tickets; the browser passes them through.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use labterm_crypto::suite2::{DSA_SIGNATURE_LEN, SigningKeyPair, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Ticket format version; bump when the claims change shape.
/// 2: `ip` became `ips`, the allowed addresses in dial order.
/// 3: signed with ML-DSA-87 instead of Ed25519.
pub const TICKET_VERSION: u8 = 3;
/// ML-DSA-87 context string of a ticket signature.
pub const SIGN_CONTEXT: &[u8] = b"labterm/v2/relay-ticket";
/// Most addresses one ticket may allow; the relay races them in order.
pub const MAX_TICKET_IPS: usize = 8;
/// Longest lifetime a ticket may have, whatever the relay is configured with.
pub const MAX_TICKET_SECONDS: u64 = 60;
/// Upper bound on an encoded ticket, checked before any decoding. The ML-DSA-87 signature
/// alone is 6170 characters of base64url.
pub const MAX_TICKET_LEN: usize = 8192;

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
    #[error("ticket could not be signed")]
    Sign,
}

/// Signs `claims` and returns the encoded ticket.
pub fn sign(key: &SigningKeyPair, claims: &Claims) -> Result<String, TicketError> {
    let body = serde_json::to_vec(claims).expect("claims serialize");
    let sig = key
        .sign(&body, SIGN_CONTEXT)
        .map_err(|_| TicketError::Sign)?;
    Ok(format!("{}.{}", B64.encode(&body), B64.encode(sig)))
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
    let sig = B64.decode(sig_b64).map_err(|_| TicketError::Malformed)?;
    if sig.len() != DSA_SIGNATURE_LEN {
        return Err(TicketError::Malformed);
    }
    // Signature first: nothing in an unverified body is trusted, not even its version.
    key.verify(&body, SIGN_CONTEXT, &sig)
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

    fn new_key() -> SigningKeyPair {
        SigningKeyPair::generate()
    }

    fn sign(key: &SigningKeyPair, claims: &Claims) -> String {
        super::sign(key, claims).unwrap()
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
        assert_eq!(verify(&key.public(), &t, ORIGIN, 1_000), Ok(claims(1_030)));
    }

    #[test]
    fn rejects_other_key() {
        let t = sign(&new_key(), &claims(1_030));
        let other = new_key().public();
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
            verify(&key.public(), &t2, ORIGIN, 1_000),
            Err(TicketError::BadSignature)
        );
    }

    #[test]
    fn rejects_expired_long_and_wrong_origin() {
        let key = new_key();
        let vk = key.public();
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
        let vk = key.public();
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
            verify(&key.public(), &sign(&key, &old), ORIGIN, 1_000),
            Err(TicketError::Version(1))
        );
    }

    #[test]
    fn rejects_garbage() {
        let key = new_key();
        let vk = key.public();
        // An Ed25519-sized signature (version 2 tickets) is refused before any check.
        let (body, _) = sign(&key, &claims(1_030))
            .split_once('.')
            .map(|(b, s)| (b.to_owned(), s.to_owned()))
            .unwrap();
        let short = format!("{body}.{}", B64.encode([0u8; 64]));
        for t in [
            "",
            ".",
            "abc",
            "a.b",
            &short,
            &"x".repeat(MAX_TICKET_LEN + 1),
        ] {
            assert_eq!(
                verify(&vk, t, ORIGIN, 1_000),
                Err(TicketError::Malformed),
                "{t}"
            );
        }
    }
}
