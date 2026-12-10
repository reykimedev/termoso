//! The relay as a library, so its checks are tested on their own and reused by the binary.

pub mod allowlist;
pub mod config;
pub mod metrics;
pub mod oidc;
pub mod relay;

/// Reads the ticket key: a 32-byte ML-DSA-87 seed, base64 (standard or URL-safe), surrounding
/// space ignored. Key files made for the Ed25519 tickets of older relays have the same shape and
/// keep working; they now seed an ML-DSA-87 key.
pub fn parse_ticket_key(text: &str) -> Result<labterm_crypto::suite2::SigningKeyPair, String> {
    use base64::Engine as _;
    let t = text.trim();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .map_err(|_| "ticket key is not base64".to_string())?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "ticket key must be 32 bytes".to_string())?;
    Ok(labterm_crypto::suite2::SigningKeyPair::from_seed(&seed))
}

#[cfg(test)]
mod tests;

/// A new random ML-DSA-87 ticket key from the OS random source.
pub fn fresh_ticket_key() -> labterm_crypto::suite2::SigningKeyPair {
    labterm_crypto::suite2::SigningKeyPair::generate()
}
