//! Credentials file written by the cabinet and mounted into the container.

use std::path::Path;

use labterm_crypto::encoding::unb64;
use labterm_crypto::keys::KeyPair;
use labterm_crypto::suite2::{KEM_SEED_LEN, KemKeyPair};
use labterm_proto::bridge::{BridgeCredentials, CREDENTIALS_VERSION};

use crate::error::{BridgeError, Result};

/// Parsed credentials: server, token and the bridge key pairs.
pub struct Credentials {
    pub server: String,
    pub bridge_id: uuid::Uuid,
    pub token: String,
    pub key_pair: KeyPair,
    /// ML-KEM-1024 key for suite 2 vaults (version 2 files).
    pub kem: Option<KemKeyPair>,
}

/// Load and validate `labterm-bridge.json`.
pub fn load_credentials(path: &Path) -> Result<Credentials> {
    let raw = std::fs::read(path)
        .map_err(|e| BridgeError::Credentials(format!("cannot read {}: {e}", path.display())))?;
    parse_credentials(&raw)
}

pub fn parse_credentials(raw: &[u8]) -> Result<Credentials> {
    let c: BridgeCredentials = serde_json::from_slice(raw)
        .map_err(|e| BridgeError::Credentials(format!("malformed credentials file: {e}")))?;
    // Version 1 files (no ML-KEM key) still work, for suite 1 vaults.
    if !(1..=CREDENTIALS_VERSION).contains(&c.version) {
        return Err(BridgeError::Credentials(format!(
            "unsupported credentials version {} (expected {CREDENTIALS_VERSION})",
            c.version
        )));
    }
    let server = c.server.trim().trim_end_matches('/').to_string();
    if !(server.starts_with("https://") || server.starts_with("http://")) {
        return Err(BridgeError::Credentials(
            "server must be an http(s) URL".into(),
        ));
    }
    if c.token.trim().is_empty() {
        return Err(BridgeError::Credentials("token is empty".into()));
    }
    let secret = unb64(c.private_key.trim())
        .map_err(|_| BridgeError::Credentials("private_key is not base64".into()))?;
    let key_pair = KeyPair::from_secret_bytes(&secret)
        .map_err(|_| BridgeError::Credentials("private_key must be 32 bytes".into()))?;
    let kem = match (c.version, c.kem_seed.as_deref().map(str::trim)) {
        (1, _) => None,
        (_, Some(seed)) => {
            let seed: [u8; KEM_SEED_LEN] = labterm_crypto::encoding::unb64_array(seed)
                .map_err(|_| BridgeError::Credentials("kem_seed must be 64 bytes".into()))?;
            Some(KemKeyPair::from_seed(&seed))
        }
        (_, None) => {
            return Err(BridgeError::Credentials(
                "kem_seed is missing (version 2)".into(),
            ));
        }
    };
    Ok(Credentials {
        server,
        bridge_id: c.bridge_id,
        token: c.token.trim().to_string(),
        key_pair,
        kem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_crypto::encoding::b64;

    fn file(version: u32, server: &str, key: &str, token: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "version": version,
            "server": server,
            "bridge_id": uuid::Uuid::new_v4(),
            "private_key": key,
            "token": token,
        }))
        .unwrap()
    }

    #[test]
    fn version_2_carries_the_kem_seed() {
        let kp = KeyPair::generate();
        let kem = KemKeyPair::generate();
        let raw = serde_json::to_vec(&serde_json::json!({
            "version": 2,
            "server": "https://x.example",
            "bridge_id": uuid::Uuid::new_v4(),
            "private_key": b64(&kp.secret_bytes()),
            "kem_seed": b64(kem.seed()),
            "token": "tok",
        }))
        .unwrap();
        let c = parse_credentials(&raw).unwrap();
        assert_eq!(c.kem.unwrap().public().to_bytes(), kem.public().to_bytes());
        // Version 2 without the seed is refused; version 1 needs none.
        let key = b64(&kp.secret_bytes());
        assert!(parse_credentials(&file(2, "https://x", &key, "tok")).is_err());
        assert!(
            parse_credentials(&file(1, "https://x", &key, "tok"))
                .unwrap()
                .kem
                .is_none()
        );
    }

    #[test]
    fn parses_and_validates() {
        let kp = KeyPair::generate();
        let key = b64(&kp.secret_bytes());
        let c = parse_credentials(&file(1, "https://x.example/", &key, "tok")).unwrap();
        assert_eq!(c.server, "https://x.example");
        assert_eq!(c.key_pair.public_b64(), kp.public_b64());

        assert!(parse_credentials(&file(3, "https://x", &key, "tok")).is_err());
        assert!(parse_credentials(&file(1, "ftp://x", &key, "tok")).is_err());
        assert!(parse_credentials(&file(1, "https://x", &key, " ")).is_err());
        assert!(parse_credentials(&file(1, "https://x", "AAAA", "tok")).is_err());
        assert!(parse_credentials(b"{").is_err());
    }
}
