//! Package verification: the manifest is signed by a publisher you trust, and the wasm is the one
//! the manifest names.
//!
//! The signature is Ed25519 over [`SIGNING_CONTEXT`] followed by the exact bytes of
//! `manifest.toml`. The manifest carries the SHA-256 of `plugin.wasm`, so one signature covers
//! both. The context string keeps a manifest signature from ever being valid as anything else
//! made with the same key.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::manifest::{Manifest, ManifestError};

/// Prefix of every signed manifest message.
pub const SIGNING_CONTEXT: &[u8] = b"sshplug/manifest/v1\n";

/// Why a package was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PackageError {
    /// The manifest is not valid.
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    /// The manifest is not UTF-8.
    #[error("manifest is not UTF-8")]
    NotUtf8,
    /// The publisher key is not one the user or team trusts.
    #[error("publisher {0} is not trusted")]
    UntrustedPublisher(String),
    /// The signature does not verify.
    #[error("manifest signature does not verify")]
    BadSignature,
    /// The wasm is not the one the manifest names.
    #[error("plugin.wasm does not match the manifest's wasm_sha256")]
    WasmMismatch,
}

/// Publisher keys the user or team trusts (base64 Ed25519 public keys).
#[derive(Debug, Clone, Default)]
pub struct TrustedPublishers {
    keys: Vec<[u8; 32]>,
}

impl TrustedPublishers {
    /// No trusted publishers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust `key`.
    pub fn add(&mut self, key: [u8; 32]) {
        if !self.keys.contains(&key) {
            self.keys.push(key);
        }
    }

    /// Trust a base64 key; `false` if it is not a 32-byte key.
    pub fn add_base64(&mut self, key: &str) -> bool {
        match STANDARD
            .decode(key.trim())
            .ok()
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
        {
            Some(k) => {
                self.add(k);
                true
            }
            None => false,
        }
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.contains(key)
    }
}

/// A package whose signature, publisher and wasm hash were checked.
#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    /// The manifest.
    pub manifest: Manifest,
    /// `plugin.wasm`.
    pub wasm: Vec<u8>,
    /// SHA-256 of the exact manifest bytes, the value a synced install entry pins.
    pub manifest_sha256: String,
}

impl VerifiedPackage {
    /// A plugin compiled into the app itself. There is no signature to check: the app's own
    /// release signature covers these bytes. The wasm must still be the one the manifest names.
    pub fn bundled(manifest: &str, wasm: Vec<u8>) -> Result<Self, PackageError> {
        let parsed = Manifest::parse(manifest)?;
        if sha256_hex(&wasm) != parsed.wasm_sha256 {
            return Err(PackageError::WasmMismatch);
        }
        Ok(Self {
            manifest: parsed,
            wasm,
            manifest_sha256: sha256_hex(manifest.as_bytes()),
        })
    }
}

/// Hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The message a publisher signs for `manifest`.
pub fn signing_message(manifest: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_CONTEXT.len() + manifest.len());
    msg.extend_from_slice(SIGNING_CONTEXT);
    msg.extend_from_slice(manifest);
    msg
}

/// Check a package: valid manifest, trusted publisher, good signature, matching wasm.
pub fn verify_package(
    manifest: &[u8],
    signature: &[u8],
    wasm: Vec<u8>,
    trusted: &TrustedPublishers,
) -> Result<VerifiedPackage, PackageError> {
    let text = std::str::from_utf8(manifest).map_err(|_| PackageError::NotUtf8)?;
    let parsed = Manifest::parse(text)?;
    let key = parsed.publisher_key();
    if !trusted.contains(&key) {
        return Err(PackageError::UntrustedPublisher(parsed.publisher.clone()));
    }
    let verifying = VerifyingKey::from_bytes(&key).map_err(|_| PackageError::BadSignature)?;
    let signature = Signature::from_slice(signature).map_err(|_| PackageError::BadSignature)?;
    verifying
        .verify(&signing_message(manifest), &signature)
        .map_err(|_| PackageError::BadSignature)?;
    if sha256_hex(&wasm) != parsed.wasm_sha256 {
        return Err(PackageError::WasmMismatch);
    }
    Ok(VerifiedPackage {
        manifest: parsed,
        wasm,
        manifest_sha256: sha256_hex(manifest),
    })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn package(key: &SigningKey, wasm: &[u8]) -> Vec<u8> {
        format!(
            "abi = 1\nid = \"dev.example.test\"\nname = \"Test\"\nversion = \"0.1.0\"\n\
             publisher = \"{}\"\nwasm_sha256 = \"{}\"\nhooks = [\"host.action\"]\n",
            STANDARD.encode(key.verifying_key().as_bytes()),
            sha256_hex(wasm)
        )
        .into_bytes()
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn accepts_a_signed_package_from_a_trusted_publisher() {
        let k = key(1);
        let m = package(&k, b"\0asm");
        let sig = k.sign(&signing_message(&m)).to_bytes();
        let mut trusted = TrustedPublishers::new();
        trusted.add(k.verifying_key().to_bytes());
        let p = verify_package(&m, &sig, b"\0asm".to_vec(), &trusted).unwrap();
        assert_eq!(p.manifest.id, "dev.example.test");
        assert_eq!(p.manifest_sha256, sha256_hex(&m));
    }

    #[test]
    fn refuses_untrusted_forged_tampered_and_swapped() {
        let k = key(1);
        let m = package(&k, b"\0asm");
        let sig = k.sign(&signing_message(&m)).to_bytes();
        let mut trusted = TrustedPublishers::new();
        trusted.add(k.verifying_key().to_bytes());

        let other = TrustedPublishers::new();
        assert!(matches!(
            verify_package(&m, &sig, b"\0asm".to_vec(), &other),
            Err(PackageError::UntrustedPublisher(_))
        ));

        // Signed without the context string.
        let raw = k.sign(&m).to_bytes();
        assert_eq!(
            verify_package(&m, &raw, b"\0asm".to_vec(), &trusted).unwrap_err(),
            PackageError::BadSignature
        );

        // Signed by someone else claiming the trusted key.
        let forged = key(2).sign(&signing_message(&m)).to_bytes();
        assert_eq!(
            verify_package(&m, &forged, b"\0asm".to_vec(), &trusted).unwrap_err(),
            PackageError::BadSignature
        );

        let mut tampered = m.clone();
        tampered.extend_from_slice(b"# changed\n");
        assert_eq!(
            verify_package(&tampered, &sig, b"\0asm".to_vec(), &trusted).unwrap_err(),
            PackageError::BadSignature
        );

        assert_eq!(
            verify_package(&m, &sig, b"\0asm-other".to_vec(), &trusted).unwrap_err(),
            PackageError::WasmMismatch
        );
    }

    #[test]
    fn bundled_checks_only_the_wasm_hash() {
        let m = String::from_utf8(package(&key(1), b"\0asm")).unwrap();
        let p = VerifiedPackage::bundled(&m, b"\0asm".to_vec()).unwrap();
        assert_eq!(p.manifest_sha256, sha256_hex(m.as_bytes()));
        assert_eq!(
            VerifiedPackage::bundled(&m, b"\0asm-other".to_vec()).unwrap_err(),
            PackageError::WasmMismatch
        );
    }
}
