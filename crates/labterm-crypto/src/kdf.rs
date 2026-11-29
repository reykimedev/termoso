//! HKDF-SHA256 based key derivation with domain-separated labels.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::keys::SymmetricKey;
use crate::{CryptoError, PROTOCOL_VERSION};

/// Fixed salt used for all HKDF derivations (domain separation lives in `info`).
const SALT: &[u8] = b"termoso-hkdf-salt-v1";

/// Derivation labels. Adding a label is backwards compatible; never change an
/// existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// Account key-encryption-key derived from the OPAQUE export key.
    AccountKek,
    /// KEK derived from the recovery mnemonic.
    RecoveryKek,
    /// Verifier derived from the recovery mnemonic (sent to the server on reset).
    RecoveryVerifier,
    /// Key used by the client to encrypt its local database.
    LocalDatabase,
    /// Server-side key for encrypting secrets at rest (TOTP seeds, OPAQUE seed).
    ServerAtRest,
    /// Multiplayer: token a viewer presents to the relay, derived from the link secret.
    LiveJoin,
    /// Multiplayer: key that encrypts terminal frames end-to-end.
    LiveStream,
    /// Key that wraps the device master key under an unlock factor's secret
    /// (Windows Hello signature, FIDO2 hmac-secret).
    UnlockFactorKek,
    /// Key that wraps a vault lock key under a security key's `hmac-secret`
    /// answer or a vault lock recovery code (`vault_lock`).
    VaultLockKek,
}

impl Label {
    fn info(self) -> Vec<u8> {
        let name = match self {
            Label::AccountKek => "account-kek",
            Label::RecoveryKek => "recovery-kek",
            Label::RecoveryVerifier => "recovery-verifier",
            Label::LocalDatabase => "local-database",
            Label::ServerAtRest => "server-at-rest",
            Label::LiveJoin => "live-join",
            Label::LiveStream => "live-stream",
            Label::UnlockFactorKek => "unlock-factor-kek",
            Label::VaultLockKek => "vault-lock-kek",
        };
        format!("{PROTOCOL_VERSION}/{name}").into_bytes()
    }
}

/// Argon2id parameters for password-derived keys (portable backups).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl Default for PasswordParams {
    /// 64 MiB, 3 passes, 1 lane — the same cost as the OPAQUE stretching.
    fn default() -> Self {
        Self {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

/// Salt length for [`password_key`].
pub const PASSWORD_SALT_LEN: usize = 16;

/// Stretch a user password into a 32-byte key with Argon2id. The salt must be
/// random per encryption and stored next to the ciphertext.
pub fn password_key(
    password: &[u8],
    salt: &[u8],
    params: PasswordParams,
) -> Result<SymmetricKey, CryptoError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    if salt.len() < 8 {
        return Err(CryptoError::Kdf);
    }
    let params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::Kdf)?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| CryptoError::Kdf)?;
    Ok(SymmetricKey::from_bytes(out))
}

/// Derive a 32-byte key from `ikm` for the given label.
pub fn derive_key(ikm: &[u8], label: Label) -> Result<SymmetricKey, CryptoError> {
    derive_key_with_context(ikm, label, &[])
}

/// Derive a 32-byte key from `ikm` for the given label and an extra context
/// (e.g. a vault id) appended to the info string.
pub fn derive_key_with_context(
    ikm: &[u8],
    label: Label,
    context: &[u8],
) -> Result<SymmetricKey, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(SALT), ikm);
    let mut info = label.info();
    if !context.is_empty() {
        info.push(b'/');
        info.extend_from_slice(context);
    }
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).map_err(|_| CryptoError::Kdf)?;
    Ok(SymmetricKey::from_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_domain_separated() {
        let ikm = [7u8; 64];
        let a = derive_key(&ikm, Label::AccountKek).unwrap();
        let b = derive_key(&ikm, Label::RecoveryKek).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
        let c = derive_key_with_context(&ikm, Label::AccountKek, b"x").unwrap();
        assert_ne!(a.as_bytes(), c.as_bytes());
    }

    #[test]
    fn deterministic() {
        let ikm = b"some input keying material";
        let a = derive_key(ikm, Label::LocalDatabase).unwrap();
        let b = derive_key(ikm, Label::LocalDatabase).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn password_key_depends_on_salt_and_password() {
        let cheap = PasswordParams {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let a = password_key(b"hunter2", b"0123456789abcdef", cheap).unwrap();
        let b = password_key(b"hunter2", b"0123456789abcdef", cheap).unwrap();
        let c = password_key(b"hunter3", b"0123456789abcdef", cheap).unwrap();
        let d = password_key(b"hunter2", b"fedcba9876543210", cheap).unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
        assert_ne!(a.as_bytes(), d.as_bytes());
        assert!(password_key(b"x", b"short", cheap).is_err());
    }
}
