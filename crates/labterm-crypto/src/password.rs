//! Password-derived keys for suite 2: PBKDF2 and Argon2id side by side
//! (`docs/CNSA2_PASSWORDS.md`, decision 0003).
//!
//! ```text
//! a   = PBKDF2-HMAC-SHA-512(password, salt_p, iterations)          64 bytes
//! b   = Argon2id(password, salt_a, m, t, p)                         32 bytes
//! key = HKDF-SHA-384(ikm = a ‖ b, salt = salt_p, info = labterm/v2/password/<purpose>)
//! ```
//!
//! The approved path (PBKDF2, then HKDF) is complete on its own, and `b` is extra
//! secret input to the HKDF step, which SP 800-56C allows. An attacker has to
//! compute both, so Argon2id's memory hardness against GPUs stays.
//!
//! The three steps are public on their own so Labterm Web can run PBKDF2 through
//! WebCrypto at native speed and hand `a` to [`combine`]. Everyone else calls
//! [`derive`].
//!
//! Nothing writes this format yet. Callers store [`KDF_NAME`], both salts and
//! both costs next to the ciphertext, so the costs can be raised later without a
//! format change, and pass what they read through [`PasswordKdfParams::check`].

use argon2::{Algorithm, Argon2, Params, Version};
// pbkdf2 0.13 needs sha2 0.11 (digest 0.11); the rest of the crate is still on 0.10.
use pbkdf2::sha2::Sha512;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::keys::{KEY_LEN, SymmetricKey};
use crate::suite2::{NAMESPACE, hkdf};

/// The `kdf` value stored next to anything wrapped with this module.
pub const KDF_NAME: &str = "pbkdf2-sha512+argon2id";

/// PBKDF2 salt length. It is also the HKDF salt.
pub const PBKDF2_SALT_LEN: usize = 32;
/// Argon2id salt length.
pub const ARGON2_SALT_LEN: usize = 16;
/// PBKDF2-HMAC-SHA-512 output length.
pub const PBKDF2_OUT_LEN: usize = 64;
/// Argon2id output length.
pub const ARGON2_OUT_LEN: usize = 32;

/// Fewest PBKDF2-HMAC-SHA-512 iterations accepted (OWASP's figure for SHA-512).
pub const MIN_PBKDF2_ITERATIONS: u32 = 210_000;
/// Most PBKDF2 iterations a stored header may ask for, so a hostile file cannot
/// pin the machine.
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
/// Least Argon2id memory accepted, in KiB (OWASP's 19 MiB).
pub const MIN_ARGON2_M_COST: u32 = 19 * 1024;
/// Most Argon2id memory a stored header may ask for, in KiB (4 GiB, as the
/// suite 1 readers allow).
pub const MAX_ARGON2_M_COST: u32 = 4 * 1024 * 1024;
/// Most Argon2id passes a stored header may ask for.
pub const MAX_ARGON2_T_COST: u32 = 64;
/// Most Argon2id lanes a stored header may ask for.
pub const MAX_ARGON2_P_COST: u32 = 16;

/// What the key is for. Each purpose has its own HKDF label, so one password and
/// salt pair never gives the same key for two jobs. Adding a purpose is
/// backwards compatible; never rename one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// The local master password wrap (`master.pw` in labterm-core).
    LocalSecrets,
    /// Labterm Web's lock key.
    WebLock,
    /// Portable backup files.
    Backup,
    /// OPAQUE's key stretching function in suite 2 ([`crate::opaque2`]).
    Opaque,
}

impl Purpose {
    fn info(self) -> Vec<u8> {
        let name = match self {
            Purpose::LocalSecrets => "local-secrets",
            Purpose::WebLock => "web-lock",
            Purpose::Backup => "backup",
            Purpose::Opaque => "opaque",
        };
        format!("{NAMESPACE}/password/{name}").into_bytes()
    }
}

/// Costs for both halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordKdfParams {
    /// PBKDF2-HMAC-SHA-512 iterations.
    pub pbkdf2_iterations: u32,
    /// Argon2id memory in KiB.
    pub argon2_m_cost: u32,
    /// Argon2id passes.
    pub argon2_t_cost: u32,
    /// Argon2id lanes.
    pub argon2_p_cost: u32,
}

impl Default for PasswordKdfParams {
    /// 210,000 PBKDF2 iterations and Argon2id at 64 MiB, 3 passes, 1 lane (the
    /// suite 1 cost, kept so Labterm Web's wasm Argon2id does not get slower).
    fn default() -> Self {
        Self {
            pbkdf2_iterations: MIN_PBKDF2_ITERATIONS,
            argon2_m_cost: 64 * 1024,
            argon2_t_cost: 3,
            argon2_p_cost: 1,
        }
    }
}

impl PasswordKdfParams {
    /// Reject costs below the floor or above the caps. Call it on every value
    /// read from a file or record before deriving.
    pub fn check(&self) -> Result<(), CryptoError> {
        let ok = (MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&self.pbkdf2_iterations)
            && (MIN_ARGON2_M_COST..=MAX_ARGON2_M_COST).contains(&self.argon2_m_cost)
            && (1..=MAX_ARGON2_T_COST).contains(&self.argon2_t_cost)
            && (1..=MAX_ARGON2_P_COST).contains(&self.argon2_p_cost);
        if ok { Ok(()) } else { Err(CryptoError::Kdf) }
    }
}

/// Fresh random salts for one wrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordSalts {
    /// PBKDF2 and HKDF salt.
    pub pbkdf2: [u8; PBKDF2_SALT_LEN],
    /// Argon2id salt.
    pub argon2: [u8; ARGON2_SALT_LEN],
}

impl PasswordSalts {
    /// Generate both salts from the OS RNG.
    pub fn generate() -> Self {
        let mut pbkdf2 = [0u8; PBKDF2_SALT_LEN];
        let mut argon2 = [0u8; ARGON2_SALT_LEN];
        crate::random_bytes(&mut pbkdf2);
        crate::random_bytes(&mut argon2);
        Self { pbkdf2, argon2 }
    }

    /// Salts read back from storage. Wrong lengths are an error.
    pub fn from_slices(pbkdf2: &[u8], argon2: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self {
            pbkdf2: pbkdf2.try_into().map_err(|_| CryptoError::Kdf)?,
            argon2: argon2.try_into().map_err(|_| CryptoError::Kdf)?,
        })
    }
}

/// `a`: PBKDF2-HMAC-SHA-512 over the password.
pub fn pbkdf2(
    password: &[u8],
    salt: &[u8; PBKDF2_SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; PBKDF2_OUT_LEN]>, CryptoError> {
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::Kdf);
    }
    let mut out = Zeroizing::new([0u8; PBKDF2_OUT_LEN]);
    pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, out.as_mut());
    Ok(out)
}

/// `b`: Argon2id over the password.
pub fn argon2id(
    password: &[u8],
    salt: &[u8; ARGON2_SALT_LEN],
    params: &PasswordKdfParams,
) -> Result<Zeroizing<[u8; ARGON2_OUT_LEN]>, CryptoError> {
    params.check()?;
    let p = Params::new(
        params.argon2_m_cost,
        params.argon2_t_cost,
        params.argon2_p_cost,
        Some(ARGON2_OUT_LEN),
    )
    .map_err(|_| CryptoError::Kdf)?;
    let mut out = Zeroizing::new([0u8; ARGON2_OUT_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

/// The key from both halves: HKDF-SHA-384 over `a ‖ b`, salted with the PBKDF2
/// salt.
pub fn combine(
    a: &[u8; PBKDF2_OUT_LEN],
    b: &[u8; ARGON2_OUT_LEN],
    pbkdf2_salt: &[u8; PBKDF2_SALT_LEN],
    purpose: Purpose,
) -> Result<SymmetricKey, CryptoError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    combine_into(a, b, pbkdf2_salt, purpose, out.as_mut())?;
    Ok(SymmetricKey::from_bytes(*out))
}

/// [`combine`] into an output of any HKDF length (OPAQUE needs the OPRF's
/// output length, 48 bytes for P-384).
pub fn combine_into(
    a: &[u8; PBKDF2_OUT_LEN],
    b: &[u8; ARGON2_OUT_LEN],
    pbkdf2_salt: &[u8; PBKDF2_SALT_LEN],
    purpose: Purpose,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut ikm = Zeroizing::new([0u8; PBKDF2_OUT_LEN + ARGON2_OUT_LEN]);
    ikm[..PBKDF2_OUT_LEN].copy_from_slice(a);
    ikm[PBKDF2_OUT_LEN..].copy_from_slice(b);
    hkdf(ikm.as_ref(), pbkdf2_salt, &purpose.info(), out)
}

/// Stretch a password into a 32-byte key for `purpose`. Checks `params` first.
pub fn derive(
    password: &[u8],
    salts: &PasswordSalts,
    params: &PasswordKdfParams,
    purpose: Purpose,
) -> Result<SymmetricKey, CryptoError> {
    params.check()?;
    let a = pbkdf2(password, &salts.pbkdf2, params.pbkdf2_iterations)?;
    let b = argon2id(password, &salts.argon2, params)?;
    combine(&a, &b, &salts.pbkdf2, purpose)
}

#[cfg(test)]
mod tests;
