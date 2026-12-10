//! The key that encrypts this browser's copy of the account (session, keys, synced entities) at
//! rest. Argon2id with the same cost as Labterm's OPAQUE key stretching (64 MiB, 3 passes), or
//! (decision 0003) PBKDF2-HMAC-SHA-512 and Argon2id side by side: the page runs PBKDF2 through
//! WebCrypto at native speed and passes its 64-byte output here, where Argon2id and the
//! HKDF-SHA-384 step run.

use labterm_crypto::password::{self, PasswordKdfParams, PasswordSalts, Purpose};
use wasm_bindgen::prelude::*;

const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

pub fn derive(password: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    use argon2::{Algorithm, Argon2, Params, Version};
    if salt.len() < 16 {
        return Err("salt must be at least 16 bytes".into());
    }
    let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut out)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// A browser tab has far less memory than the desktop's 4 GiB cap.
const MAX_M_COST: u32 = 1024 * 1024;

/// The combined lock key from PBKDF2's output `a` (computed by WebCrypto) and the stored costs.
pub fn derive_combined(
    password: &[u8],
    a: &[u8],
    pbkdf2_salt: &[u8],
    argon2_salt: &[u8],
    params: &PasswordKdfParams,
) -> Result<[u8; 32], String> {
    if params.check().is_err() || params.argon2_m_cost > MAX_M_COST {
        return Err("the lock asks for unreasonable KDF cost".into());
    }
    let a: &[u8; password::PBKDF2_OUT_LEN] = a
        .try_into()
        .map_err(|_| "PBKDF2 output must be 64 bytes".to_string())?;
    let salts = PasswordSalts::from_slices(pbkdf2_salt, argon2_salt).map_err(|e| e.to_string())?;
    let b = password::argon2id(password, &salts.argon2, params).map_err(|e| e.to_string())?;
    let key =
        password::combine(a, &b, &salts.pbkdf2, Purpose::WebLock).map_err(|e| e.to_string())?;
    Ok(*key.as_bytes())
}

/// The combined lock key (`kdf = "pbkdf2-sha512+argon2id"`) as 32 raw bytes for WebCrypto.
/// `pbkdf2` is `deriveBits({ name: "PBKDF2", hash: "SHA-512", salt: pbkdf2Salt, iterations }, 512)`.
#[wasm_bindgen(js_name = deriveLockKeyCombined)]
#[allow(clippy::too_many_arguments)]
pub fn derive_lock_key_combined(
    password: &str,
    pbkdf2: &[u8],
    pbkdf2_salt: &[u8],
    argon2_salt: &[u8],
    pbkdf2_iterations: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>, JsValue> {
    let params = PasswordKdfParams {
        pbkdf2_iterations,
        argon2_m_cost: m_cost,
        argon2_t_cost: t_cost,
        argon2_p_cost: p_cost,
    };
    derive_combined(
        password.as_bytes(),
        pbkdf2,
        pbkdf2_salt,
        argon2_salt,
        &params,
    )
    .map(|k| k.to_vec())
    .map_err(|e| JsValue::from_str(&e))
}

/// 32 raw bytes for WebCrypto `importKey("raw", …, "AES-GCM", false, …)`.
#[wasm_bindgen(js_name = deriveLockKey)]
pub fn derive_lock_key(password: &str, salt: &[u8]) -> Result<Vec<u8>, JsValue> {
    derive(password.as_bytes(), salt)
        .map(|k| k.to_vec())
        .map_err(|e| JsValue::from_str(&e))
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_and_salted() {
        let a = super::derive(b"correct horse", &[1u8; 16]).unwrap();
        assert_eq!(a, super::derive(b"correct horse", &[1u8; 16]).unwrap());
        assert_ne!(a, super::derive(b"correct horse", &[2u8; 16]).unwrap());
        assert!(super::derive(b"x", &[0u8; 8]).is_err());
    }

    use labterm_crypto::password::{self, PasswordKdfParams, PasswordSalts, Purpose};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn combined_matches_the_reference_vector() {
        // The web-lock line of labterm-crypto's vectors (Python cryptography + argon2-cffi).
        let line = include_str!("../../labterm-crypto/src/password/vectors.txt")
            .lines()
            .find(|l| l.starts_with("web-lock "))
            .unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        let params = PasswordKdfParams {
            pbkdf2_iterations: f[4].parse().unwrap(),
            argon2_m_cost: f[5].parse().unwrap(),
            argon2_t_cost: f[6].parse().unwrap(),
            argon2_p_cost: f[7].parse().unwrap(),
        };
        let key = super::derive_combined(
            &unhex(f[1]),
            &unhex(f[8]),
            &unhex(f[2]),
            &unhex(f[3]),
            &params,
        )
        .unwrap();
        assert_eq!(key.to_vec(), unhex(f[10]));
    }

    #[test]
    fn combined_equals_derive_with_the_web_lock_purpose() {
        let salts = PasswordSalts::generate();
        let params = PasswordKdfParams::default();
        let a =
            password::pbkdf2(b"correct horse", &salts.pbkdf2, params.pbkdf2_iterations).unwrap();
        let key = super::derive_combined(
            b"correct horse",
            a.as_ref(),
            &salts.pbkdf2,
            &salts.argon2,
            &params,
        )
        .unwrap();
        let expected =
            password::derive(b"correct horse", &salts, &params, Purpose::WebLock).unwrap();
        assert_eq!(&key, expected.as_bytes());
    }

    #[test]
    fn combined_refuses_bad_input() {
        let ok = PasswordKdfParams::default();
        let a = [0u8; 64];
        let (sp, sa) = ([1u8; 32], [2u8; 16]);
        let weak = PasswordKdfParams {
            pbkdf2_iterations: 1000,
            ..ok
        };
        let huge = PasswordKdfParams {
            argon2_m_cost: super::MAX_M_COST + 1,
            ..ok
        };
        assert!(super::derive_combined(b"pw", &a, &sp, &sa, &weak).is_err());
        assert!(super::derive_combined(b"pw", &a, &sp, &sa, &huge).is_err());
        assert!(super::derive_combined(b"pw", &a[..32], &sp, &sa, &ok).is_err());
        assert!(super::derive_combined(b"pw", &a, &sp[..16], &sa, &ok).is_err());
        assert!(super::derive_combined(b"pw", &a, &sp, &sa[..8], &ok).is_err());
    }
}
