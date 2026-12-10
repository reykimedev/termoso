//! Labterm's `.labterm` backup file, so a backup made in Hatch restores in the Labterm apps and the
//! other way round (format of `apps/desktop/src-tauri/src/backup.rs` in Labterm):
//!
//! ```text
//! magic "TERMOSO-BACKUP\n" · u32 LE header length · header JSON · AEAD envelope
//! ```
//!
//! The header holds only the key derivation, its costs and salts; everything else is inside the
//! AEAD envelope, bound to the header through the associated data. `kdf` is `argon2id` or
//! `pbkdf2-sha512+argon2id` (decision 0003, adds `pbkdf2_iterations` and `argon2_salt`); readers
//! take both, writers still write `argon2id` until every client reads the new one. The payload JSON
//! itself is built and read in TypeScript; only the crypto and the framing live here.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use labterm_crypto::aead::{self, Aad};
use labterm_crypto::kdf::{self, PasswordParams};
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::password::{self, PasswordKdfParams, PasswordSalts, Purpose};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

const MAGIC: &[u8] = b"TERMOSO-BACKUP\n";
const FORMAT_VERSION: u32 = 1;
const MAX_HEADER: usize = 4096;
const MIN_PASSWORD_CHARS: usize = 8;

#[derive(Serialize, Deserialize)]
struct Header {
    version: u32,
    kdf: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    /// `pbkdf2-sha512+argon2id` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pbkdf2_iterations: Option<u32>,
    /// `pbkdf2-sha512+argon2id` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    argon2_salt: Option<String>,
}

/// A browser tab has far less memory than the desktop's 4 GiB cap; 1 GiB is still 16 times
/// what Labterm writes, and keeps a hostile file from taking the tab down.
const MAX_M_COST: u32 = 1024 * 1024;

/// Errors carry the desktop's kind so the UI shows the same message.
#[derive(Debug, PartialEq, Eq)]
pub enum BackupError {
    /// Wrong password or a damaged file.
    Auth,
    Invalid(String),
}

impl BackupError {
    fn js(self) -> JsValue {
        let (kind, message) = match self {
            Self::Auth => ("auth", "wrong password or damaged backup".to_string()),
            Self::Invalid(m) => ("invalid", m),
        };
        let e = js_sys::Error::new(&message);
        let _ = js_sys::Reflect::set(&e, &"kind".into(), &kind.into());
        e.into()
    }
}

fn invalid(m: impl Into<String>) -> BackupError {
    BackupError::Invalid(m.into())
}

fn aad(header_json: &[u8]) -> Aad {
    Aad::label(&["backup", "v1", &B64.encode(header_json)])
}

fn derive(password: &str, header: &Header) -> Result<SymmetricKey, BackupError> {
    let corrupted = || invalid("backup header is corrupted");
    if header.kdf == password::KDF_NAME {
        let params = PasswordKdfParams {
            pbkdf2_iterations: header.pbkdf2_iterations.ok_or_else(corrupted)?,
            argon2_m_cost: header.m_cost,
            argon2_t_cost: header.t_cost,
            argon2_p_cost: header.p_cost,
        };
        if params.check().is_err() || header.m_cost > MAX_M_COST {
            return Err(invalid("backup asks for unreasonable KDF cost"));
        }
        let pbkdf2_salt = B64.decode(&header.salt).map_err(|_| corrupted())?;
        let argon2_salt = B64
            .decode(header.argon2_salt.as_deref().ok_or_else(corrupted)?)
            .map_err(|_| corrupted())?;
        let salts =
            PasswordSalts::from_slices(&pbkdf2_salt, &argon2_salt).map_err(|_| corrupted())?;
        return password::derive(password.as_bytes(), &salts, &params, Purpose::Backup)
            .map_err(|e| invalid(e.to_string()));
    }
    if header.kdf != "argon2id" {
        return Err(invalid(format!(
            "unsupported backup key derivation {}",
            header.kdf
        )));
    }
    let salt = B64.decode(&header.salt).map_err(|_| corrupted())?;
    if header.m_cost > MAX_M_COST || header.t_cost > 64 || header.p_cost > 16 {
        return Err(invalid("backup asks for unreasonable KDF cost"));
    }
    let params = PasswordParams {
        m_cost: header.m_cost,
        t_cost: header.t_cost,
        p_cost: header.p_cost,
    };
    kdf::password_key(password.as_bytes(), &salt, params).map_err(|e| invalid(e.to_string()))
}

pub fn seal(plaintext: &[u8], password: &str) -> Result<Vec<u8>, BackupError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(invalid("backup password must be at least 8 characters"));
    }
    seal_with_header(plaintext, password, argon2id_header())
}

/// What [`seal`] writes today. Switches to [`combined_header`] once a release that reads it has
/// shipped on every client (step 2 of #372).
fn argon2id_header() -> Header {
    let mut salt = [0u8; kdf::PASSWORD_SALT_LEN];
    labterm_crypto::random_bytes(&mut salt);
    let params = PasswordParams::default();
    Header {
        version: FORMAT_VERSION,
        kdf: "argon2id".to_string(),
        m_cost: params.m_cost,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        salt: B64.encode(salt),
        pbkdf2_iterations: None,
        argon2_salt: None,
    }
}

/// PBKDF2-HMAC-SHA-512 and Argon2id side by side (decision 0003).
#[cfg_attr(not(test), allow(dead_code))]
fn combined_header() -> Header {
    let salts = PasswordSalts::generate();
    let params = PasswordKdfParams::default();
    Header {
        version: FORMAT_VERSION,
        kdf: password::KDF_NAME.to_string(),
        m_cost: params.argon2_m_cost,
        t_cost: params.argon2_t_cost,
        p_cost: params.argon2_p_cost,
        salt: B64.encode(salts.pbkdf2),
        pbkdf2_iterations: Some(params.pbkdf2_iterations),
        argon2_salt: Some(B64.encode(salts.argon2)),
    }
}

fn seal_with_header(
    plaintext: &[u8],
    password: &str,
    header: Header,
) -> Result<Vec<u8>, BackupError> {
    let header_json = serde_json::to_vec(&header).map_err(|e| invalid(e.to_string()))?;
    let key = derive(password, &header)?;
    let envelope =
        aead::encrypt(&key, &aad(&header_json), plaintext).map_err(|e| invalid(e.to_string()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + 4 + header_json.len() + envelope.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(header_json.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_json);
    out.extend_from_slice(&envelope);
    Ok(out)
}

pub fn open(bytes: &[u8], password: &str) -> Result<Vec<u8>, BackupError> {
    let corrupted = || invalid("not a Labterm backup file");
    let rest = bytes.strip_prefix(MAGIC).ok_or_else(corrupted)?;
    let (len, rest) = rest.split_at_checked(4).ok_or_else(corrupted)?;
    let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
    if len == 0 || len > MAX_HEADER {
        return Err(corrupted());
    }
    let (header_json, envelope) = rest.split_at_checked(len).ok_or_else(corrupted)?;
    let header: Header = serde_json::from_slice(header_json).map_err(|_| corrupted())?;
    if header.version != FORMAT_VERSION {
        return Err(invalid(format!(
            "backup format v{} is newer than this Hatch understands",
            header.version
        )));
    }
    let key = derive(password, &header)?;
    aead::decrypt(&key, &aad(header_json), envelope).map_err(|_| BackupError::Auth)
}

/// The payload JSON (UTF-8 bytes) sealed under `password` as a `.labterm` file.
#[wasm_bindgen(js_name = backupSeal)]
pub fn backup_seal(plaintext: &[u8], password: &str) -> Result<Vec<u8>, JsValue> {
    seal(plaintext, password).map_err(BackupError::js)
}

/// The payload JSON (UTF-8 bytes) of a `.labterm` file.
#[wasm_bindgen(js_name = backupOpen)]
pub fn backup_open(bytes: &[u8], password: &str) -> Result<Vec<u8>, JsValue> {
    open(bytes, password).map_err(BackupError::js)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let payload = br#"{"vaults":[{"name":"web1.example.com","secret":"s3cret"}]}"#;
        let bytes = seal(payload, "correct horse battery").unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert!(!bytes.windows(6).any(|w| w == b"s3cret"));
        assert_eq!(open(&bytes, "correct horse battery").unwrap(), payload);
        assert_eq!(open(&bytes, "wrong password!"), Err(BackupError::Auth));
    }

    #[test]
    fn header_is_bound_to_the_envelope() {
        let mut bytes = seal(b"{}", "correct horse battery").unwrap();
        // Lower t_cost in the header: same length, so only the AAD catches it.
        let at = bytes
            .windows(10)
            .position(|w| w == b"\"t_cost\":3")
            .unwrap();
        bytes[at + 9] = b'2';
        assert_eq!(
            open(&bytes, "correct horse battery"),
            Err(BackupError::Auth)
        );
    }

    #[test]
    fn reads_pbkdf2_and_argon2id_backups() {
        let payload = br#"{"vaults":[]}"#;
        let bytes = seal_with_header(payload, "correct horse battery", combined_header()).unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("pbkdf2-sha512+argon2id"));
        assert_eq!(open(&bytes, "correct horse battery").unwrap(), payload);
        assert_eq!(open(&bytes, "wrong password!"), Err(BackupError::Auth));
    }

    #[test]
    fn argon2id_header_is_unchanged() {
        // The header bytes are the AEAD's associated data: old files must still match.
        let json = String::from_utf8(serde_json::to_vec(&argon2id_header()).unwrap()).unwrap();
        assert!(json.starts_with(r#"{"version":1,"kdf":"argon2id","m_cost":65536,"#));
        assert!(!json.contains("pbkdf2") && !json.contains("argon2_salt"));
    }

    #[test]
    fn combined_header_needs_its_fields_and_sane_costs() {
        let cases = [
            Header {
                pbkdf2_iterations: Some(1000),
                ..combined_header()
            },
            Header {
                m_cost: MAX_M_COST + 1,
                ..combined_header()
            },
            Header {
                pbkdf2_iterations: None,
                ..combined_header()
            },
            Header {
                argon2_salt: None,
                ..combined_header()
            },
            Header {
                argon2_salt: Some(B64.encode([0u8; 8])),
                ..combined_header()
            },
        ];
        for header in cases {
            assert!(matches!(
                seal_with_header(b"{}", "correct horse battery", header),
                Err(BackupError::Invalid(_))
            ));
        }
    }

    #[test]
    fn rejects_short_password_garbage_and_hostile_cost() {
        assert!(seal(b"{}", "short").is_err());
        assert!(open(b"nope", "x").is_err());
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(open(&bytes, "x").is_err());

        let header = br#"{"version":1,"kdf":"argon2id","m_cost":4194304,"t_cost":3,"p_cost":1,"salt":"AAAAAAAAAAAAAAAAAAAAAA=="}"#;
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(header.len() as u32).to_le_bytes());
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            open(&bytes, "correct horse battery"),
            Err(invalid("backup asks for unreasonable KDF cost"))
        );
    }
}
