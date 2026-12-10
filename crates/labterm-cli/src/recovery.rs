//! The recovery code: unlocking keyd when the TPM no longer opens its
//! enrolment (step K4b, `docs/KEYD.md` section 5).
//!
//! `labterm keyd enrol` also writes `enrolment.recovery`: the enrolment
//! encrypted with suite 2's AES-256-GCM envelope (HKDF-SHA-384 key
//! derivation) under a fresh random 256-bit key. That key is printed once
//! as the recovery code and kept by a person, in their own vault. When the
//! TPM answer changes (new vTPM, VM restored elsewhere), `labterm keyd
//! unlock` takes the code on stdin, opens the copy and seals it to the new
//! TPM. The file alone is worth nothing; the code alone is worth nothing.
//!
//! The code is a full-strength random key, not a password, so it needs no
//! slow key stretching.

use labterm_crypto::aead::Aad;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::suite2;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const MAGIC: &[u8] = b"labterm-keyd-recovery-v1\n";
const PREFIX: &str = "LTKR";

fn aad() -> Aad {
    Aad::label(&["keyd", "recovery", "v1"])
}

/// Encrypt `enrolment` under a new random key. Returns the file's bytes
/// and the recovery code to print.
pub fn make(enrolment: &[u8]) -> Result<(Vec<u8>, Zeroizing<String>)> {
    let key = SymmetricKey::generate();
    let envelope = suite2::encrypt(&key, &aad(), enrolment)
        .map_err(|e| Error::Enrolment(format!("cannot encrypt the recovery copy: {e}")))?;
    let mut file = MAGIC.to_vec();
    file.extend_from_slice(&envelope);
    Ok((file, encode(key.as_bytes())))
}

/// Open a recovery file with `code`.
pub fn open(file: &[u8], code: &str) -> Result<Zeroizing<Vec<u8>>> {
    let envelope = file
        .strip_prefix(MAGIC)
        .ok_or_else(|| Error::Enrolment("not a keyd recovery file".into()))?;
    let key = decode(code)?;
    suite2::decrypt(&key, &aad(), envelope)
        .map(Zeroizing::new)
        .map_err(|_| {
            Error::Enrolment("wrong recovery code, or the recovery file is damaged".into())
        })
}

/// `LTKR-xxxxxxxx-...`: the key as 8 groups of 8 hex digits, easy to read
/// out and to paste.
fn encode(key: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from(PREFIX));
    for chunk in key.chunks(4) {
        out.push('-');
        for b in chunk {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn decode(code: &str) -> Result<SymmetricKey> {
    let bad = || Error::Enrolment("a recovery code is LTKR- and 64 hex digits".into());
    let trimmed = code.trim();
    let body = trimmed
        .strip_prefix(PREFIX)
        .or_else(|| trimmed.strip_prefix(&PREFIX.to_lowercase()))
        .unwrap_or(trimmed);
    let hex: Zeroizing<String> = Zeroizing::new(
        body.chars()
            .filter(|c| !matches!(c, '-' | ' ' | '\t'))
            .collect(),
    );
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(bad());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    Ok(SymmetricKey::from_bytes(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_code() {
        let (file, code) = make(b"{\"enrolment\":1}").unwrap();
        assert!(code.starts_with("LTKR-") && code.len() == 4 + 8 * 9);
        assert!(!file.windows(9).any(|w| w == b"enrolment"));
        assert_eq!(&*open(&file, &code).unwrap(), b"{\"enrolment\":1}");
        // Pasted with spaces, lower case prefix or without dashes.
        let loose = code.replace('-', " ").to_lowercase();
        assert_eq!(&*open(&file, &loose).unwrap(), b"{\"enrolment\":1}");
        let (_, other) = make(b"x").unwrap();
        assert!(open(&file, &other).is_err());
        assert!(open(&file, "LTKR-1234").is_err());
        assert!(open(&file, &code.replace('a', "g")).is_err() || !code.contains('a'));
        assert!(open(b"something else", &code).is_err());
        let mut tampered = file.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&tampered, &code).is_err());
    }
}
