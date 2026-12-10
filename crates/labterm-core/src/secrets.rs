//! The device master key.
//!
//! One 256-bit key per profile protects everything the local database cannot
//! store in plaintext (vault keys, session token, account private key). It is
//! kept in the OS keychain (Secret Service on Linux, Credential Manager on
//! Windows, Keychain on macOS). When no keychain is reachable – headless
//! Linux, containers, some Wayland sandboxes – it falls back to a file next to
//! the database with owner-only permissions and reports that so the UI can
//! warn the user.
//!
//! Optionally the user puts the key behind a master password instead: the
//! random key is then wrapped with a password-derived key and stored in
//! `master.pw`, and no plaintext copy is kept anywhere. The record's `kdf` is
//! `argon2id`, or `pbkdf2-sha512+argon2id` (CNSA 2.0, decision 0003). This
//! version reads both and still writes `argon2id`, so a profile keeps
//! unlocking if an older Labterm opens it. The database format
//! never changes — only who holds the key.
//!
//! [`factors`] adds hardware-backed wrappers next to (or instead of) the
//! password: Windows Hello, FIDO2 security keys.

use std::io::Write;
use std::path::{Path, PathBuf};

use labterm_crypto::aead::{self, Aad};
use labterm_crypto::encoding::{b64, unb64};
use labterm_crypto::kdf::{self, PASSWORD_SALT_LEN, PasswordParams};
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::password::{self, PasswordKdfParams, PasswordSalts, Purpose};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

pub mod factors;

#[cfg(feature = "keychain")]
const SERVICE: &str = "termoso";
const FILE_NAME: &str = "master.key";
const PASSWORD_FILE_NAME: &str = "master.pw";
const PASSWORD_FORMAT_VERSION: u32 = 1;
/// Shortest master password accepted.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// Where the master key came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MasterKeySource {
    /// OS keychain.
    Keychain,
    /// Owner-only file in the profile directory.
    File,
    /// Wrapped with a key derived from the user's master password.
    Password,
    /// Unwrapped with an unlock factor (Windows Hello, security key).
    Factor,
}

/// On-disk shape of `master.pw`.
#[derive(Serialize, Deserialize)]
struct PasswordRecord {
    version: u32,
    kdf: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    /// The Argon2id salt for `argon2id`, the PBKDF2 salt for the combined KDF.
    salt: String,
    /// `pbkdf2-sha512+argon2id` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pbkdf2_iterations: Option<u32>,
    /// `pbkdf2-sha512+argon2id` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    argon2_salt: Option<String>,
    /// AEAD envelope over the raw 32-byte master key.
    wrapped: String,
}

/// How a new `master.pw` derives its wrapping key.
#[derive(Clone, Copy)]
enum WrapKdf {
    Argon2id(PasswordParams),
    #[cfg_attr(not(test), allow(dead_code))]
    Combined(PasswordKdfParams),
}

/// Loaded master key and its provenance.
pub struct MasterKey {
    /// The key.
    pub key: SymmetricKey,
    /// Where it lives.
    pub source: MasterKeySource,
}

/// Load the master key for `profile` (creating it on first run).
///
/// Order: keychain → file → generate and store in keychain (or file when the
/// keychain is unavailable). Set `allow_file = false` to refuse the fallback.
pub fn load_or_create(profile_dir: &Path, profile: &str, allow_file: bool) -> Result<MasterKey> {
    if protected(profile_dir) {
        return Err(CoreError::Invalid(
            "the master key is protected by a password or unlock method".into(),
        ));
    }
    let file = profile_dir.join(FILE_NAME);

    match keychain_get(profile) {
        Ok(Some(key)) => {
            return Ok(MasterKey {
                key,
                source: MasterKeySource::Keychain,
            });
        }
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "keychain unavailable"),
    }

    if file.exists() {
        return Ok(MasterKey {
            key: read_file(&file)?,
            source: MasterKeySource::File,
        });
    }

    let key = SymmetricKey::generate();
    match keychain_set(profile, &key) {
        Ok(()) => Ok(MasterKey {
            key,
            source: MasterKeySource::Keychain,
        }),
        Err(e) if allow_file => {
            tracing::warn!(error = %e, "storing master key in file");
            write_file(&file, &key)?;
            Ok(MasterKey {
                key,
                source: MasterKeySource::File,
            })
        }
        Err(e) => Err(e),
    }
}

/// Move a file-stored key into the keychain (when it becomes available).
pub fn migrate_file_to_keychain(profile_dir: &Path, profile: &str) -> Result<bool> {
    let file = profile_dir.join(FILE_NAME);
    if !file.exists() {
        return Ok(false);
    }
    let key = read_file(&file)?;
    keychain_set(profile, &key)?;
    std::fs::remove_file(&file)?;
    Ok(true)
}

/// Forget the master key everywhere (profile deletion).
pub fn delete(profile_dir: &Path, profile: &str) -> Result<()> {
    for name in [FILE_NAME, PASSWORD_FILE_NAME] {
        let file = profile_dir.join(name);
        if file.exists() {
            std::fs::remove_file(&file)?;
        }
    }
    factors::remove_all(profile_dir)?;
    keychain_delete(profile)
}

/// Whether this profile's master key is behind a master password.
pub fn password_protected(profile_dir: &Path) -> bool {
    profile_dir.join(PASSWORD_FILE_NAME).exists()
}

/// Whether the profile starts locked: a master password or an unlock factor
/// holds the key and no plaintext copy exists.
pub fn protected(profile_dir: &Path) -> bool {
    password_protected(profile_dir) || factors::any(profile_dir)
}

/// Unwrap the master key of a password-protected profile.
///
/// A wrong password is reported as [`CoreError::WrongPassword`]; the record on
/// disk is never modified. Plaintext copies left behind by an interrupted
/// [`set_password`] are removed once the password has been verified.
pub fn unlock_with_password(
    profile_dir: &Path,
    profile: &str,
    password: &str,
) -> Result<MasterKey> {
    let path = profile_dir.join(PASSWORD_FILE_NAME);
    let record: PasswordRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
    let key = unwrap_record(&record, password)?;
    remove_plain_copies(profile_dir, profile);
    Ok(MasterKey {
        key,
        source: MasterKeySource::Password,
    })
}

/// Check `password` against the stored record without touching anything.
pub fn verify_password(profile_dir: &Path, password: &str) -> Result<()> {
    let path = profile_dir.join(PASSWORD_FILE_NAME);
    let record: PasswordRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
    unwrap_record(&record, password).map(drop)
}

/// Put `key` behind `password`: writes `master.pw` atomically, then removes
/// the keychain entry and `master.key`. Also used to change the password —
/// the new record replaces the old one in a single rename, so a crash leaves
/// either the old or the new password working, never neither.
pub fn set_password(
    profile_dir: &Path,
    profile: &str,
    key: &SymmetricKey,
    password: &str,
) -> Result<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CoreError::Invalid(format!(
            "master password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    // The combined KDF is written once a release that reads it has shipped
    // (step 2 of #372).
    let record = wrap_record(key, password, WrapKdf::Argon2id(PasswordParams::default()))?;
    write_atomic(
        &profile_dir.join(PASSWORD_FILE_NAME),
        &serde_json::to_vec_pretty(&record)?,
        |on_disk| {
            let record: PasswordRecord = serde_json::from_slice(on_disk)?;
            if unwrap_record(&record, password)?.as_bytes() == key.as_bytes() {
                Ok(())
            } else {
                Err(CoreError::Invalid("master.pw read-back mismatch".into()))
            }
        },
    )?;
    remove_plain_copies(profile_dir, profile);
    Ok(())
}

/// Drop only the master password while unlock factors keep the key wrapped
/// (the password fallback switched off). Refused without a factor, since
/// that would leave no way in; [`remove_password`] is the way back to plain
/// storage.
pub fn remove_password_fallback(profile_dir: &Path) -> Result<()> {
    if !factors::any(profile_dir) {
        return Err(CoreError::Invalid(
            "add an unlock method before turning the master password off".into(),
        ));
    }
    let path = profile_dir.join(PASSWORD_FILE_NAME);
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// Turn protection off entirely: store `key` in the keychain (or
/// `master.key`), then delete the password and every unlock factor.
pub fn remove_protection(
    profile_dir: &Path,
    profile: &str,
    key: &SymmetricKey,
    allow_file: bool,
) -> Result<MasterKeySource> {
    let source = store_plain(profile_dir, profile, key, allow_file)?;
    factors::remove_all(profile_dir)?;
    let pw = profile_dir.join(PASSWORD_FILE_NAME);
    if pw.exists() {
        std::fs::remove_file(pw)?;
    }
    Ok(source)
}

/// Drop the master password: store `key` in the keychain (or `master.key`
/// when `allow_file` and no keychain is reachable), then delete `master.pw`.
/// A crash in between leaves both — the profile stays password-protected and
/// the next unlock removes the plaintext copy again.
pub fn remove_password(
    profile_dir: &Path,
    profile: &str,
    key: &SymmetricKey,
    allow_file: bool,
) -> Result<MasterKeySource> {
    if factors::any(profile_dir) {
        return Err(CoreError::Invalid(
            "unlock methods still protect the key; remove them or keep them without the password"
                .into(),
        ));
    }
    let source = store_plain(profile_dir, profile, key, allow_file)?;
    std::fs::remove_file(profile_dir.join(PASSWORD_FILE_NAME))?;
    Ok(source)
}

fn store_plain(
    profile_dir: &Path,
    profile: &str,
    key: &SymmetricKey,
    allow_file: bool,
) -> Result<MasterKeySource> {
    Ok(match keychain_set(profile, key) {
        Ok(()) => MasterKeySource::Keychain,
        Err(e) if allow_file => {
            tracing::warn!(error = %e, "storing master key in file");
            let file = profile_dir.join(FILE_NAME);
            if file.exists() {
                std::fs::remove_file(&file)?;
            }
            write_file(&file, key)?;
            MasterKeySource::File
        }
        Err(e) => return Err(e),
    })
}

fn record_aad(record: &PasswordRecord) -> Aad {
    let version = record.version.to_string();
    let mut parts = vec!["master-key", "password", &version, &record.salt];
    // `argon2id` records keep the label they were written with.
    if record.kdf != "argon2id" {
        parts.push(&record.kdf);
        parts.push(record.argon2_salt.as_deref().unwrap_or(""));
    }
    Aad::label(&parts)
}

fn wrap_record(key: &SymmetricKey, password: &str, kdf: WrapKdf) -> Result<PasswordRecord> {
    let mut record = match kdf {
        WrapKdf::Argon2id(params) => {
            let mut salt = [0u8; PASSWORD_SALT_LEN];
            labterm_crypto::random_bytes(&mut salt);
            PasswordRecord {
                version: PASSWORD_FORMAT_VERSION,
                kdf: "argon2id".into(),
                m_cost: params.m_cost,
                t_cost: params.t_cost,
                p_cost: params.p_cost,
                salt: b64(&salt),
                pbkdf2_iterations: None,
                argon2_salt: None,
                wrapped: String::new(),
            }
        }
        WrapKdf::Combined(params) => {
            let salts = PasswordSalts::generate();
            PasswordRecord {
                version: PASSWORD_FORMAT_VERSION,
                kdf: password::KDF_NAME.into(),
                m_cost: params.argon2_m_cost,
                t_cost: params.argon2_t_cost,
                p_cost: params.argon2_p_cost,
                salt: b64(&salts.pbkdf2),
                pbkdf2_iterations: Some(params.pbkdf2_iterations),
                argon2_salt: Some(b64(&salts.argon2)),
                wrapped: String::new(),
            }
        }
    };
    let wrapping = wrapping_key(&record, password)?;
    record.wrapped = aead::encrypt_b64(&wrapping, &record_aad(&record), key.as_bytes())?;
    Ok(record)
}

/// The key that wraps the master key, from the record's KDF and costs.
fn wrapping_key(record: &PasswordRecord, password: &str) -> Result<SymmetricKey> {
    let corrupted = || CoreError::Invalid("master.pw is corrupted".into());
    let unreasonable = || CoreError::Invalid("master.pw asks for unreasonable KDF cost".into());
    if record.version != PASSWORD_FORMAT_VERSION {
        return Err(CoreError::Invalid(format!(
            "unsupported master.pw format (version {}, {})",
            record.version, record.kdf
        )));
    }
    if record.kdf == password::KDF_NAME {
        let params = PasswordKdfParams {
            pbkdf2_iterations: record.pbkdf2_iterations.ok_or_else(corrupted)?,
            argon2_m_cost: record.m_cost,
            argon2_t_cost: record.t_cost,
            argon2_p_cost: record.p_cost,
        };
        // Floor and caps: a tampered record must not pin the machine.
        params.check().map_err(|_| unreasonable())?;
        let pbkdf2_salt = unb64(&record.salt).map_err(|_| corrupted())?;
        let argon2_salt =
            unb64(record.argon2_salt.as_deref().ok_or_else(corrupted)?).map_err(|_| corrupted())?;
        let salts =
            PasswordSalts::from_slices(&pbkdf2_salt, &argon2_salt).map_err(|_| corrupted())?;
        return Ok(password::derive(
            password.as_bytes(),
            &salts,
            &params,
            Purpose::LocalSecrets,
        )?);
    }
    if record.kdf != "argon2id" {
        return Err(CoreError::Invalid(format!(
            "unsupported master.pw format (version {}, {})",
            record.version, record.kdf
        )));
    }
    // A tampered record must not be able to pin the machine.
    if record.m_cost > 4 * 1024 * 1024 || record.t_cost > 64 || record.p_cost > 16 {
        return Err(unreasonable());
    }
    let salt = unb64(&record.salt).map_err(|_| corrupted())?;
    let params = PasswordParams {
        m_cost: record.m_cost,
        t_cost: record.t_cost,
        p_cost: record.p_cost,
    };
    Ok(kdf::password_key(password.as_bytes(), &salt, params)?)
}

fn unwrap_record(record: &PasswordRecord, password: &str) -> Result<SymmetricKey> {
    let wrapping = wrapping_key(record, password)?;
    let raw = Zeroizing::new(
        aead::decrypt_b64(&wrapping, &record_aad(record), &record.wrapped)
            .map_err(|_| CoreError::WrongPassword)?,
    );
    let bytes: [u8; labterm_crypto::keys::KEY_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Invalid("master.pw is corrupted".into()))?;
    Ok(SymmetricKey::from_bytes(bytes))
}

/// Best effort: once a password protects the key, no plaintext copy may stay
/// behind. Failures are logged, not fatal — the next unlock retries.
fn remove_plain_copies(profile_dir: &Path, profile: &str) {
    let file = profile_dir.join(FILE_NAME);
    if file.exists()
        && let Err(e) = std::fs::remove_file(&file)
    {
        tracing::warn!(error = %e, "cannot remove master.key");
    }
    if let Err(e) = keychain_delete(profile) {
        tracing::warn!(error = %e, "cannot remove master key from keychain");
    }
}

/// Owner-only temp file in the same directory, flushed to disk, read back
/// through `verify`, then renamed over `path` (rename replaces atomically on
/// every supported platform). Whatever was at `path` survives any failure.
fn write_atomic(
    path: &Path,
    contents: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<()>,
) -> Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        "{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("master.pw")
    ));
    if tmp.exists() {
        std::fs::remove_file(&tmp)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);
    let on_disk = std::fs::read(&tmp);
    if let Err(e) = on_disk.map_err(Into::into).and_then(|bytes| verify(&bytes)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// `<data dir>/labterm/<profile>` (e.g. `~/.local/share/labterm/default`).
pub fn default_profile_dir(profile: &str) -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("termoso")
        .join(profile)
}

fn read_file(path: &Path) -> Result<SymmetricKey> {
    let s = std::fs::read_to_string(path)?;
    SymmetricKey::from_b64(s.trim()).map_err(|_| CoreError::Keychain("corrupt master.key".into()))
}

fn write_file(path: &Path, key: &SymmetricKey) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(key.to_b64().as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

#[cfg(feature = "keychain")]
fn entry(profile: &str) -> std::result::Result<keyring::Entry, keyring::Error> {
    keyring::Entry::new(SERVICE, &format!("master-key/{profile}"))
}

#[cfg(feature = "keychain")]
fn keychain_err(e: keyring::Error) -> CoreError {
    CoreError::Keychain(e.to_string())
}

#[cfg(feature = "keychain")]
fn keychain_get(profile: &str) -> Result<Option<SymmetricKey>> {
    match entry(profile).map_err(keychain_err)?.get_password() {
        Ok(s) => Ok(Some(SymmetricKey::from_b64(s.trim()).map_err(|_| {
            CoreError::Keychain("corrupt keychain entry".into())
        })?)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(keychain_err(e)),
    }
}

#[cfg(feature = "keychain")]
fn keychain_set(profile: &str, key: &SymmetricKey) -> Result<()> {
    entry(profile)
        .map_err(keychain_err)?
        .set_password(&key.to_b64())
        .map_err(keychain_err)
}

#[cfg(feature = "keychain")]
fn keychain_delete(profile: &str) -> Result<()> {
    let entry = match entry(profile) {
        Ok(e) => e,
        // No credential store on this machine: there is nothing to delete.
        Err(keyring::Error::NoDefaultStore) => return Ok(()),
        Err(e) => return Err(keychain_err(e)),
    };
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(keychain_err(e)),
    }
}

#[cfg(not(feature = "keychain"))]
fn keychain_get(_profile: &str) -> Result<Option<SymmetricKey>> {
    Err(CoreError::Keychain(
        "keychain support not compiled in".into(),
    ))
}

#[cfg(not(feature = "keychain"))]
fn keychain_set(_profile: &str, _key: &SymmetricKey) -> Result<()> {
    Err(CoreError::Keychain(
        "keychain support not compiled in".into(),
    ))
}

#[cfg(not(feature = "keychain"))]
fn keychain_delete(_profile: &str) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_fallback_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let key = SymmetricKey::generate();
        write_file(&path, &key).unwrap();
        assert_eq!(read_file(&path).unwrap().as_bytes(), key.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(
            write_file(&path, &key).is_err(),
            "never overwrite an existing key"
        );
    }

    fn test_profile() -> String {
        format!("test-{}", uuid::Uuid::new_v4())
    }

    #[test]
    fn password_wraps_and_unwraps_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        let key = SymmetricKey::generate();
        write_file(&dir.path().join(FILE_NAME), &key).unwrap();

        set_password(dir.path(), &profile, &key, "correct horse battery").unwrap();
        assert!(password_protected(dir.path()));
        assert!(
            !dir.path().join(FILE_NAME).exists(),
            "plaintext copy removed once the password protects the key"
        );
        assert!(!dir.path().join("master.pw.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(PASSWORD_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(matches!(
            load_or_create(dir.path(), &profile, true),
            Err(CoreError::Invalid(_))
        ));

        let unlocked = unlock_with_password(dir.path(), &profile, "correct horse battery").unwrap();
        assert_eq!(unlocked.source, MasterKeySource::Password);
        assert_eq!(unlocked.key.as_bytes(), key.as_bytes());
        delete(dir.path(), &profile).unwrap();
    }

    #[test]
    fn wrong_password_is_rejected_and_record_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        let key = SymmetricKey::generate();
        set_password(dir.path(), &profile, &key, "correct horse battery").unwrap();
        let before = std::fs::read(dir.path().join(PASSWORD_FILE_NAME)).unwrap();

        assert!(matches!(
            unlock_with_password(dir.path(), &profile, "Correct horse battery"),
            Err(CoreError::WrongPassword)
        ));
        assert!(matches!(
            verify_password(dir.path(), ""),
            Err(CoreError::WrongPassword)
        ));
        assert_eq!(
            std::fs::read(dir.path().join(PASSWORD_FILE_NAME)).unwrap(),
            before
        );
        assert!(verify_password(dir.path(), "correct horse battery").is_ok());
        delete(dir.path(), &profile).unwrap();
    }

    #[test]
    fn short_password_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = SymmetricKey::generate();
        assert!(matches!(
            set_password(dir.path(), &test_profile(), &key, "short"),
            Err(CoreError::Invalid(_))
        ));
        assert!(!password_protected(dir.path()));
    }

    #[test]
    fn change_password_replaces_record_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        let key = SymmetricKey::generate();
        set_password(dir.path(), &profile, &key, "first password").unwrap();
        set_password(dir.path(), &profile, &key, "second password").unwrap();
        assert!(matches!(
            unlock_with_password(dir.path(), &profile, "first password"),
            Err(CoreError::WrongPassword)
        ));
        let unlocked = unlock_with_password(dir.path(), &profile, "second password").unwrap();
        assert_eq!(unlocked.key.as_bytes(), key.as_bytes());
        delete(dir.path(), &profile).unwrap();
    }

    #[test]
    fn stale_temp_file_does_not_block_writing() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        std::fs::write(dir.path().join("master.pw.tmp"), b"garbage").unwrap();
        let key = SymmetricKey::generate();
        set_password(dir.path(), &profile, &key, "correct horse battery").unwrap();
        assert!(!dir.path().join("master.pw.tmp").exists());
        assert!(unlock_with_password(dir.path(), &profile, "correct horse battery").is_ok());
        delete(dir.path(), &profile).unwrap();
    }

    #[test]
    fn corrupt_record_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        std::fs::write(dir.path().join(PASSWORD_FILE_NAME), b"{not json").unwrap();
        assert!(matches!(
            unlock_with_password(dir.path(), &profile, "x"),
            Err(CoreError::Json(_))
        ));
        let record = PasswordRecord {
            version: PASSWORD_FORMAT_VERSION,
            kdf: "argon2id".into(),
            m_cost: u32::MAX,
            t_cost: 1,
            p_cost: 1,
            salt: b64(&[0u8; PASSWORD_SALT_LEN]),
            pbkdf2_iterations: None,
            argon2_salt: None,
            wrapped: String::new(),
        };
        std::fs::write(
            dir.path().join(PASSWORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            unlock_with_password(dir.path(), &profile, "x"),
            Err(CoreError::Invalid(_))
        ));
    }

    #[test]
    fn reads_a_pbkdf2_and_argon2id_record() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        let key = SymmetricKey::generate();
        let record = wrap_record(
            &key,
            "correct horse battery",
            WrapKdf::Combined(PasswordKdfParams::default()),
        )
        .unwrap();
        let json = serde_json::to_vec_pretty(&record).unwrap();
        assert!(String::from_utf8_lossy(&json).contains("pbkdf2-sha512+argon2id"));
        std::fs::write(dir.path().join(PASSWORD_FILE_NAME), &json).unwrap();

        assert!(matches!(
            unlock_with_password(dir.path(), &profile, "Correct horse battery"),
            Err(CoreError::WrongPassword)
        ));
        let unlocked = unlock_with_password(dir.path(), &profile, "correct horse battery").unwrap();
        assert_eq!(unlocked.key.as_bytes(), key.as_bytes());
        assert!(verify_password(dir.path(), "correct horse battery").is_ok());
        delete(dir.path(), &profile).unwrap();
    }

    #[test]
    fn argon2id_record_is_written_as_before() {
        let key = SymmetricKey::generate();
        let record = wrap_record(
            &key,
            "correct horse battery",
            WrapKdf::Argon2id(PasswordParams::default()),
        )
        .unwrap();
        let json = String::from_utf8(serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(json.contains(r#""kdf":"argon2id""#));
        assert!(!json.contains("pbkdf2") && !json.contains("argon2_salt"));
        assert_eq!(
            unwrap_record(&record, "correct horse battery")
                .unwrap()
                .as_bytes(),
            key.as_bytes()
        );
    }

    #[test]
    fn combined_record_needs_its_fields_and_sane_costs() {
        let key = SymmetricKey::generate();
        let good = wrap_record(
            &key,
            "correct horse battery",
            WrapKdf::Combined(PasswordKdfParams::default()),
        )
        .unwrap();
        let mutations: [fn(&mut PasswordRecord); 5] = [
            |r| r.pbkdf2_iterations = Some(1000),
            |r| r.pbkdf2_iterations = None,
            |r| r.argon2_salt = None,
            |r| r.argon2_salt = Some(b64(&[0u8; 8])),
            |r| r.m_cost = u32::MAX,
        ];
        for mutate in mutations {
            let mut bad = PasswordRecord {
                kdf: good.kdf.clone(),
                salt: good.salt.clone(),
                argon2_salt: good.argon2_salt.clone(),
                wrapped: good.wrapped.clone(),
                ..good
            };
            mutate(&mut bad);
            assert!(matches!(
                unwrap_record(&bad, "correct horse battery"),
                Err(CoreError::Invalid(_))
            ));
        }
    }

    #[test]
    fn remove_password_restores_plain_storage() {
        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile();
        let key = SymmetricKey::generate();
        set_password(dir.path(), &profile, &key, "correct horse battery").unwrap();
        let source = remove_password(dir.path(), &profile, &key, true).unwrap();
        assert!(!password_protected(dir.path()));
        let loaded = load_or_create(dir.path(), &profile, true).unwrap();
        assert_eq!(loaded.source, source);
        assert_eq!(loaded.key.as_bytes(), key.as_bytes());
        delete(dir.path(), &profile).unwrap();
    }
}
