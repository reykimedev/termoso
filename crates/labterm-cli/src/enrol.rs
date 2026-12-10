//! `labterm keyd enrol <file>`: check the one-time enrolment file from the
//! cabinet, seal it with systemd-creds (the TPM by default, see [`seal`]),
//! store the sealed credential in keyd's state directory and delete the
//! plain copy. `--seal none` keeps the K1 behaviour: a 0600 file.

use std::path::Path;

use zeroize::Zeroizing;

use crate::seal::{self, Creds, Paths, Protection, Seal};

use labterm_crypto::encoding::unb64;
use labterm_proto::bridge::{KEYD_ENROLMENT_VERSION, KeydEnrolment};

use crate::error::{Error, Result};

/// Parse and check an enrolment file's bytes.
pub fn parse(raw: &[u8]) -> Result<KeydEnrolment> {
    let e: KeydEnrolment = serde_json::from_slice(raw)
        .map_err(|e| Error::Enrolment(format!("malformed file: {e}")))?;
    if e.version != KEYD_ENROLMENT_VERSION {
        return Err(Error::Enrolment(format!(
            "unsupported version {} (expected {KEYD_ENROLMENT_VERSION})",
            e.version
        )));
    }
    let url = url::Url::parse(e.server.trim())
        .map_err(|_| Error::Enrolment("server is not a URL".into()))?;
    // Plain http only for a server on this machine (tests, a local stack).
    let local = matches!(
        url.host(),
        Some(url::Host::Domain("localhost"))
            | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
            | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
    );
    if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
        return Err(Error::Enrolment("server must be an https:// URL".into()));
    }
    if e.token.trim().is_empty() {
        return Err(Error::Enrolment("token is empty".into()));
    }
    match unb64(&e.kem_seed) {
        Ok(s) if s.len() == labterm_crypto::suite2::KEM_SEED_LEN => {}
        _ => return Err(Error::Enrolment("kem_seed must be 64 bytes, base64".into())),
    }
    match unb64(&e.key_commitment) {
        Ok(c) if c.len() == 48 => {}
        _ => {
            return Err(Error::Enrolment(
                "key_commitment must be 48 bytes, base64".into(),
            ));
        }
    }
    if e.key_version < 1 {
        return Err(Error::Enrolment("key_version must be 1 or more".into()));
    }
    Ok(e)
}

/// A stored enrolment and how it is kept at rest.
pub struct Stored {
    /// The enrolment.
    pub enrolment: KeydEnrolment,
    /// Sealed with systemd-creds, or a plain file.
    pub protection: Protection,
}

/// Read the stored enrolment, if there is one. See [`seal::read`] for the
/// order of the sources.
pub fn load(
    paths: &Paths,
    credentials_dir: Option<&Path>,
    creds: &Creds,
) -> Result<Option<Stored>> {
    match seal::read(paths, credentials_dir, creds)? {
        Some((raw, protection)) => Ok(Some(Stored {
            enrolment: parse(&raw)?,
            protection,
        })),
        None => Ok(None),
    }
}

/// Store the enrolment file `source` (sealed with `how`, see [`Seal`]) and
/// delete `source`. Refuses to replace an existing enrolment: revoke the old
/// device and remove its file first.
///
/// A sealed enrolment is opened again before anything is deleted, so a TPM
/// that seals but can't unseal fails here and not at the next boot. The
/// sealed file stays owned by root: only systemd reads it
/// (`LoadCredentialEncrypted=`). A plain file is owned like the state
/// directory, because keyd reads it itself.
#[cfg(unix)]
pub fn enrol(source: &Path, paths: &Paths, how: Seal, creds: &Creds) -> Result<KeydEnrolment> {
    let raw = Zeroizing::new(
        std::fs::read(source)
            .map_err(|e| Error::Enrolment(format!("cannot read {}: {e}", source.display())))?,
    );
    let enrolment = parse(&raw)?;
    refuse_existing(paths)?;
    store(&raw, paths, how, creds)?;
    std::fs::remove_file(source).map_err(|e| {
        Error::Enrolment(format!(
            "enrolled, but could not delete {}: {e}; delete it by hand",
            source.display()
        ))
    })?;
    Ok(enrolment)
}

/// `labterm keyd seal`: seal a plain enrolment (and delete the plain file),
/// or seal a sealed one again with `how`, for example with the TPM once
/// the host has one.
#[cfg(unix)]
pub fn seal_existing(paths: &Paths, how: Seal, creds: &Creds) -> Result<KeydEnrolment> {
    if how == Seal::None {
        return Err(Error::Enrolment(
            "seal needs tpm2, host+tpm2 or host".into(),
        ));
    }
    if paths.sealed.exists() {
        let raw = creds.decrypt(&std::fs::read(&paths.sealed)?)?;
        let enrolment = parse(&raw)?;
        // Write next to it and rename, so a failure leaves the old one.
        let next = paths.sealed.with_extension("cred.new");
        let _ = std::fs::remove_file(&next);
        let tmp = Paths {
            plain: paths.plain.clone(),
            sealed: next.clone(),
        };
        store(&raw, &tmp, how, creds)?;
        std::fs::rename(&next, &paths.sealed)?;
        if paths.plain.exists() {
            std::fs::remove_file(&paths.plain)?;
        }
        return Ok(enrolment);
    }
    let raw =
        Zeroizing::new(std::fs::read(&paths.plain).map_err(|e| {
            Error::Enrolment(format!("cannot read {}: {e}", paths.plain.display()))
        })?);
    let enrolment = parse(&raw)?;
    store(&raw, paths, how, creds)?;
    std::fs::remove_file(&paths.plain).map_err(|e| {
        Error::Enrolment(format!(
            "sealed, but could not delete {}: {e}; delete it by hand",
            paths.plain.display()
        ))
    })?;
    Ok(enrolment)
}

#[cfg(unix)]
fn refuse_existing(paths: &Paths) -> Result<()> {
    for p in [&paths.plain, &paths.sealed] {
        if p.exists() {
            return Err(Error::Enrolment(format!(
                "{} exists: this host is already enrolled (revoke the old device and remove it first)",
                p.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn store(raw: &[u8], paths: &Paths, how: Seal, creds: &Creds) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let dir = paths
        .plain
        .parent()
        .ok_or_else(|| Error::Enrolment("enrolment path has no directory".into()))?;
    std::fs::create_dir_all(dir)?;
    if how == Seal::None {
        // keyd runs as the owner of its state directory, not as root.
        let meta = std::fs::metadata(dir)?;
        return seal::write_new(&paths.plain, raw, Some((meta.uid(), meta.gid())));
    }
    let sealed = creds.encrypt(raw, how)?;
    if *creds.decrypt(&sealed)? != *raw {
        return Err(Error::Enrolment(
            "systemd-creds sealed the enrolment but did not open it again unchanged".into(),
        ));
    }
    seal::write_new(&paths.sealed, &sealed, None)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use labterm_crypto::encoding::b64;

    fn file(server: &str) -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "server": server,
            "keyd_id": uuid::Uuid::new_v4(),
            "token": "tok",
            "kem_seed": b64(&[7u8; 64]),
            "vault_id": uuid::Uuid::new_v4(),
            "key_version": 1,
            "key_commitment": b64(&[1u8; 48]),
        })
    }

    #[test]
    fn checks_the_file() {
        let ok = |v: &serde_json::Value| parse(&serde_json::to_vec(v).unwrap()).is_ok();
        assert!(ok(&file("https://term.example.com")));
        assert!(ok(&file("http://127.0.0.1:8080")));
        assert!(!ok(&file("http://term.example.com")));
        assert!(!ok(&file("http://localhost.example.com")));
        assert!(!ok(&file("ftp://term.example.com")));
        let mut v = file("https://x.example.com");
        v["kem_seed"] = b64(&[7u8; 32]).into();
        assert!(!ok(&v));
        let mut v = file("https://x.example.com");
        v["version"] = 2.into();
        assert!(!ok(&v));
        let mut v = file("https://x.example.com");
        v["key_commitment"] = b64(&[1u8; 32]).into();
        assert!(!ok(&v));
        let mut v = file("https://x.example.com");
        v["token"] = " ".into();
        assert!(!ok(&v));
    }

    fn write_source(dir: &Path) -> std::path::PathBuf {
        let source = dir.join("labterm-keyd-auto.json");
        std::fs::write(
            &source,
            serde_json::to_vec(&file("https://x.example.com")).unwrap(),
        )
        .unwrap();
        source
    }

    #[test]
    fn stores_once_and_deletes_the_source() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let creds = crate::seal::tests::fake_creds(dir.path());
        let paths = Paths::in_dir(&dir.path().join("state"));
        let source = write_source(dir.path());
        let e = enrol(&source, &paths, Seal::None, &creds).unwrap();
        assert!(!source.exists());
        assert_eq!(
            std::fs::metadata(&paths.plain)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let stored = load(&paths, None, &creds).unwrap().unwrap();
        assert_eq!(stored.enrolment.keyd_id, e.keyd_id);
        assert_eq!(stored.protection, Protection::Plain);
        // A second enrolment does not replace the first, sealed or not.
        let source = write_source(dir.path());
        assert!(enrol(&source, &paths, Seal::None, &creds).is_err());
        assert!(enrol(&source, &paths, Seal::Tpm2, &creds).is_err());
        assert!(source.exists(), "kept when refused");
        assert!(!paths.sealed.exists());
        let empty = Paths::in_dir(&dir.path().join("none"));
        assert!(load(&empty, None, &creds).unwrap().is_none());
    }

    #[test]
    fn seals_with_systemd_creds() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let creds = crate::seal::tests::fake_creds(dir.path());
        let paths = Paths::in_dir(&dir.path().join("state"));
        let source = write_source(dir.path());
        let e = enrol(&source, &paths, Seal::Tpm2, &creds).unwrap();
        assert!(!source.exists());
        assert!(
            !paths.plain.exists(),
            "the plain enrolment never lands on disk"
        );
        let sealed = std::fs::read(&paths.sealed).unwrap();
        assert!(sealed.starts_with(b"SEALED:enrolment:tpm2:"));
        assert_eq!(
            std::fs::metadata(&paths.sealed)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let stored = load(&paths, None, &creds).unwrap().unwrap();
        assert_eq!(stored.enrolment.keyd_id, e.keyd_id);
        assert_eq!(stored.protection, Protection::Sealed);
        // Refused when systemd-creds fails: nothing stored, source kept.
        let other = Paths::in_dir(&dir.path().join("other"));
        let source = write_source(dir.path());
        let broken = Creds::with_program(dir.path().join("missing"));
        assert!(enrol(&source, &other, Seal::Tpm2, &broken).is_err());
        assert!(source.exists() && !other.sealed.exists());
    }

    #[test]
    fn seal_moves_a_plain_enrolment() {
        let dir = tempfile::tempdir().unwrap();
        let creds = crate::seal::tests::fake_creds(dir.path());
        let paths = Paths::in_dir(&dir.path().join("state"));
        assert!(
            seal_existing(&paths, Seal::Tpm2, &creds).is_err(),
            "nothing to seal"
        );
        let source = write_source(dir.path());
        let e = enrol(&source, &paths, Seal::None, &creds).unwrap();
        assert!(seal_existing(&paths, Seal::None, &creds).is_err());
        assert_eq!(
            seal_existing(&paths, Seal::HostTpm2, &creds)
                .unwrap()
                .keyd_id,
            e.keyd_id
        );
        assert!(!paths.plain.exists() && paths.sealed.exists());
        assert_eq!(
            load(&paths, None, &creds).unwrap().unwrap().protection,
            Protection::Sealed
        );
        // Sealing again changes how, keeps the device.
        assert_eq!(
            seal_existing(&paths, Seal::Tpm2, &creds).unwrap().keyd_id,
            e.keyd_id
        );
        assert!(
            std::fs::read(&paths.sealed)
                .unwrap()
                .starts_with(b"SEALED:enrolment:tpm2:")
        );
        assert!(!paths.sealed.with_extension("cred.new").exists());
        assert_eq!(
            load(&paths, None, &creds)
                .unwrap()
                .unwrap()
                .enrolment
                .keyd_id,
            e.keyd_id
        );
    }
}
