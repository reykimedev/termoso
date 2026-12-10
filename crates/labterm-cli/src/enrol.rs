//! `labterm keyd enrol <file>`: check the one-time enrolment file from the
//! cabinet, store it in keyd's state directory (mode 0600, owned like that
//! directory) and delete the plain copy.
//!
//! Until step K4 (TPM sealing) the stored file is protected by file
//! permissions only, like today's 0600 key file.

use std::path::Path;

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

/// Read the stored enrolment, if there is one.
pub fn load(path: &Path) -> Result<Option<KeydEnrolment>> {
    match std::fs::read(path) {
        Ok(raw) => parse(&raw).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Enrolment(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

/// Store `source` at `target` and delete `source`. Refuses to replace an
/// existing enrolment: revoke the old device and remove the file first.
#[cfg(unix)]
pub fn enrol(source: &Path, target: &Path) -> Result<KeydEnrolment> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let raw = std::fs::read(source)
        .map_err(|e| Error::Enrolment(format!("cannot read {}: {e}", source.display())))?;
    let enrolment = parse(&raw)?;
    let dir = target
        .parent()
        .ok_or_else(|| Error::Enrolment("enrolment path has no directory".into()))?;
    std::fs::create_dir_all(dir)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Enrolment(format!(
                "{} exists: this host is already enrolled (revoke the old device and remove it first)",
                target.display()
            )),
            _ => Error::Enrolment(format!("cannot write {}: {e}", target.display())),
        })?;
    file.write_all(&raw)?;
    file.sync_all()?;
    // The daemon runs as the owner of its state directory, not as root.
    // Change the owner through the open handle, never by path, so a swapped
    // path can't redirect root's chown.
    let meta = std::fs::metadata(dir)?;
    std::os::unix::fs::fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
    drop(file);
    std::fs::remove_file(source).map_err(|e| {
        Error::Enrolment(format!(
            "enrolled, but could not delete {}: {e}; delete it by hand",
            source.display()
        ))
    })?;
    Ok(enrolment)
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

    #[test]
    fn stores_once_and_deletes_the_source() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("labterm-keyd-auto.json");
        let target = dir.path().join("state/enrolment.json");
        std::fs::write(
            &source,
            serde_json::to_vec(&file("https://x.example.com")).unwrap(),
        )
        .unwrap();
        let e = enrol(&source, &target).unwrap();
        assert!(!source.exists());
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load(&target).unwrap().unwrap().keyd_id, e.keyd_id);
        // A second enrolment does not replace the first.
        std::fs::write(
            &source,
            serde_json::to_vec(&file("https://x.example.com")).unwrap(),
        )
        .unwrap();
        assert!(enrol(&source, &target).is_err());
        assert!(source.exists(), "kept when refused");
        assert!(load(&dir.path().join("none.json")).unwrap().is_none());
    }
}
