//! Sealing the enrolment at rest with systemd credentials (step K4a,
//! `docs/KEYD.md` section 5).
//!
//! `labterm keyd enrol` runs `systemd-creds encrypt` on the enrolment file
//! from the cabinet and stores only the result, `enrolment.cred`. The unit
//! hands it back with
//!
//! ```ini
//! LoadCredentialEncrypted=enrolment:/var/lib/labterm/keyd/enrolment.cred
//! ```
//!
//! so systemd decrypts it at start and keyd reads the plain bytes from
//! `$CREDENTIALS_DIRECTORY/enrolment`, a private in-memory directory that
//! only the service sees. The plain enrolment never touches the disk.
//!
//! systemd-creds encrypts with AES-256-GCM; the key comes from the TPM
//! (`tpm2`), from the TPM and `/var/lib/systemd/credential.secret`
//! (`host+tpm2`) or from that file alone (`host`, for a host without a TPM:
//! a copy of the disk then opens it). Its key derivation uses SHA-256, so it
//! is CNSA 2.0 for the payload cipher only; the claims table in
//! `docs/CNSA2.md` lists it.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// The name the credential is sealed under. systemd refuses to open it
/// under any other name, so the unit's `LoadCredentialEncrypted=` must use
/// this one.
pub const CREDENTIAL_NAME: &str = "enrolment";

/// What `systemd-creds` seals the enrolment with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seal {
    /// The TPM alone (the default on hardware).
    Tpm2,
    /// The TPM and the host's credential secret: both are needed. The
    /// default in a VM, where the vTPM state is a file on the hypervisor
    /// that can be copied apart from the disk.
    HostTpm2,
    /// Only `/var/lib/systemd/credential.secret`, on the same disk. A copy
    /// of the disk opens it; use only where there is no TPM.
    Host,
    /// No sealing: a 0600 file, as before K4.
    None,
}

impl Seal {
    /// The `--seal` names.
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s {
            "tpm2" => Ok(Self::Tpm2),
            "host+tpm2" => Ok(Self::HostTpm2),
            "host" => Ok(Self::Host),
            "none" => Ok(Self::None),
            other => Err(format!(
                "unknown seal {other:?} (tpm2, host+tpm2, host or none)"
            )),
        }
    }

    /// The `--seal` name.
    pub fn as_str(self) -> &'static str {
        self.with_key().unwrap_or("none")
    }

    fn with_key(self) -> Option<&'static str> {
        match self {
            Self::Tpm2 => Some("tpm2"),
            Self::HostTpm2 => Some("host+tpm2"),
            Self::Host => Some("host"),
            Self::None => None,
        }
    }

    /// The default `--seal` for a VM (`host+tpm2`) or for hardware (`tpm2`).
    pub fn default_for(vm: bool) -> Self {
        if vm { Self::HostTpm2 } else { Self::Tpm2 }
    }

    /// The default `--seal` on this machine.
    pub fn for_this_host() -> Self {
        Self::default_for(is_vm())
    }

    /// A line to print when the choice is weaker than the TPM.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            Self::Tpm2 | Self::HostTpm2 => None,
            Self::Host => Some(
                "warning: sealed with the host key only; a copy of this disk can open it. Once the host has a TPM, run `labterm keyd seal`.",
            ),
            Self::None => Some(
                "warning: the enrolment is a plain 0600 file; a copy of this disk holds the device's key. Run `labterm keyd seal` once the host has a TPM.",
            ),
        }
    }
}

/// Whether this is a virtual machine, as `systemd-detect-virt --vm` sees it.
/// Without the tool, it answers no and the default stays `tpm2`.
pub fn is_vm() -> bool {
    Command::new("systemd-detect-virt")
        .args(["--vm", "--quiet"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Printed after sealing in a VM: the seal can't tell a restored copy from
/// the original (docs/KEYD.md, "VMs and hypervisor backups").
pub const VM_BACKUP_NOTE: &str = "note: this is a VM. A hypervisor backup (Proxmox vzdump or PBS) holds both its disk and its vTPM state, and a restored copy opens this enrolment like the original. Encrypt those backups and limit who can restore them; see \"VMs and hypervisor backups\" in docs/KEYD.md.";

/// Runs `systemd-creds`. The path is fixed outside tests.
#[derive(Debug, Clone)]
pub struct Creds {
    program: PathBuf,
}

impl Default for Creds {
    fn default() -> Self {
        Self {
            program: "systemd-creds".into(),
        }
    }
}

impl Creds {
    /// Use another `systemd-creds` (tests).
    pub fn with_program(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut child = Command::new(&self.program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::Enrolment(format!("cannot run systemd-creds: {e}")))?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let writer = {
            // Write from a thread so a full stdout pipe can't block us.
            let input = Zeroizing::new(input.to_vec());
            std::thread::spawn(move || stdin.write_all(&input))
        };
        let out = child.wait_with_output()?;
        let stdout = Zeroizing::new(out.stdout);
        writer
            .join()
            .map_err(|_| Error::Enrolment("systemd-creds input thread failed".into()))??;
        if !out.status.success() {
            // stderr names files and modes, never the payload.
            let err = String::from_utf8_lossy(&out.stderr);
            let last = err.lines().last().unwrap_or("").trim();
            return Err(Error::Enrolment(format!(
                "systemd-creds {} failed: {last}",
                args.first().copied().unwrap_or("")
            )));
        }
        Ok(stdout)
    }

    /// Seal `plain` under [`CREDENTIAL_NAME`]. `seal` must not be
    /// [`Seal::None`].
    pub fn encrypt(&self, plain: &[u8], seal: Seal) -> Result<Vec<u8>> {
        let key = seal
            .with_key()
            .ok_or_else(|| Error::Enrolment("nothing to seal with".into()))?;
        let with_key = format!("--with-key={key}");
        let name = format!("--name={CREDENTIAL_NAME}");
        let out = self
            .run(&["encrypt", &name, &with_key, "-", "-"], plain)
            .map_err(|e| match e {
                Error::Enrolment(m) if m.contains("TPM2") => Error::Enrolment(format!(
                    "{m}. This host has no usable TPM: give the VM one (Proxmox: Hardware, Add, \
                     TPM State) or, knowing a copy of the disk then opens it, use --seal host"
                )),
                e => e,
            })?;
        Ok(out.to_vec())
    }

    /// Open a sealed enrolment (root only: needs the TPM or the host key).
    pub fn decrypt(&self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let name = format!("--name={CREDENTIAL_NAME}");
        self.run(&["decrypt", &name, "-", "-"], sealed)
    }
}

/// Where keyd's enrolment lives.
#[derive(Debug, Clone)]
pub struct Paths {
    /// Plain 0600 file (`enrolment.json`): before K4, or `--seal none`.
    pub plain: PathBuf,
    /// Sealed credential (`enrolment.cred`).
    pub sealed: PathBuf,
    /// Recovery copy (`enrolment.recovery`), see [`crate::recovery`].
    pub recovery: PathBuf,
}

impl Paths {
    /// The two files in keyd's state directory.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            plain: dir.join("enrolment.json"),
            sealed: dir.join("enrolment.cred"),
            recovery: dir.join("enrolment.recovery"),
        }
    }
}

/// How the enrolment keyd runs with is kept at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// A systemd credential.
    Sealed,
    /// A plain file.
    Plain,
}

impl Protection {
    /// For `status.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Plain => "plain",
        }
    }
}

/// Find the enrolment's bytes, best source first:
///
/// 1. `$CREDENTIALS_DIRECTORY/enrolment`, which systemd decrypted for the
///    unit (`credentials_dir` is that variable, if set);
/// 2. `enrolment.cred`, opened with `systemd-creds` (works as root, so for
///    a manual run; the service itself never needs this);
/// 3. the plain `enrolment.json`.
///
/// `None` when the host is not enrolled.
pub fn read(
    paths: &Paths,
    credentials_dir: Option<&Path>,
    creds: &Creds,
) -> Result<Option<(Zeroizing<Vec<u8>>, Protection)>> {
    if let Some(dir) = credentials_dir {
        match std::fs::read(dir.join(CREDENTIAL_NAME)) {
            Ok(raw) => return Ok(Some((Zeroizing::new(raw), Protection::Sealed))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Enrolment(format!(
                    "cannot read the enrolment credential: {e}"
                )));
            }
        }
    }
    match std::fs::read(&paths.sealed) {
        Ok(sealed) => {
            let plain = creds.decrypt(&sealed).map_err(|e| {
                Error::Enrolment(format!(
                    "{} is sealed and could not be opened ({e}). The service loads it with \
                     LoadCredentialEncrypted={CREDENTIAL_NAME}:{}; if the TPM changed, unlock it \
                     again or enrol a new device",
                    paths.sealed.display(),
                    paths.sealed.display()
                ))
            })?;
            return Ok(Some((plain, Protection::Sealed)));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Enrolment(format!(
                "cannot read {}: {e}",
                paths.sealed.display()
            )));
        }
    }
    match std::fs::read(&paths.plain) {
        Ok(raw) => Ok(Some((Zeroizing::new(raw), Protection::Plain))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Enrolment(format!(
            "cannot read {}: {e}",
            paths.plain.display()
        ))),
    }
}

/// Write `bytes` to a new file `path` (never replacing one), mode 0600,
/// owned by `owner` if given. Ownership changes through the open handle.
#[cfg(unix)]
pub(crate) fn write_new(path: &Path, bytes: &[u8], owner: Option<(u32, u32)>) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Enrolment(format!(
                "{} exists: this host is already enrolled (revoke the old device and remove it first)",
                path.display()
            )),
            _ => Error::Enrolment(format!("cannot write {}: {e}", path.display())),
        })?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| match owner {
            Some((uid, gid)) => std::os::unix::fs::fchown(&file, Some(uid), Some(gid)),
            None => Ok(()),
        });
    if let Err(e) = written {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;

    /// A stand-in for `systemd-creds` that "seals" by prefixing the name,
    /// and refuses a wrong name or a payload it didn't make, like the real
    /// one. Returns the script's path; keep the directory alive.
    pub(crate) fn fake_creds(dir: &Path) -> Creds {
        let script = dir.join("systemd-creds");
        std::fs::write(
            &script,
            r#"#!/bin/sh
set -e
op="$1"; name="${2#--name=}"
case "$op" in
  encrypt) printf 'SEALED:%s:%s:' "$name" "${3#--with-key=}"; cat ;;
  decrypt)
    data=$(cat)
    prefix="SEALED:$name:"
    case "$data" in "$prefix"*) ;; *) echo "Embedded credential name does not match, refusing." >&2; exit 1 ;; esac
    rest="${data#"$prefix"}"
    printf '%s' "${rest#*:}" ;;
  *) exit 2 ;;
esac
"#,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        Creds::with_program(script)
    }

    #[test]
    fn seal_names() {
        assert_eq!(Seal::parse("tpm2"), Ok(Seal::Tpm2));
        assert_eq!(Seal::parse("host+tpm2"), Ok(Seal::HostTpm2));
        assert_eq!(Seal::parse("host"), Ok(Seal::Host));
        assert_eq!(Seal::parse("none"), Ok(Seal::None));
        assert!(Seal::parse("tpm").is_err());
        assert!(Seal::Tpm2.warning().is_none());
        assert!(Seal::Host.warning().is_some());
    }

    #[test]
    fn round_trip_through_creds() {
        let dir = tempfile::tempdir().unwrap();
        let creds = fake_creds(dir.path());
        let sealed = creds.encrypt(b"{\"a\":1}", Seal::Tpm2).unwrap();
        assert!(sealed.starts_with(b"SEALED:enrolment:tpm2:"));
        assert_eq!(&*creds.decrypt(&sealed).unwrap(), b"{\"a\":1}");
        assert!(creds.encrypt(b"x", Seal::None).is_err());
        // A payload sealed under another name is refused.
        assert!(creds.decrypt(b"SEALED:other:tpm2:x").is_err());
    }

    #[test]
    fn read_prefers_the_credential_directory() {
        let dir = tempfile::tempdir().unwrap();
        let creds = fake_creds(dir.path());
        let paths = Paths::in_dir(&dir.path().join("state"));
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        assert!(read(&paths, None, &creds).unwrap().is_none());

        std::fs::write(&paths.plain, b"plain").unwrap();
        let (raw, p) = read(&paths, None, &creds).unwrap().unwrap();
        assert_eq!((&raw[..], p), (&b"plain"[..], Protection::Plain));

        std::fs::write(&paths.sealed, creds.encrypt(b"sealed", Seal::Tpm2).unwrap()).unwrap();
        let (raw, p) = read(&paths, None, &creds).unwrap().unwrap();
        assert_eq!((&raw[..], p), (&b"sealed"[..], Protection::Sealed));

        let cdir = dir.path().join("creds");
        std::fs::create_dir_all(&cdir).unwrap();
        // An empty credential directory falls through to the files.
        let (raw, _) = read(&paths, Some(&cdir), &creds).unwrap().unwrap();
        assert_eq!(&raw[..], b"sealed");
        std::fs::write(cdir.join(CREDENTIAL_NAME), b"from systemd").unwrap();
        let (raw, p) = read(&paths, Some(&cdir), &creds).unwrap().unwrap();
        assert_eq!((&raw[..], p), (&b"from systemd"[..], Protection::Sealed));

        // A sealed file that doesn't open is an error, never a fallback to
        // the plain file.
        std::fs::write(&paths.sealed, b"garbage").unwrap();
        let err = read(&paths, None, &creds).unwrap_err().to_string();
        assert!(err.contains("LoadCredentialEncrypted=enrolment:"), "{err}");
    }

    #[test]
    fn real_systemd_creds_with_the_host_key() {
        // Only where systemd-creds exists and we may create the host key
        // (root): CI containers and the cloud dev box.
        let creds = Creds::default();
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        if !root
            || Command::new("systemd-creds")
                .arg("--version")
                .output()
                .is_err()
        {
            eprintln!("skipped: needs root and systemd-creds");
            return;
        }
        let sealed = creds.encrypt(b"enrolment bytes", Seal::Host).unwrap();
        assert!(!sealed.windows(9).any(|w| w == b"enrolment"));
        assert_eq!(&*creds.decrypt(&sealed).unwrap(), b"enrolment bytes");
    }
}
