//! "Import keys from host": find the private keys in `~/.ssh` on a host the
//! user can already log in to, show what was found, and import the picked
//! ones into a vault.
//!
//! The remote side is one POSIX sh command ([`SCAN_COMMAND`]) run over
//! `exec`. It only reads: regular files in `~/.ssh` whose first line marks a
//! private key (OpenSSH, PEM/PKCS#8, PuTTY), at most [`MAX_KEYS`] of them,
//! each up to [`MAX_KEY_BYTES`], plus a matching `<name>-cert.pub`. Nothing is
//! written on the host. The private text stays in Rust: callers hand the
//! webview only [`HostKeyCandidate`]s, which carry public data.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use labterm_core::keys;
use labterm_core::store::Store;

use crate::error::{ClientError, Result};
use crate::keychain::{self, ImportForm, KeyCard};

/// Files larger than this are skipped on the host (a private key is a few KiB).
pub const MAX_KEY_BYTES: u64 = 64 * 1024;
/// At most this many keys are sent back from one host.
pub const MAX_KEYS: usize = 32;

const KEY_MARK: &str = "LABTERM-KEY ";
const CERT_MARK: &str = "LABTERM-CERT ";
const END_MARK: &str = "LABTERM-END";

/// Remote side of the scan. One line without single quotes so it survives
/// `sh -c '…'` under any login shell, like the export command. Reads only;
/// file names come from the glob, never from the command line.
macro_rules! scan_script {
    () => {
        concat!(
            "d=\"${HOME:?}/.ssh\"; cd \"$d\" 2>/dev/null || exit 0; n=0; ",
            "for f in * .[!.]*; do ",
            "[ -f \"$f\" ] || continue; ",
            "case \"$f\" in *.pub|known_hosts*|authorized_keys*|config) continue;; esac; ",
            "s=$(wc -c < \"$f\" 2>/dev/null | tr -d \" \") || continue; ",
            "[ -n \"$s\" ] && [ \"$s\" -le 65536 ] || continue; ",
            "h=; IFS= read -r h < \"$f\" 2>/dev/null; ",
            "case \"$h\" in -----BEGIN*\"PRIVATE KEY-----\"*|PuTTY-User-Key-File-*) ;; *) continue;; esac; ",
            "n=$((n+1)); [ \"$n\" -le 32 ] || break; ",
            "echo \"LABTERM-KEY $f\"; cat \"$f\"; echo; echo LABTERM-END; ",
            "if [ -f \"$f-cert.pub\" ]; then echo \"LABTERM-CERT $f\"; cat \"$f-cert.pub\"; echo; echo LABTERM-END; fi; ",
            "done; exit 0",
        )
    };
}

#[cfg(test)]
#[cfg_attr(not(unix), allow(dead_code))]
const SCAN_SCRIPT: &str = scan_script!();

/// Command sent over `exec`: forces POSIX sh regardless of the login shell.
pub const SCAN_COMMAND: &str = concat!("exec sh -c '", scan_script!(), "'");

/// One private key file read from the host. Holds secret material: keep it
/// in Rust and drop it as soon as the import is done.
pub struct RemoteKeyFile {
    /// File name inside `~/.ssh` (`id_ed25519`).
    pub name: String,
    pub private_key: Zeroizing<String>,
    /// Text of `<name>-cert.pub`, when the host has one.
    pub certificate: Option<String>,
}

impl std::fmt::Debug for RemoteKeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteKeyFile")
            .field("name", &self.name)
            .field("private_key", &"<redacted>")
            .field("certificate", &self.certificate.is_some())
            .finish()
    }
}

/// Split the scan output into key files. Unknown lines outside a block are
/// ignored; a block without its end marker is dropped.
pub fn parse_scan(stdout: &[u8]) -> Vec<RemoteKeyFile> {
    let text = String::from_utf8_lossy(stdout);
    let mut files: Vec<RemoteKeyFile> = Vec::new();
    // (is_cert, name, body)
    let mut open: Option<(bool, String, Zeroizing<String>)> = None;
    for line in text.lines() {
        if let Some((is_cert, name, body)) = open.as_mut() {
            if line == END_MARK {
                let body = Zeroizing::new(body.trim().to_string());
                if *is_cert {
                    if let Some(f) = files.iter_mut().rev().find(|f| f.name == *name) {
                        f.certificate = Some(body.to_string());
                    }
                } else if !body.is_empty() && files.len() < MAX_KEYS {
                    files.push(RemoteKeyFile {
                        name: name.clone(),
                        private_key: body,
                        certificate: None,
                    });
                }
                open = None;
            } else {
                body.push_str(line);
                body.push('\n');
            }
        } else if let Some(name) = line.strip_prefix(KEY_MARK) {
            open = Some((false, name.to_string(), Zeroizing::new(String::new())));
        } else if let Some(name) = line.strip_prefix(CERT_MARK) {
            open = Some((true, name.to_string(), Zeroizing::new(String::new())));
        }
    }
    files
}

/// Interpret the scan command's exit status and output.
pub fn scan_outcome(
    exit_code: Option<u32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<Vec<RemoteKeyFile>> {
    match exit_code {
        Some(0) => Ok(parse_scan(stdout)),
        code => {
            let err = String::from_utf8_lossy(stderr);
            let detail = err.trim();
            Err(ClientError::invalid(match (code, detail.is_empty()) {
                (Some(c), false) => format!("reading ~/.ssh failed (exit {c}): {detail}"),
                (Some(c), true) => format!("reading ~/.ssh failed (exit {c})"),
                (None, false) => format!("reading ~/.ssh failed: {detail}"),
                (None, true) => "reading ~/.ssh failed without an exit status".to_string(),
            }))
        }
    }
}

/// What the webview sees of one key found on the host: public data only.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyCandidate {
    /// File name inside `~/.ssh`; also the handle for the import call.
    pub name: String,
    /// Empty when the format hides it until the passphrase is known
    /// (encrypted legacy PEM).
    pub key_type: String,
    pub bits: usize,
    pub fingerprint: String,
    pub comment: String,
    /// Passphrase-protected on the host.
    pub encrypted: bool,
    /// A `<name>-cert.pub` was found next to it and is imported with it.
    pub has_certificate: bool,
    /// Label of a key with the same fingerprint already in the vault.
    pub existing_label: Option<String>,
    /// Why the file cannot be imported (not a key after all, unknown format).
    pub error: Option<String>,
}

/// Describe the scanned files, marking the ones the vault already holds.
pub fn candidates(
    store: &Store,
    vault_id: Uuid,
    files: &[RemoteKeyFile],
) -> Result<Vec<HostKeyCandidate>> {
    let existing = keychain::keys_list(store, Some(vault_id))?;
    Ok(files
        .iter()
        .map(|f| match keys::inspect(&f.private_key) {
            Ok(info) => {
                let existing_label = if info.fingerprint.is_empty() {
                    None
                } else {
                    existing
                        .iter()
                        .find(|k| k.fingerprint == info.fingerprint)
                        .map(|k| k.label.clone())
                };
                HostKeyCandidate {
                    name: f.name.clone(),
                    key_type: info.key_type,
                    bits: info.bits,
                    fingerprint: info.fingerprint,
                    comment: info.comment,
                    encrypted: info.encrypted,
                    has_certificate: f.certificate.is_some(),
                    existing_label,
                    error: None,
                }
            }
            Err(e) => HostKeyCandidate {
                name: f.name.clone(),
                key_type: String::new(),
                bits: 0,
                fingerprint: String::new(),
                comment: String::new(),
                encrypted: false,
                has_certificate: f.certificate.is_some(),
                existing_label: None,
                error: Some(e.to_string()),
            },
        })
        .collect())
}

/// One key the user picked in the scan result.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyPick {
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub remember_passphrase: bool,
}

/// A pick that could not be imported.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyFailure {
    pub name: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyImportResult {
    pub imported: Vec<KeyCard>,
    pub failed: Vec<HostKeyFailure>,
}

/// Import the picked files into `vault_id`, each through the normal key
/// import (format checks, certificate check, vault permissions). One failing
/// key does not stop the others.
pub fn import_picked(
    store: &Store,
    vault_id: Uuid,
    files: &[RemoteKeyFile],
    picks: &[HostKeyPick],
) -> HostKeyImportResult {
    let mut imported = Vec::new();
    let mut failed = Vec::new();
    for pick in picks {
        let Some(file) = files.iter().find(|f| f.name == pick.name) else {
            failed.push(HostKeyFailure {
                name: pick.name.clone(),
                error: "not found in the scan (scan the host again)".into(),
            });
            continue;
        };
        let form = ImportForm {
            vault_id,
            label: pick.label.clone(),
            private_key: file.private_key.to_string(),
            passphrase: pick.passphrase.clone(),
            remember_passphrase: pick.remember_passphrase,
            certificate: file.certificate.clone(),
        };
        let res = keychain::import(store, &form);
        drop(Zeroizing::new(form.private_key));
        match res {
            Ok(card) => imported.push(card),
            Err(e) => failed.push(HostKeyFailure {
                name: pick.name.clone(),
                error: e.to_string(),
            }),
        }
    }
    HostKeyImportResult { imported, failed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::keys::KeyAlgorithm;
    use labterm_core::labterm_crypto::keys::SymmetricKey;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).expect("store")
    }

    fn ed25519(passphrase: Option<&str>) -> (String, String) {
        let m = keys::generate(KeyAlgorithm::Ed25519, "me@host", passphrase).unwrap();
        (m.private_key.to_string(), m.info.fingerprint.clone())
    }

    #[test]
    fn parse_scan_splits_blocks_and_attaches_certificates() {
        let (a, _) = ed25519(None);
        let (b, _) = ed25519(None);
        let out = format!(
            "noise\nLABTERM-KEY id_ed25519\n{a}\nLABTERM-END\nLABTERM-CERT id_ed25519\nssh-ed25519-cert-v01@openssh.com AAAA\n\nLABTERM-END\nLABTERM-KEY work key\n{b}\n\nLABTERM-END\nLABTERM-KEY cut\n-----BEGIN"
        );
        let files = parse_scan(out.as_bytes());
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].name, "id_ed25519");
        assert_eq!(files[0].private_key.trim(), a.trim());
        assert_eq!(
            files[0].certificate.as_deref(),
            Some("ssh-ed25519-cert-v01@openssh.com AAAA")
        );
        assert_eq!(files[1].name, "work key");
        assert!(files[1].certificate.is_none());
        assert!(!format!("{:?}", files[1]).contains("PRIVATE"));
    }

    #[test]
    fn scan_outcome_reports_failures() {
        assert!(scan_outcome(Some(0), b"", b"").unwrap().is_empty());
        let e = scan_outcome(Some(2), b"", b"sh: tr: not found\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("exit 2") && e.contains("tr"), "{e}");
        assert!(scan_outcome(None, b"", b"").is_err());
    }

    #[test]
    fn candidates_mark_existing_and_encrypted_keys() {
        let store = store();
        let vault = store.local_vault().unwrap().id;
        let (plain, fp) = ed25519(None);
        let (locked, _) = ed25519(Some("secret"));
        keychain::import(
            &store,
            &ImportForm {
                vault_id: vault,
                label: "already here".into(),
                private_key: plain.clone(),
                passphrase: None,
                remember_passphrase: false,
                certificate: None,
            },
        )
        .unwrap();
        let files = vec![
            RemoteKeyFile {
                name: "id_ed25519".into(),
                private_key: Zeroizing::new(plain),
                certificate: None,
            },
            RemoteKeyFile {
                name: "id_locked".into(),
                private_key: Zeroizing::new(locked),
                certificate: None,
            },
            RemoteKeyFile {
                name: "junk".into(),
                private_key: Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY-----\nnope\n".into()),
                certificate: None,
            },
        ];
        let c = candidates(&store, vault, &files).unwrap();
        assert_eq!(c[0].fingerprint, fp);
        assert_eq!(c[0].existing_label.as_deref(), Some("already here"));
        assert!(!c[0].encrypted);
        assert!(c[1].encrypted && c[1].existing_label.is_none());
        assert!(c[2].error.is_some());
    }

    #[test]
    fn import_picked_imports_each_and_reports_failures() {
        let store = store();
        let vault = store.local_vault().unwrap().id;
        let (plain, _) = ed25519(None);
        let (locked, _) = ed25519(Some("secret"));
        let files = vec![
            RemoteKeyFile {
                name: "a".into(),
                private_key: Zeroizing::new(plain),
                certificate: None,
            },
            RemoteKeyFile {
                name: "b".into(),
                private_key: Zeroizing::new(locked),
                certificate: None,
            },
        ];
        let pick = |name: &str, pass: Option<&str>| HostKeyPick {
            name: name.into(),
            label: format!("{name} from host"),
            passphrase: pass.map(str::to_string),
            remember_passphrase: false,
        };
        let r = import_picked(
            &store,
            vault,
            &files,
            &[
                pick("a", None),
                pick("b", Some("wrong")),
                pick("missing", None),
            ],
        );
        assert_eq!(r.imported.len(), 1);
        assert_eq!(r.imported[0].label, "a from host");
        assert_eq!(r.failed.len(), 2);
        let r = import_picked(&store, vault, &files, &[pick("b", Some("secret"))]);
        assert_eq!(r.imported.len(), 1);
        assert!(r.imported[0].encrypted);
    }

    #[cfg(unix)]
    #[test]
    fn scan_script_reads_only_private_keys_in_dot_ssh() {
        use std::process::{Command, Stdio};

        let (key, _) = ed25519(None);
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        std::fs::create_dir(&ssh).unwrap();
        std::fs::write(ssh.join("id_ed25519"), &key).unwrap();
        std::fs::write(ssh.join("id_ed25519.pub"), "ssh-ed25519 AAAA me@host\n").unwrap();
        std::fs::write(
            ssh.join("id_ed25519-cert.pub"),
            "ssh-ed25519-cert-v01@openssh.com AAAA me@host\n",
        )
        .unwrap();
        std::fs::write(ssh.join(".hidden_key"), &key).unwrap();
        std::fs::write(ssh.join("authorized_keys"), "ssh-ed25519 AAAA x\n").unwrap();
        std::fs::write(ssh.join("config"), "Host *\n").unwrap();
        std::fs::write(ssh.join("notes.txt"), "PRIVATE KEY----- in a note\n").unwrap();
        std::fs::write(ssh.join("huge"), format!("{key}{}", "x".repeat(70_000))).unwrap();

        let out = Command::new("sh")
            .arg("-c")
            .arg(SCAN_COMMAND)
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let files = scan_outcome(
            out.status.code().map(|c| c as u32),
            &out.stdout,
            &out.stderr,
        )
        .unwrap();
        let mut names: Vec<_> = files.iter().map(|f| f.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, [".hidden_key", "id_ed25519"]);
        let main = files.iter().find(|f| f.name == "id_ed25519").unwrap();
        assert_eq!(main.private_key.trim(), key.trim());
        assert!(
            main.certificate
                .as_deref()
                .unwrap()
                .starts_with("ssh-ed25519-cert")
        );

        // No ~/.ssh at all: empty result, not an error.
        let empty = tempfile::tempdir().unwrap();
        let out = Command::new("sh")
            .arg("-c")
            .arg(SCAN_SCRIPT)
            .env_clear()
            .env("HOME", empty.path())
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(parse_scan(&out.stdout).is_empty());
    }
}
