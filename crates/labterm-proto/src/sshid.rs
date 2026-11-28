//! SSH ID: passkeys for SSH.
//!
//! Every signed-in device generates its own set of SSH keys; the private
//! halves never leave the device. Only public keys reach the server, where
//! they are listed under a public handle so a host can be provisioned with
//! one command:
//!
//! ```text
//! curl -fs https://<server>/sshid/<handle> >> ~/.ssh/authorized_keys
//! ```
//!
//! Device keys are published while the device has a live session and vanish
//! when it logs out or is revoked. FIDO2 keys are bound to the hardware token
//! instead and stay until removed.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema;

/// Handle rules: 3–32 chars, lowercase letters, digits, `-` and `_`, must
/// start with a letter or digit.
pub const HANDLE_MIN: usize = 3;
/// See [`HANDLE_MIN`].
pub const HANDLE_MAX: usize = 32;

/// Validate and normalise a handle (lowercased). `None` when it is not
/// acceptable.
pub fn normalize_handle(input: &str) -> Option<String> {
    let h = input.trim().trim_start_matches('@').to_ascii_lowercase();
    let n = h.chars().count();
    if !(HANDLE_MIN..=HANDLE_MAX).contains(&n) {
        return None;
    }
    let mut chars = h.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    if !h
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return None;
    }
    Some(h)
}

/// A handle to offer on the setup screen, derived from the account: the
/// display name first (people chose it to be shown), else the email's local
/// part. Only a suggestion; the user can still edit it and the server still
/// decides whether it is free. `None` when neither gives a valid handle.
pub fn suggest_handle(display_name: Option<&str>, email: &str) -> Option<String> {
    let local = email.split('@').next().unwrap_or_default();
    display_name
        .and_then(slugify_handle)
        .or_else(|| slugify_handle(local))
}

/// Turn free text into a handle: lowercase ASCII, common accents folded,
/// runs of anything else collapsed into one `-`, cut to [`HANDLE_MAX`].
fn slugify_handle(input: &str) -> Option<String> {
    let mut out = String::new();
    let mut sep = false;
    for c in input.chars().flat_map(char::to_lowercase) {
        let folded: &str = match c {
            'a'..='z' | '0'..='9' | '_' => {
                if sep && !out.is_empty() {
                    out.push('-');
                }
                sep = false;
                out.push(c);
                continue;
            }
            'ä' | 'æ' => "ae",
            'ö' | 'ø' | 'œ' => "oe",
            'ü' => "ue",
            'ß' => "ss",
            'à' | 'á' | 'â' | 'ã' | 'å' | 'ā' => "a",
            'ç' | 'č' | 'ć' => "c",
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ę' => "e",
            'ì' | 'í' | 'î' | 'ï' => "i",
            'ñ' | 'ń' => "n",
            'ò' | 'ó' | 'ô' | 'õ' => "o",
            'ù' | 'ú' | 'û' => "u",
            'ý' | 'ÿ' => "y",
            'š' | 'ś' => "s",
            'ž' | 'ź' | 'ż' => "z",
            'ł' => "l",
            _ => {
                sep = true;
                continue;
            }
        };
        if sep && !out.is_empty() {
            out.push('-');
        }
        sep = false;
        out.push_str(folded);
    }
    let cut: String = out.chars().take(HANDLE_MAX).collect();
    let trimmed = cut.trim_matches(|c| c == '-' || c == '_');
    normalize_handle(trimmed)
}

schema! {
    /// Passkey types an SSH ID can hold.
    #[derive(Copy, PartialEq, Eq, Hash)]
    #[serde(rename_all = "snake_case")]
    pub enum SshIdKeyType {
        /// `ssh-ed25519` — the default (OpenSSH 6.5+).
        Ed25519,
        /// `ecdsa-sha2-nistp256` (OpenSSH 5.7+).
        Ecdsa,
        /// `ssh-rsa` for legacy devices.
        Rsa,
        /// `sk-ecdsa-sha2-nistp256@openssh.com` — FIDO2 hardware (OpenSSH 8.4+).
        EcdsaSk,
        /// `sk-ssh-ed25519@openssh.com` — FIDO2 hardware (OpenSSH 8.4+).
        Ed25519Sk,
    }
}

impl SshIdKeyType {
    /// Every type, default first.
    pub const ALL: [SshIdKeyType; 5] = [
        SshIdKeyType::Ed25519,
        SshIdKeyType::Ecdsa,
        SshIdKeyType::Rsa,
        SshIdKeyType::EcdsaSk,
        SshIdKeyType::Ed25519Sk,
    ];

    /// Types generated on every device (software passkeys).
    pub const DEVICE: [SshIdKeyType; 3] = [
        SshIdKeyType::Ed25519,
        SshIdKeyType::Ecdsa,
        SshIdKeyType::Rsa,
    ];

    /// Name used in the public URL (`/sshid/{handle}/{type}`), matching the
    /// labels shown in the UI.
    pub fn url_name(self) -> &'static str {
        match self {
            SshIdKeyType::Ed25519 => "ED25519",
            SshIdKeyType::Ecdsa => "ECDSA",
            SshIdKeyType::Rsa => "RSA",
            SshIdKeyType::EcdsaSk => "ECDSA-SK",
            SshIdKeyType::Ed25519Sk => "ED25519-SK",
        }
    }

    /// Parse the URL segment (case-insensitive; also accepts the wire names).
    pub fn from_url_name(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_uppercase().replace('_', "-");
        Self::ALL
            .into_iter()
            .find(|t| t.url_name() == s || t.wire_name().to_ascii_uppercase() == s)
    }

    /// The `authorized_keys` algorithm name.
    pub fn wire_name(self) -> &'static str {
        match self {
            SshIdKeyType::Ed25519 => "ssh-ed25519",
            SshIdKeyType::Ecdsa => "ecdsa-sha2-nistp256",
            SshIdKeyType::Rsa => "ssh-rsa",
            SshIdKeyType::EcdsaSk => "sk-ecdsa-sha2-nistp256@openssh.com",
            SshIdKeyType::Ed25519Sk => "sk-ssh-ed25519@openssh.com",
        }
    }

    /// Hardware-backed (needs a FIDO2 token to sign).
    pub fn is_hardware(self) -> bool {
        matches!(self, SshIdKeyType::EcdsaSk | SshIdKeyType::Ed25519Sk)
    }

    /// Type of an `authorized_keys` line by its algorithm token.
    pub fn from_wire_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.wire_name() == s.trim())
    }
}

schema! {
    /// `POST /account/sshid`
    pub struct CreateSshIdRequest {
        /// Desired handle (see [`normalize_handle`]).
        pub handle: String,
    }
}

schema! {
    /// A public key published under the handle.
    pub struct SshIdKey {
        /// Id (for removal).
        pub id: Uuid,
        /// Passkey type.
        pub key_type: SshIdKeyType,
        /// `<algorithm> <base64>` — no comment.
        pub public_key: String,
        /// Device that holds the private key; `None` for FIDO2 keys, which
        /// work from any signed-in device that has the token plugged in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device_id: Option<Uuid>,
        /// Device name (device keys) or the label given to a FIDO2 key.
        pub label: String,
        /// This key belongs to the calling device.
        #[serde(default)]
        pub current_device: bool,
        /// Created / last rotated.
        #[serde(with = "crate::timestamp::serde")]
        pub updated_at: OffsetDateTime,
    }
}

schema! {
    /// `GET /account/sshid`
    pub struct SshIdProfile {
        /// Handle.
        pub handle: String,
        /// Public URL of the default key list (`…/sshid/{handle}`).
        pub url: String,
        /// Created.
        #[serde(with = "crate::timestamp::serde")]
        pub created_at: OffsetDateTime,
        /// Published keys, newest first.
        pub keys: Vec<SshIdKey>,
    }
}

schema! {
    /// One key of the calling device, `PUT /account/sshid/keys/device`.
    pub struct DeviceKeyUpload {
        /// Type.
        pub key_type: SshIdKeyType,
        /// `<algorithm> <base64>`.
        pub public_key: String,
    }
}

schema! {
    /// `PUT /account/sshid/keys/device` — replaces the calling device's keys.
    pub struct PutDeviceKeysRequest {
        /// The full set; types not listed are removed.
        pub keys: Vec<DeviceKeyUpload>,
    }
}

schema! {
    /// `POST /account/sshid/keys` — publish a public key the account already
    /// owns (generated elsewhere). Bound to the account, not to a device: it
    /// stays listed until removed. The type is taken from the algorithm token.
    pub struct AddPublicKeyRequest {
        /// Label shown in the key list.
        pub label: String,
        /// `<algorithm> <base64> [comment]`.
        pub public_key: String,
    }
}

schema! {
    /// `POST /account/sshid/keys/fido2` — publish a hardware key.
    pub struct AddFido2KeyRequest {
        /// Label shown in the key list.
        pub label: String,
        /// Must be a hardware type.
        pub key_type: SshIdKeyType,
        /// `<algorithm> <base64>`.
        pub public_key: String,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles() {
        assert_eq!(normalize_handle(" @Alice_1 ").as_deref(), Some("alice_1"));
        assert_eq!(normalize_handle("ab"), None);
        assert_eq!(normalize_handle("-abc"), None);
        assert_eq!(normalize_handle("a.b.c"), None);
        assert_eq!(normalize_handle(&"x".repeat(33)), None);
    }

    #[test]
    fn suggested_handles() {
        let s = |n: Option<&str>, e: &str| suggest_handle(n, e);
        assert_eq!(s(Some("Mike"), "m@example.com").as_deref(), Some("mike"));
        assert_eq!(
            s(Some("  Jürg Müller-Huber "), "x@example.com").as_deref(),
            Some("juerg-mueller-huber")
        );
        assert_eq!(
            s(Some("Zoë O'Brien"), "x@example.com").as_deref(),
            Some("zoe-o-brien")
        );
        // Too short or nothing usable: fall back to the email's local part.
        assert_eq!(
            s(Some("Al"), "al.smith@example.com").as_deref(),
            Some("al-smith")
        );
        assert_eq!(
            s(Some("李雷"), "li.lei+ssh@example.com").as_deref(),
            Some("li-lei-ssh")
        );
        assert_eq!(s(None, "_ops_@example.com").as_deref(), Some("ops"));
        assert_eq!(s(None, "ab@example.com"), None);
        let long = s(Some(&"a ".repeat(40)), "x@example.com").unwrap();
        assert!(long.len() <= HANDLE_MAX && !long.ends_with('-'));
        assert_eq!(normalize_handle(&long).as_deref(), Some(long.as_str()));
    }

    #[test]
    fn url_names_round_trip() {
        for t in SshIdKeyType::ALL {
            assert_eq!(SshIdKeyType::from_url_name(t.url_name()), Some(t));
            assert_eq!(SshIdKeyType::from_url_name(t.wire_name()), Some(t));
        }
        assert_eq!(
            SshIdKeyType::from_url_name("ecdsa_sk"),
            Some(SshIdKeyType::EcdsaSk)
        );
        assert_eq!(SshIdKeyType::from_url_name("dsa"), None);
    }
}
