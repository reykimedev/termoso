//! Multiplayer (live terminal sharing) secrets and frame encryption.
//!
//! The invitation link carries a random 32-byte *secret*. Both ends derive:
//!
//! * a **join token** the viewer shows the relay (the server stores its hash),
//! * a **stream key** that encrypts every terminal frame end-to-end.
//!
//! Frames are AEAD envelopes whose AAD binds the session id and the
//! direction, so a relayed viewer frame can never be replayed as host output
//! and frames cannot be moved between sessions.
//!
//! Two link versions exist:
//!
//! * **v1** (link fragment = base64 secret): HKDF-SHA256 derivations and
//!   XChaCha20-Poly1305 frames ([`crate::aead`]).
//! * **v2** (link fragment = `2.` + base64 secret, CNSA 2.0, docs/CNSA2.md):
//!   HKDF-SHA-384 derivations and AES-256-GCM frames ([`crate::suite2`]).
//!   New sessions use v2; a v2 key never opens a v1 frame or the reverse.
//!
//! Plaintext layout: one tag byte ([`FrameKind`]) followed by the payload.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;
use crate::aead::{self, Aad};
use crate::kdf::{self, Label};
use crate::keys::SymmetricKey;
use crate::suite2;

/// Secret length in bytes.
pub const SECRET_LEN: usize = 32;

/// Which way an encrypted frame travels; part of the AAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Host → viewers.
    FromHost,
    /// Viewer → host.
    FromViewer,
}

impl Direction {
    fn label(self) -> &'static str {
        match self {
            Direction::FromHost => "host",
            Direction::FromViewer => "viewer",
        }
    }
}

/// What a decrypted frame carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// Terminal output bytes (host → viewers).
    Output,
    /// Keyboard input bytes (viewer → host).
    Input,
    /// JSON metadata: title, size (host → viewers).
    Meta,
    /// "This participant is typing": the viewer's user id (viewer → host).
    Typing,
    /// Controller's grid size: user id + cols + rows (viewer → host).
    Resize,
}

impl FrameKind {
    fn tag(self) -> u8 {
        match self {
            FrameKind::Output => 0,
            FrameKind::Input => 1,
            FrameKind::Meta => 2,
            FrameKind::Typing => 3,
            FrameKind::Resize => 4,
        }
    }

    fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            0 => FrameKind::Output,
            1 => FrameKind::Input,
            2 => FrameKind::Meta,
            3 => FrameKind::Typing,
            4 => FrameKind::Resize,
            _ => return None,
        })
    }
}

/// Link fragment prefix of a v2 secret.
const V2_PREFIX: &str = "2.";

/// The link secret and everything derived from it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LiveSecret {
    bytes: [u8; SECRET_LEN],
    /// 1 or 2, see the module docs.
    version: u8,
}

/// The key that encrypts a session's frames, with its link version.
#[derive(Clone)]
pub struct StreamKey {
    key: SymmetricKey,
    version: u8,
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StreamKey(v{})", self.version)
    }
}

impl std::fmt::Debug for LiveSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveSecret(…)")
    }
}

impl LiveSecret {
    /// Fresh random v2 secret.
    pub fn generate() -> Self {
        let mut bytes = [0u8; SECRET_LEN];
        crate::random_bytes(&mut bytes);
        Self { bytes, version: 2 }
    }

    /// Fresh random v1 secret, for tests of older links.
    pub fn generate_v1() -> Self {
        let mut s = Self::generate();
        s.version = 1;
        s
    }

    /// The link version, 1 or 2.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Parse the link fragment: `2.` + URL-safe base64 (v2), or the bare
    /// base64 of a v1 link.
    pub fn from_b64(s: &str) -> Result<Self, CryptoError> {
        let s = s.trim();
        let (version, b64) = match s.strip_prefix(V2_PREFIX) {
            Some(rest) => (2, rest),
            None => (1, s),
        };
        let v = zeroize::Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| CryptoError::Base64)?,
        );
        let bytes: [u8; SECRET_LEN] = v[..].try_into().map_err(|_| CryptoError::Envelope)?;
        Ok(Self { bytes, version })
    }

    /// The link fragment, see [`Self::from_b64`].
    pub fn to_b64(&self) -> String {
        let b64 = URL_SAFE_NO_PAD.encode(self.bytes);
        match self.version {
            1 => b64,
            _ => format!("{V2_PREFIX}{b64}"),
        }
    }

    /// Token the viewer presents to the relay (URL-safe base64).
    pub fn join_token(&self) -> Result<String, CryptoError> {
        match self.version {
            1 => {
                Ok(URL_SAFE_NO_PAD
                    .encode(kdf::derive_key(&self.bytes, Label::LiveJoin)?.as_bytes()))
            }
            _ => {
                let mut out = zeroize::Zeroizing::new([0u8; 32]);
                suite2::hkdf(&self.bytes, &[], b"labterm/v2/live-join", &mut out[..])?;
                Ok(URL_SAFE_NO_PAD.encode(&out[..]))
            }
        }
    }

    /// Key encrypting terminal frames; never leaves the clients.
    pub fn stream_key(&self, session_id: &str) -> Result<StreamKey, CryptoError> {
        let key = match self.version {
            1 => {
                kdf::derive_key_with_context(&self.bytes, Label::LiveStream, session_id.as_bytes())?
            }
            _ => {
                let mut info = b"labterm/v2/live-stream\0".to_vec();
                info.extend_from_slice(session_id.as_bytes());
                let mut out = zeroize::Zeroizing::new([0u8; 32]);
                suite2::hkdf(&self.bytes, &[], &info, &mut out[..])?;
                SymmetricKey::from_bytes(*out)
            }
        };
        Ok(StreamKey {
            key,
            version: self.version,
        })
    }
}

fn aad(session_id: &str, dir: Direction) -> Aad {
    Aad::label(&["live", session_id, dir.label()])
}

/// Encrypt one frame.
pub fn seal_frame(
    key: &StreamKey,
    session_id: &str,
    dir: Direction,
    kind: FrameKind,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut pt = Vec::with_capacity(1 + payload.len());
    pt.push(kind.tag());
    pt.extend_from_slice(payload);
    let aad = aad(session_id, dir);
    let out = match key.version {
        // Version 1 links talk to peers that only read v1 frames.
        1 => aead::encrypt_v1(&key.key, &aad, &pt),
        _ => suite2::encrypt(&key.key, &aad, &pt),
    };
    pt.zeroize();
    out
}

/// Decrypt one frame produced by [`seal_frame`] for the same direction.
pub fn open_frame(
    key: &StreamKey,
    session_id: &str,
    dir: Direction,
    envelope: &[u8],
) -> Result<(FrameKind, Vec<u8>), CryptoError> {
    let aad = aad(session_id, dir);
    // Each version opens only its own envelopes: no downgrade within a session.
    let mut pt = match key.version {
        1 => aead::decrypt(&key.key, &aad, envelope)?,
        _ => suite2::decrypt(&key.key, &aad, envelope)?,
    };
    if pt.is_empty() {
        return Err(CryptoError::Envelope);
    }
    let kind = FrameKind::from_tag(pt[0]).ok_or(CryptoError::Envelope)?;
    pt.remove(0);
    Ok((kind, pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_direction_binding() {
        for s in [LiveSecret::generate(), LiveSecret::generate_v1()] {
            roundtrip(s);
        }
    }

    #[test]
    fn link_versions_parse_and_never_cross() {
        let v2 = LiveSecret::generate();
        assert!(v2.to_b64().starts_with("2."));
        assert_eq!(LiveSecret::from_b64(&v2.to_b64()).unwrap().version(), 2);
        let v1 = LiveSecret::from_b64(v2.to_b64().trim_start_matches("2.")).unwrap();
        assert_eq!(v1.version(), 1);
        // Same bytes, different versions: different tokens and keys.
        assert_ne!(v1.join_token().unwrap(), v2.join_token().unwrap());
        let k1 = v1.stream_key("sid").unwrap();
        let k2 = v2.stream_key("sid").unwrap();
        let f2 = seal_frame(&k2, "sid", Direction::FromHost, FrameKind::Output, b"x").unwrap();
        assert_eq!(f2[0], suite2::ENVELOPE_V2);
        assert!(open_frame(&k1, "sid", Direction::FromHost, &f2).is_err());
        let f1 = seal_frame(&k1, "sid", Direction::FromHost, FrameKind::Output, b"x").unwrap();
        assert_eq!(f1[0], aead::ENVELOPE_V1);
        assert!(open_frame(&k2, "sid", Direction::FromHost, &f1).is_err());
        assert!(LiveSecret::from_b64("2.short").is_err());
    }

    fn roundtrip(s: LiveSecret) {
        let s2 = LiveSecret::from_b64(&s.to_b64()).unwrap();
        assert_eq!(s.join_token().unwrap(), s2.join_token().unwrap());
        let k = s.stream_key("sid").unwrap();
        let env = seal_frame(&k, "sid", Direction::FromHost, FrameKind::Output, b"ls\r\n").unwrap();
        let (kind, pt) = open_frame(&k, "sid", Direction::FromHost, &env).unwrap();
        assert_eq!(kind, FrameKind::Output);
        assert_eq!(pt, b"ls\r\n");
        assert!(open_frame(&k, "sid", Direction::FromViewer, &env).is_err());
        assert!(open_frame(&k, "other", Direction::FromHost, &env).is_err());
        let other = s.stream_key("other").unwrap();
        assert_ne!(k.key.as_bytes(), other.key.as_bytes());
    }
}
