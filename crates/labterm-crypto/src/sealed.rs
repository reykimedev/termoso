//! libsodium-compatible sealed boxes (X25519 + XSalsa20-Poly1305) used to hand
//! a vault key to a member: the vault key is sealed to the member's account
//! public key and can only be opened with the member's private key.

use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SalsaBox};

use crate::CryptoError;
use crate::encoding::{b64, unb64};
use crate::keys::{KeyPair, SymmetricKey};

/// Seal `plaintext` to `recipient`. Returns base64.
pub fn seal_b64(recipient: &PublicKey, plaintext: &[u8]) -> Result<String, CryptoError> {
    let ct = recipient
        .seal(&mut OsRng, plaintext)
        .map_err(|_| CryptoError::Encrypt)?;
    Ok(b64(&ct))
}

/// Open a base64 sealed box with our key pair.
pub fn open_b64(recipient: &KeyPair, sealed: &str) -> Result<Vec<u8>, CryptoError> {
    let ct = unb64(sealed)?;
    recipient
        .secret()
        .unseal(&ct)
        .map_err(|_| CryptoError::Decrypt)
}

/// Seal a vault key to a member.
pub fn seal_vault_key(
    recipient: &PublicKey,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    seal_b64(recipient, vault_key.as_bytes())
}

/// Open a sealed vault key in either format (see [`open_vault_key_checked`]).
pub fn open_vault_key(recipient: &KeyPair, sealed: &str) -> Result<SymmetricKey, CryptoError> {
    open_vault_key_checked(recipient, sealed).map(|(k, _)| k)
}

/// How a vault key was sealed to us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedKeyOrigin {
    /// Anonymous sealed box: anyone who knows our public key could have
    /// produced it, including the server.
    Anonymous,
    /// Authenticated box from our own key pair to itself: only a holder of
    /// our account private key could have produced it.
    SelfAuthenticated,
}

const SELF_TAG: u8 = 0x01;
const NONCE_LEN: usize = 24;
const SELF_SEALED_LEN: usize = 1 + NONCE_LEN + 32 + 16;
const ANON_SEALED_LEN: usize = 32 + 32 + 16;

/// Seal a vault key to ourselves so that other devices of the same account
/// can verify it was produced by a holder of the account private key: a
/// `crypto_box` from our key pair to our own public key, encoded as
/// `0x01 ‖ nonce ‖ ciphertext` in base64. Used for the personal vault, whose
/// key must never be replaced by anything the server made up.
pub fn seal_vault_key_self(me: &KeyPair, vault_key: &SymmetricKey) -> Result<String, CryptoError> {
    use crypto_box::aead::{Aead, AeadCore};
    let sbox = SalsaBox::new(me.public(), me.secret());
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = sbox
        .encrypt(&nonce, vault_key.as_bytes().as_slice())
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(SELF_SEALED_LEN);
    out.push(SELF_TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

/// Open a sealed vault key and report which format it used. The two formats
/// have distinct lengths (80 bytes anonymous, 73 bytes self-authenticated),
/// so a caller can require [`SealedKeyOrigin::SelfAuthenticated`] where the
/// server must not be able to substitute a key.
pub fn open_vault_key_checked(
    recipient: &KeyPair,
    sealed: &str,
) -> Result<(SymmetricKey, SealedKeyOrigin), CryptoError> {
    use crypto_box::aead::Aead;
    let bytes = unb64(sealed)?;
    match bytes.len() {
        ANON_SEALED_LEN => {
            let key = recipient
                .secret()
                .unseal(&bytes)
                .map_err(|_| CryptoError::Decrypt)?;
            Ok((SymmetricKey::from_slice(&key)?, SealedKeyOrigin::Anonymous))
        }
        SELF_SEALED_LEN if bytes[0] == SELF_TAG => {
            let (nonce, ct) = bytes[1..].split_at(NONCE_LEN);
            let sbox = SalsaBox::new(recipient.public(), recipient.secret());
            let key = sbox
                .decrypt(nonce.into(), ct)
                .map_err(|_| CryptoError::Decrypt)?;
            Ok((
                SymmetricKey::from_slice(&key)?,
                SealedKeyOrigin::SelfAuthenticated,
            ))
        }
        _ => Err(CryptoError::Envelope),
    }
}

// ---------------------------------------------------------------------------
// Suite 2 (CNSA 2.0) vault keys
// ---------------------------------------------------------------------------

/// The envelope a sealed vault key came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedKeyFormat {
    /// Suite 1 anonymous sealed box (X25519).
    V1Anonymous,
    /// Suite 1 box from our key pair to itself.
    V1SelfAuthenticated,
    /// Suite 2 ML-KEM-1024 sealed key bound to the vault id. Anonymous like
    /// [`Self::V1Anonymous`]: anyone with our public key could make one.
    V2Sealed,
    /// Suite 2 key wrapped under a key derived from our account seed and
    /// bound to the vault id: only a holder of the seed could make it.
    V2SelfAuthenticated,
}

impl SealedKeyFormat {
    /// Who could have produced the envelope.
    pub fn origin(self) -> SealedKeyOrigin {
        match self {
            Self::V1Anonymous | Self::V2Sealed => SealedKeyOrigin::Anonymous,
            Self::V1SelfAuthenticated | Self::V2SelfAuthenticated => {
                SealedKeyOrigin::SelfAuthenticated
            }
        }
    }

    /// Whether the envelope is suite 2.
    pub fn is_suite2(self) -> bool {
        matches!(self, Self::V2Sealed | Self::V2SelfAuthenticated)
    }
}

const SELF_V2_LEN: usize = 1 + crate::suite2::SALT_LEN + 32 + crate::suite2::TAG_LEN;

fn vault_key_context(vault_id: &str) -> Vec<u8> {
    let mut c = b"labterm/v2/vault-key\0".to_vec();
    c.extend_from_slice(vault_id.as_bytes());
    c
}

fn self_v2_aad(vault_id: &str) -> crate::aead::Aad {
    crate::aead::Aad::label(&["labterm-vault-key-self", vault_id])
}

/// Seal a vault key to a member's ML-KEM-1024 key, bound to `vault_id` so
/// the server cannot move it to another vault. Returns base64 (1617 bytes).
pub fn seal_vault_key_v2(
    recipient: &crate::suite2::KemPublicKey,
    vault_id: &str,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    Ok(b64(&crate::suite2::seal_key(
        recipient,
        vault_key,
        &vault_key_context(vault_id),
    )?))
}

/// Seal a vault key to ourselves, suite 2: AES-256-GCM under a key derived
/// from the account seed, bound to `vault_id`. Fails without a seed.
pub fn seal_vault_key_self_v2(
    me: &crate::suite2::AccountSecret,
    vault_id: &str,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
    let env = crate::suite2::encrypt(
        &seed.self_seal_key()?,
        &self_v2_aad(vault_id),
        vault_key.as_bytes(),
    )?;
    Ok(b64(&env))
}

/// Open a vault key sealed to us in any format, suite 1 or 2, and report
/// which. Suite 2 envelopes must name `vault_id`; suite 2 formats need the
/// account seed. The four formats have distinct lengths (73, 80, 81, 1617).
pub fn open_vault_key_for(
    me: &crate::suite2::AccountSecret,
    vault_id: &str,
    sealed: &str,
) -> Result<(SymmetricKey, SealedKeyFormat), CryptoError> {
    let bytes = unb64(sealed)?;
    match bytes.len() {
        crate::suite2::SEALED_KEY_LEN => {
            let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
            let key = crate::suite2::open_key(&seed.kem()?, &bytes, &vault_key_context(vault_id))?;
            Ok((key, SealedKeyFormat::V2Sealed))
        }
        SELF_V2_LEN => {
            let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
            let mut key =
                crate::suite2::decrypt(&seed.self_seal_key()?, &self_v2_aad(vault_id), &bytes)?;
            let out = SymmetricKey::from_slice(&key);
            zeroize::Zeroize::zeroize(&mut key);
            Ok((out?, SealedKeyFormat::V2SelfAuthenticated))
        }
        _ => {
            let (key, origin) = open_vault_key_checked(&me.key_pair, sealed)?;
            let format = match origin {
                SealedKeyOrigin::Anonymous => SealedKeyFormat::V1Anonymous,
                SealedKeyOrigin::SelfAuthenticated => SealedKeyFormat::V1SelfAuthenticated,
            };
            Ok((key, format))
        }
    }
}

/// A member's public keys as the server lists them.
#[derive(Debug, Clone, Copy)]
pub struct MemberKeys<'a> {
    /// X25519 account key (base64).
    pub public_key: &'a str,
    /// ML-KEM-1024 account key (base64), once the account has suite 2 keys.
    pub kem_public_key: Option<&'a str>,
}

/// The suite a vault key for `members` should use: 2 when every member has
/// a suite 2 key, else 1 (the vault moves to suite 2 at a later rotation).
pub fn suite_for<'a>(members: impl IntoIterator<Item = MemberKeys<'a>>) -> u8 {
    if members.into_iter().all(|m| m.kem_public_key.is_some()) {
        2
    } else {
        1
    }
}

/// Seal `vault_key` to `member` in `suite`: suite 1 is the X25519 sealed
/// box, suite 2 the ML-KEM-1024 sealed key bound to `vault_id`. Suite 2
/// fails with [`CryptoError::Key`] for a member without a suite 2 key.
pub fn seal_vault_key_to(
    member: MemberKeys<'_>,
    vault_id: &str,
    suite: u8,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    if suite >= 2 {
        let kem = member.kem_public_key.ok_or(CryptoError::Key)?;
        let kem = crate::suite2::KemPublicKey::from_bytes(&unb64(kem)?)?;
        seal_vault_key_v2(&kem, vault_id, vault_key)
    } else {
        let pk = crate::keys::public_key_from_b64(member.public_key)?;
        seal_vault_key(&pk, vault_key)
    }
}

/// Seal `vault_key` to ourselves (personal vault): suite 2 when the account
/// has its seed, else the suite 1 self-authenticated box.
pub fn seal_vault_key_self_any(
    me: &crate::suite2::AccountSecret,
    vault_id: &str,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    if me.seed.is_some() {
        seal_vault_key_self_v2(me, vault_id, vault_key)
    } else {
        seal_vault_key_self(&me.key_pair, vault_key)
    }
}

/// Authenticated (non-anonymous) box between two parties — used later for
/// multiplayer / device-to-device messages. Returns `nonce ‖ ciphertext` base64.
pub fn box_b64(
    sender: &KeyPair,
    recipient: &PublicKey,
    plaintext: &[u8],
) -> Result<String, CryptoError> {
    use crypto_box::aead::{Aead, AeadCore};
    let sbox = SalsaBox::new(recipient, sender.secret());
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = sbox
        .encrypt(&nonce, plaintext)
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

/// Open a message produced by [`box_b64`].
pub fn unbox_b64(
    recipient: &KeyPair,
    sender: &PublicKey,
    data: &str,
) -> Result<Vec<u8>, CryptoError> {
    use crypto_box::aead::Aead;
    let bytes = unb64(data)?;
    if bytes.len() < 24 {
        return Err(CryptoError::Envelope);
    }
    let (nonce, ct) = bytes.split_at(24);
    let sbox = SalsaBox::new(sender, recipient.secret());
    sbox.decrypt(nonce.into(), ct)
        .map_err(|_| CryptoError::Decrypt)
}

/// Open a suite 2 vault key sealed to a headless device's own ML-KEM-1024
/// key (`labterm keyd`), bound to `vault_id` like [`seal_vault_key_v2`].
/// Only the 1617-byte sealed format is accepted: a device never takes a
/// suite 1 or self-sealed key.
pub fn open_vault_key_v2_with(
    kem: &crate::suite2::KemKeyPair,
    vault_id: &str,
    sealed: &str,
) -> Result<SymmetricKey, CryptoError> {
    let bytes = unb64(sealed)?;
    if bytes.len() != crate::suite2::SEALED_KEY_LEN {
        return Err(CryptoError::Key);
    }
    crate::suite2::open_key(kem, &bytes, &vault_key_context(vault_id))
}

/// SHA-384 commitment to a vault key, bound to the vault and key version,
/// base64. The cabinet puts it in a keyd enrolment file; keyd then refuses
/// any other key the server hands it for that vault (a server that seals
/// its own key to the device gets nothing). Reveals nothing about the key.
pub fn vault_key_commitment(vault_id: &str, key_version: u64, vault_key: &SymmetricKey) -> String {
    let mut c = crate::canon::Canon::new("labterm/v2/keyd-vault-key");
    c.str(vault_id).u64(key_version).bytes(vault_key.as_bytes());
    b64(&crate::suite2::sha384(&c.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_roundtrip() {
        let member = KeyPair::generate();
        let vk = SymmetricKey::generate();
        let pk = crate::keys::public_key_from_b64(&member.public_b64()).unwrap();
        let sealed = seal_vault_key(&pk, &vk).unwrap();
        let opened = open_vault_key(&member, &sealed).unwrap();
        assert_eq!(opened.as_bytes(), vk.as_bytes());

        let other = KeyPair::generate();
        assert!(open_vault_key(&other, &sealed).is_err());
        assert_eq!(
            open_vault_key_checked(&member, &sealed).unwrap().1,
            SealedKeyOrigin::Anonymous
        );
    }

    #[test]
    fn self_sealed_roundtrip_and_origin() {
        let me = KeyPair::generate();
        let vk = SymmetricKey::generate();
        let sealed = seal_vault_key_self(&me, &vk).unwrap();
        assert_eq!(unb64(&sealed).unwrap().len(), SELF_SEALED_LEN);
        let (opened, origin) = open_vault_key_checked(&me, &sealed).unwrap();
        assert_eq!(opened.as_bytes(), vk.as_bytes());
        assert_eq!(origin, SealedKeyOrigin::SelfAuthenticated);
        assert_eq!(
            open_vault_key(&me, &sealed).unwrap().as_bytes(),
            vk.as_bytes()
        );

        // Someone who only knows our public key cannot produce it.
        let other = KeyPair::generate();
        assert!(open_vault_key_checked(&other, &sealed).is_err());
        let forged = {
            use crypto_box::aead::{Aead, AeadCore};
            let sbox = SalsaBox::new(me.public(), other.secret());
            let nonce = SalsaBox::generate_nonce(&mut OsRng);
            let ct = sbox.encrypt(&nonce, vk.as_bytes().as_slice()).unwrap();
            let mut out = vec![SELF_TAG];
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            b64(&out)
        };
        assert!(open_vault_key_checked(&me, &forged).is_err());

        // Tampering with the tag or length is rejected as malformed.
        let mut bytes = unb64(&sealed).unwrap();
        bytes[0] = 0x02;
        assert!(matches!(
            open_vault_key_checked(&me, &b64(&bytes)),
            Err(CryptoError::Envelope)
        ));
        bytes.push(0);
        assert!(matches!(
            open_vault_key_checked(&me, &b64(&bytes)),
            Err(CryptoError::Envelope)
        ));
    }

    fn suite2_secret() -> crate::suite2::AccountSecret {
        let mut s = crate::suite2::AccountSecret {
            key_pair: KeyPair::generate(),
            seed: None,
        };
        s.ensure_seed();
        s
    }

    #[test]
    fn v2_sealed_roundtrip_bound_to_vault() {
        let me = suite2_secret();
        let kem = me.seed.as_ref().unwrap().kem().unwrap().public();
        let vk = SymmetricKey::generate();
        let sealed = seal_vault_key_v2(&kem, "vault-a", &vk).unwrap();
        assert_eq!(unb64(&sealed).unwrap().len(), crate::suite2::SEALED_KEY_LEN);
        let (k, f) = open_vault_key_for(&me, "vault-a", &sealed).unwrap();
        assert_eq!(k.as_bytes(), vk.as_bytes());
        assert_eq!(f, SealedKeyFormat::V2Sealed);
        assert_eq!(f.origin(), SealedKeyOrigin::Anonymous);
        // Moved to another vault, or opened by someone else: refused.
        assert!(open_vault_key_for(&me, "vault-b", &sealed).is_err());
        assert!(open_vault_key_for(&suite2_secret(), "vault-a", &sealed).is_err());
        // Without the seed there is no ML-KEM key to open it with.
        let suite1 = crate::suite2::AccountSecret {
            key_pair: KeyPair::from_secret_bytes(&me.key_pair.secret_bytes()).unwrap(),
            seed: None,
        };
        assert!(matches!(
            open_vault_key_for(&suite1, "vault-a", &sealed),
            Err(CryptoError::Key)
        ));
    }

    #[test]
    fn v2_self_sealed_roundtrip_and_origin() {
        let me = suite2_secret();
        let vk = SymmetricKey::generate();
        let sealed = seal_vault_key_self_v2(&me, "vault-a", &vk).unwrap();
        assert_eq!(unb64(&sealed).unwrap().len(), SELF_V2_LEN);
        let (k, f) = open_vault_key_for(&me, "vault-a", &sealed).unwrap();
        assert_eq!(k.as_bytes(), vk.as_bytes());
        assert_eq!(f, SealedKeyFormat::V2SelfAuthenticated);
        assert_eq!(f.origin(), SealedKeyOrigin::SelfAuthenticated);
        assert!(f.is_suite2());
        assert!(open_vault_key_for(&me, "vault-b", &sealed).is_err());
        assert!(open_vault_key_for(&suite2_secret(), "vault-a", &sealed).is_err());
        let no_seed = crate::suite2::AccountSecret {
            key_pair: KeyPair::generate(),
            seed: None,
        };
        assert!(seal_vault_key_self_v2(&no_seed, "vault-a", &vk).is_err());
    }

    #[test]
    fn open_for_still_reads_suite1() {
        let me = suite2_secret();
        let vk = SymmetricKey::generate();
        let anon = seal_vault_key(me.key_pair.public(), &vk).unwrap();
        let selfb = seal_vault_key_self(&me.key_pair, &vk).unwrap();
        assert_eq!(
            open_vault_key_for(&me, "v", &anon).unwrap().1,
            SealedKeyFormat::V1Anonymous
        );
        assert_eq!(
            open_vault_key_for(&me, "v", &selfb).unwrap().1,
            SealedKeyFormat::V1SelfAuthenticated
        );
    }

    #[test]
    fn seal_to_picks_the_suite() {
        let me = suite2_secret();
        let pk = me.key_pair.public_b64();
        let kem = b64(&me.seed.as_ref().unwrap().kem().unwrap().public().to_bytes());
        let with = MemberKeys {
            public_key: &pk,
            kem_public_key: Some(&kem),
        };
        let without = MemberKeys {
            public_key: &pk,
            kem_public_key: None,
        };
        assert_eq!(suite_for([with, with]), 2);
        assert_eq!(suite_for([with, without]), 1);
        let vk = SymmetricKey::generate();
        let s2 = seal_vault_key_to(with, "v", 2, &vk).unwrap();
        assert_eq!(
            open_vault_key_for(&me, "v", &s2).unwrap().1,
            SealedKeyFormat::V2Sealed
        );
        let s1 = seal_vault_key_to(with, "v", 1, &vk).unwrap();
        assert_eq!(
            open_vault_key_for(&me, "v", &s1).unwrap().1,
            SealedKeyFormat::V1Anonymous
        );
        assert!(matches!(
            seal_vault_key_to(without, "v", 2, &vk),
            Err(CryptoError::Key)
        ));
        let own = seal_vault_key_self_any(&me, "v", &vk).unwrap();
        assert_eq!(
            open_vault_key_for(&me, "v", &own).unwrap().1,
            SealedKeyFormat::V2SelfAuthenticated
        );
    }

    #[test]
    fn box_roundtrip() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        let b_pk = crate::keys::public_key_from_b64(&b.public_b64()).unwrap();
        let a_pk = crate::keys::public_key_from_b64(&a.public_b64()).unwrap();
        let msg = box_b64(&a, &b_pk, b"hello").unwrap();
        assert_eq!(unbox_b64(&b, &a_pk, &msg).unwrap(), b"hello");
    }

    #[test]
    fn device_opens_only_its_v2_key_for_the_bound_vault() {
        let device = crate::suite2::KemKeyPair::generate();
        let key = SymmetricKey::generate();
        let sealed = seal_vault_key_v2(&device.public(), "vault-a", &key).unwrap();
        let opened = open_vault_key_v2_with(&device, "vault-a", &sealed).unwrap();
        assert_eq!(opened.as_bytes(), key.as_bytes());
        assert!(open_vault_key_v2_with(&device, "vault-b", &sealed).is_err());
        let other = crate::suite2::KemKeyPair::generate();
        assert!(open_vault_key_v2_with(&other, "vault-a", &sealed).is_err());
        // Suite 1 formats are refused outright.
        let x = KeyPair::generate();
        let v1 = seal_vault_key(x.public(), &key).unwrap();
        assert!(open_vault_key_v2_with(&device, "vault-a", &v1).is_err());
    }

    #[test]
    fn vault_key_commitment_binds_vault_version_and_key() {
        let key = SymmetricKey::generate();
        let c = vault_key_commitment("v", 3, &key);
        assert_eq!(c, vault_key_commitment("v", 3, &key));
        assert_ne!(c, vault_key_commitment("w", 3, &key));
        assert_ne!(c, vault_key_commitment("v", 4, &key));
        assert_ne!(c, vault_key_commitment("v", 3, &SymmetricKey::generate()));
        assert_eq!(unb64(&c).unwrap().len(), 48);
    }
}
