//! Vault locks (`docs/VAULT_LOCKS.md`): a member's copy of a vault key that
//! opens only with the account key **and** one of the member's security keys
//! (or a lock recovery code).
//!
//! A lock is an X25519 key pair, the *lock key*. Its private half exists only
//! wrapped, once per enrolled security key (under HKDF of the key's
//! `hmac-secret` answer) and optionally once under a recovery code. Its public
//! half is published, so whoever hands out the vault key seals to it directly:
//!
//! ```text
//! sealed copy = outer( 0x02 ‖ seal_LK(VK) )
//! outer       = anonymous box to the account key (team vaults)
//!             | self-authenticated box (personal vaults), as in `sealed`
//! ```
//!
//! The inner payload is 81 bytes, so a locked copy has a length no older
//! client accepts: it fails closed with `Envelope` instead of opening.

use crypto_box::PublicKey;
use crypto_box::aead::OsRng;
use zeroize::Zeroizing;

use crate::aead::{self, Aad};
use crate::canon::Canon;
use crate::encoding::{b64, unb64};
use crate::kdf::{self, Label};
use crate::keys::{KeyPair, SymmetricKey};
use crate::sealed::SealedKeyOrigin;
use crate::{CryptoError, sealed};

const LOCKED_TAG: u8 = 0x02;
/// `0x02 ‖ anonymous sealed box of a 32-byte key` (32 + 32 + 16).
const INNER_LEN: usize = 1 + 32 + 32 + 16;
const NONCE_LEN: usize = 24;
const ANON_LOCKED_LEN: usize = 32 + INNER_LEN + 16;
const SELF_LOCKED_LEN: usize = 1 + NONCE_LEN + INNER_LEN + 16;
const SELF_TAG: u8 = 0x01;

fn inner(lock_public: &PublicKey, vault_key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
    let ct = lock_public
        .seal(&mut OsRng, vault_key.as_bytes())
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(INNER_LEN);
    out.push(LOCKED_TAG);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Seal a vault key to a member whose copy is locked: anonymous outer box to
/// their account key, inner box to their lock key (team vaults, invites,
/// rotations).
pub fn seal_locked(
    account_public: &PublicKey,
    lock_public: &PublicKey,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    sealed::seal_b64(account_public, &inner(lock_public, vault_key)?)
}

/// Seal our own locked copy of the personal vault key: the outer box is
/// self-authenticated, so the server can't substitute a key (see
/// [`sealed::seal_vault_key_self`]).
pub fn seal_locked_self(
    me: &KeyPair,
    lock_public: &PublicKey,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    use crypto_box::SalsaBox;
    use crypto_box::aead::{Aead, AeadCore};
    let payload = Zeroizing::new(inner(lock_public, vault_key)?);
    let sbox = SalsaBox::new(me.public(), me.secret());
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let ct = sbox
        .encrypt(&nonce, payload.as_slice())
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(SELF_LOCKED_LEN);
    out.push(SELF_TAG);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(b64(&out))
}

/// What the account key alone opens.
pub enum Opened {
    /// A plain copy: the vault isn't locked for us.
    Plain(SymmetricKey, SealedKeyOrigin),
    /// A locked copy: [`open_locked`] needs the lock key, from a touch of an
    /// enrolled security key or the recovery code.
    Locked(LockedKey, SealedKeyOrigin),
}

/// The inner layer of a locked copy, still sealed to the lock key.
pub struct LockedKey(Zeroizing<Vec<u8>>);

/// Open a sealed vault key with the account key, in any of the four formats
/// (plain or locked, anonymous or self-authenticated).
pub fn open(account: &KeyPair, sealed_b64: &str) -> Result<Opened, CryptoError> {
    use crypto_box::SalsaBox;
    use crypto_box::aead::Aead;
    let bytes = unb64(sealed_b64)?;
    let (payload, origin) = match bytes.len() {
        ANON_LOCKED_LEN => (
            account
                .secret()
                .unseal(&bytes)
                .map_err(|_| CryptoError::Decrypt)?,
            SealedKeyOrigin::Anonymous,
        ),
        SELF_LOCKED_LEN if bytes[0] == SELF_TAG => {
            let (nonce, ct) = bytes[1..].split_at(NONCE_LEN);
            let sbox = SalsaBox::new(account.public(), account.secret());
            (
                sbox.decrypt(nonce.into(), ct)
                    .map_err(|_| CryptoError::Decrypt)?,
                SealedKeyOrigin::SelfAuthenticated,
            )
        }
        _ => {
            let (key, origin) = sealed::open_vault_key_checked(account, sealed_b64)?;
            return Ok(Opened::Plain(key, origin));
        }
    };
    let payload = Zeroizing::new(payload);
    if payload.len() != INNER_LEN || payload[0] != LOCKED_TAG {
        return Err(CryptoError::Envelope);
    }
    Ok(Opened::Locked(
        LockedKey(Zeroizing::new(payload[1..].to_vec())),
        origin,
    ))
}

/// Open the inner layer with the lock key.
pub fn open_locked(lock: &KeyPair, locked: &LockedKey) -> Result<SymmetricKey, CryptoError> {
    let key = Zeroizing::new(
        lock.secret()
            .unseal(&locked.0)
            .map_err(|_| CryptoError::Decrypt)?,
    );
    SymmetricKey::from_slice(&key)
}

/// Where a lock key wrapper's secret comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperKind {
    /// The `hmac-secret` answer of a FIDO2 credential (native clients) or its
    /// WebAuthn PRF output (Labterm Web).
    SecurityKey,
    /// [`crate::recovery::RecoveryKey::vault_lock_secret`] of a lock recovery code.
    RecoveryCode,
}

impl WrapperKind {
    fn tag(self) -> &'static str {
        match self {
            WrapperKind::SecurityKey => "security_key",
            WrapperKind::RecoveryCode => "recovery_code",
        }
    }
}

/// What a wrapper is bound to: a wrapper made for one vault, member, entry or
/// kind never opens as another.
#[derive(Debug, Clone, Copy)]
pub struct WrapperBinding<'a> {
    /// The vault this lock belongs to.
    pub vault_id: &'a str,
    /// The member (account) whose copy it is.
    pub member_id: &'a str,
    /// The wrapper entry.
    pub entry_id: &'a str,
    /// Where the secret comes from.
    pub kind: WrapperKind,
    /// The random salt sent to the security key (base64); empty for a
    /// recovery code.
    pub salt: &'a str,
}

impl WrapperBinding<'_> {
    fn canon(&self, label: &str) -> Vec<u8> {
        let mut c = Canon::new(label);
        c.str(self.vault_id)
            .str(self.member_id)
            .str(self.entry_id)
            .str(self.kind.tag())
            .str(self.salt);
        c.finish()
    }

    fn kek(&self, secret: &[u8]) -> Result<SymmetricKey, CryptoError> {
        kdf::derive_key_with_context(
            secret,
            Label::VaultLockKek,
            &self.canon("termoso/v1/vault-lock-kek"),
        )
    }

    fn aad(&self) -> Aad {
        Aad::from_canon(self.canon("termoso/v1/vault-lock-wrapper"))
    }
}

/// Wrap the lock key's private half under a wrapper secret.
pub fn wrap_lock_key(
    lock: &KeyPair,
    binding: &WrapperBinding<'_>,
    secret: &[u8],
) -> Result<String, CryptoError> {
    let kek = binding.kek(secret)?;
    let raw = Zeroizing::new(lock.secret_bytes());
    aead::encrypt_b64(&kek, &binding.aad(), raw.as_slice())
}

/// Unwrap the lock key; `Decrypt` for a wrong secret or a moved wrapper.
pub fn unwrap_lock_key(
    binding: &WrapperBinding<'_>,
    secret: &[u8],
    wrapped: &str,
) -> Result<KeyPair, CryptoError> {
    let kek = binding.kek(secret)?;
    let raw = Zeroizing::new(aead::decrypt_b64(&kek, &binding.aad(), wrapped)?);
    KeyPair::from_secret_bytes(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::RecoveryKey;

    fn binding<'a>(entry: &'a str, salt: &'a str) -> WrapperBinding<'a> {
        WrapperBinding {
            vault_id: "vault-1",
            member_id: "member-1",
            entry_id: entry,
            kind: WrapperKind::SecurityKey,
            salt,
        }
    }

    fn locked(o: Opened) -> (LockedKey, SealedKeyOrigin) {
        match o {
            Opened::Locked(l, origin) => (l, origin),
            Opened::Plain(..) => panic!("expected a locked copy"),
        }
    }

    #[test]
    fn team_copy_needs_account_and_lock_key() {
        let account = KeyPair::generate();
        let lock = KeyPair::generate();
        let vk = SymmetricKey::generate();
        let s = seal_locked(account.public(), lock.public(), &vk).unwrap();
        assert_eq!(unb64(&s).unwrap().len(), ANON_LOCKED_LEN);
        let (inner, origin) = locked(open(&account, &s).unwrap());
        assert_eq!(origin, SealedKeyOrigin::Anonymous);
        assert_eq!(
            open_locked(&lock, &inner).unwrap().as_bytes(),
            vk.as_bytes()
        );
        // Another lock key or another account opens nothing.
        assert!(open_locked(&KeyPair::generate(), &inner).is_err());
        assert!(open(&KeyPair::generate(), &s).is_err());
    }

    #[test]
    fn personal_copy_is_self_authenticated() {
        let me = KeyPair::generate();
        let lock = KeyPair::generate();
        let vk = SymmetricKey::generate();
        let s = seal_locked_self(&me, lock.public(), &vk).unwrap();
        assert_eq!(unb64(&s).unwrap().len(), SELF_LOCKED_LEN);
        let (inner, origin) = locked(open(&me, &s).unwrap());
        assert_eq!(origin, SealedKeyOrigin::SelfAuthenticated);
        assert_eq!(
            open_locked(&lock, &inner).unwrap().as_bytes(),
            vk.as_bytes()
        );
    }

    #[test]
    fn plain_copies_still_open() {
        let me = KeyPair::generate();
        let vk = SymmetricKey::generate();
        for s in [
            sealed::seal_vault_key(me.public(), &vk).unwrap(),
            sealed::seal_vault_key_self(&me, &vk).unwrap(),
        ] {
            match open(&me, &s).unwrap() {
                Opened::Plain(k, _) => assert_eq!(k.as_bytes(), vk.as_bytes()),
                Opened::Locked(..) => panic!("plain copy reported as locked"),
            }
        }
    }

    #[test]
    fn old_clients_fail_closed() {
        // A client without vault locks only knows `open_vault_key_checked`.
        let me = KeyPair::generate();
        let lock = KeyPair::generate();
        let vk = SymmetricKey::generate();
        for s in [
            seal_locked(me.public(), lock.public(), &vk).unwrap(),
            seal_locked_self(&me, lock.public(), &vk).unwrap(),
        ] {
            assert!(matches!(
                sealed::open_vault_key_checked(&me, &s),
                Err(CryptoError::Envelope)
            ));
        }
    }

    #[test]
    fn wrappers_are_bound() {
        let lock = KeyPair::generate();
        let secret = [9u8; 32];
        let b = binding("entry-1", "c2FsdA==");
        let w = wrap_lock_key(&lock, &b, &secret).unwrap();
        let back = unwrap_lock_key(&b, &secret, &w).unwrap();
        assert_eq!(back.public_bytes(), lock.public_bytes());
        // Wrong secret, entry, salt, member, vault or kind: nothing opens.
        assert!(unwrap_lock_key(&b, &[8u8; 32], &w).is_err());
        assert!(unwrap_lock_key(&binding("entry-2", "c2FsdA=="), &secret, &w).is_err());
        assert!(unwrap_lock_key(&binding("entry-1", "b3RoZXI="), &secret, &w).is_err());
        let other_member = WrapperBinding {
            member_id: "member-2",
            ..b
        };
        assert!(unwrap_lock_key(&other_member, &secret, &w).is_err());
        let other_vault = WrapperBinding {
            vault_id: "vault-2",
            ..b
        };
        assert!(unwrap_lock_key(&other_vault, &secret, &w).is_err());
        let other_kind = WrapperBinding {
            kind: WrapperKind::RecoveryCode,
            ..b
        };
        assert!(unwrap_lock_key(&other_kind, &secret, &w).is_err());
    }

    #[test]
    fn recovery_code_opens_the_lock_but_not_the_account() {
        let lock = KeyPair::generate();
        let code = RecoveryKey::generate();
        let secret = code.vault_lock_secret().unwrap();
        assert_ne!(secret.as_bytes(), code.kek().unwrap().as_bytes());
        let b = WrapperBinding {
            vault_id: "vault-1",
            member_id: "member-1",
            entry_id: "recovery",
            kind: WrapperKind::RecoveryCode,
            salt: "",
        };
        let w = wrap_lock_key(&lock, &b, secret.as_bytes()).unwrap();
        let again = RecoveryKey::parse(&code.phrase()).unwrap();
        let back = unwrap_lock_key(&b, again.vault_lock_secret().unwrap().as_bytes(), &w).unwrap();
        assert_eq!(back.public_bytes(), lock.public_bytes());
    }
}
