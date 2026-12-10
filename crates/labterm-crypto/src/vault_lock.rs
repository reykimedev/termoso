//! Vault locks (`docs/VAULT_LOCKS.md`), suite 2 (`docs/CNSA2.md`): a
//! member's copy of a vault key that opens only with the account key **and**
//! one of the member's security keys (or a lock recovery code).
//!
//! A lock is an ML-KEM-1024 key pair, the *lock key*. Its private half (a
//! 64-byte seed) exists only wrapped, once per enrolled security key (under
//! HKDF-SHA-384 of the key's `hmac-secret` answer) and optionally once under
//! a recovery code. Its public half is published with an ML-DSA-87 signature
//! by the member's account key ([`sign_lock_public`]), so whoever hands out
//! the vault key checks that the member made the lock
//! ([`verify_lock_public`]) and then seals to it directly.
//!
//! A locked copy needs both secrets at once. The AES-256-GCM key that wraps
//! the vault key comes from HKDF-SHA-384 over the account side's secret and
//! the lock key's ML-KEM-1024 shared secret, bound to both ciphertexts, both
//! public keys, the vault and the member:
//!
//! ```text
//! team copy     = 0x04 ‖ ML-KEM ct to the account key (1568)
//!                      ‖ ML-KEM ct to the lock key (1568) ‖ AES-GCM(VK) (48)   3185 B
//! personal copy = 0x05 ‖ salt (32)
//!                      ‖ ML-KEM ct to the lock key (1568) ‖ AES-GCM(VK) (48)   1649 B
//! ```
//!
//! The personal copy's account side is the account's self-seal key (from the
//! account seed), so only the account itself can make one, as with the
//! plain suite 2 personal copy. Neither length is one that clients without
//! vault locks open: they fail closed instead of opening.
//!
//! Vault locks were never wired in suite 1, so there is no suite 1 lock
//! format to read. A member needs suite 2 account keys to lock a vault.

use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;
use crate::aead::Aad;
use crate::canon::Canon;
use crate::encoding::{b64, unb64};
use crate::kdf::{self, LabelV2};
use crate::keys::SymmetricKey;
use crate::sealed::{self, SealedKeyFormat, SealedKeyOrigin};
use crate::suite2::{
    self, AccountSecret, KEM_CIPHERTEXT_LEN, KEM_SEED_LEN, KemKeyPair, KemPublicKey,
    SigningKeyPair, VerifyingKey,
};

const TEAM_TAG: u8 = 0x04;
const SELF_TAG: u8 = 0x05;
const SALT_LEN: usize = 32;
const WRAPPED_LEN: usize = 32 + suite2::TAG_LEN;
/// Length of a locked team copy.
pub const TEAM_LOCKED_LEN: usize = 1 + 2 * KEM_CIPHERTEXT_LEN + WRAPPED_LEN;
/// Length of a locked personal copy.
pub const SELF_LOCKED_LEN: usize = 1 + SALT_LEN + KEM_CIPHERTEXT_LEN + WRAPPED_LEN;

const SIGN_CONTEXT: &[u8] = b"labterm/v2/vault-lock-public";

/// A lock key: an ML-KEM-1024 key pair kept as its seed.
pub struct LockKey(KemKeyPair);

impl LockKey {
    /// A fresh lock key.
    pub fn generate() -> Self {
        Self(KemKeyPair::generate())
    }

    /// The public half, to publish with [`sign_lock_public`].
    pub fn public(&self) -> KemPublicKey {
        self.0.public()
    }
}

fn lock_public_message(vault_id: &str, member_id: &str, lock_public: &[u8]) -> Vec<u8> {
    let mut c = Canon::new("labterm/v2/vault-lock-public");
    c.str(vault_id).str(member_id).bytes(lock_public);
    c.finish()
}

/// Sign a lock public key with the member's ML-DSA-87 account key, bound to
/// the vault and the member. Published next to the key.
pub fn sign_lock_public(
    account: &SigningKeyPair,
    vault_id: &str,
    member_id: &str,
    lock_public: &KemPublicKey,
) -> Result<String, CryptoError> {
    let msg = lock_public_message(vault_id, member_id, &lock_public.to_bytes());
    Ok(b64(&account.sign(&msg, SIGN_CONTEXT)?))
}

/// Check a published lock public key against the member's ML-DSA-87 account
/// key (verified through their binding proof) before sealing to it. A server
/// that swaps in its own lock key gets `Signature`.
pub fn verify_lock_public(
    member_sign: &VerifyingKey,
    vault_id: &str,
    member_id: &str,
    lock_public_b64: &str,
    signature_b64: &str,
) -> Result<KemPublicKey, CryptoError> {
    let bytes = unb64(lock_public_b64)?;
    let msg = lock_public_message(vault_id, member_id, &bytes);
    member_sign.verify(&msg, SIGN_CONTEXT, &unb64(signature_b64)?)?;
    KemPublicKey::from_bytes(&bytes)
}

/// The vault and member a locked copy belongs to.
#[derive(Debug, Clone, Copy)]
pub struct CopyBinding<'a> {
    /// The vault.
    pub vault_id: &'a str,
    /// The member whose copy it is.
    pub member_id: &'a str,
}

/// Everything but the lock side's secret, which [`open_locked`] adds.
fn wrap_okm(
    tag: u8,
    account_part: &[u8],
    outer_bind: &[u8],
    lock_ss: &[u8; 32],
    lock_ct: &[u8],
    lock_public: &KemPublicKey,
    copy: CopyBinding<'_>,
) -> Result<Zeroizing<[u8; 44]>, CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(account_part.len() + 32));
    ikm.extend_from_slice(account_part);
    ikm.extend_from_slice(lock_ss);
    let mut info = Canon::new("labterm/v2/vault-lock");
    info.u8(tag)
        .bytes(outer_bind)
        .bytes(&suite2::sha384(lock_ct))
        .bytes(&suite2::sha384(&lock_public.to_bytes()))
        .str(copy.vault_id)
        .str(copy.member_id);
    let mut okm = Zeroizing::new([0u8; 44]);
    suite2::hkdf(&ikm, &[], &info.finish(), okm.as_mut())?;
    Ok(okm)
}

/// `sha384(account ciphertext) ‖ sha384(account public key)`.
fn team_bind(account_ct: &[u8], account_public: &KemPublicKey) -> Vec<u8> {
    let mut v = suite2::sha384(account_ct).to_vec();
    v.extend_from_slice(&suite2::sha384(&account_public.to_bytes()));
    v
}

/// Seal a vault key to a member whose copy is locked: their ML-KEM-1024
/// account key and their lock key (team vaults, invites, rotations). Check
/// the lock key with [`verify_lock_public`] first.
pub fn seal_locked(
    account_public: &KemPublicKey,
    lock_public: &KemPublicKey,
    copy: CopyBinding<'_>,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    let (account_ct, account_ss) = account_public.encapsulate();
    let (lock_ct, lock_ss) = lock_public.encapsulate();
    let okm = wrap_okm(
        TEAM_TAG,
        account_ss.as_ref(),
        &team_bind(&account_ct, account_public),
        &lock_ss,
        &lock_ct,
        lock_public,
        copy,
    )?;
    let wrapped = suite2::gcm_seal(&okm, vault_key.as_bytes(), &[TEAM_TAG])?;
    let mut out = Vec::with_capacity(TEAM_LOCKED_LEN);
    out.push(TEAM_TAG);
    out.extend_from_slice(&account_ct);
    out.extend_from_slice(&lock_ct);
    out.extend_from_slice(&wrapped);
    Ok(b64(&out))
}

/// Seal our own locked copy of a personal vault key. The account side is
/// the account's self-seal key, so the server can't make one.
pub fn seal_locked_self(
    me: &AccountSecret,
    lock_public: &KemPublicKey,
    copy: CopyBinding<'_>,
    vault_key: &SymmetricKey,
) -> Result<String, CryptoError> {
    let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
    let self_key = seed.self_seal_key()?;
    let mut salt = [0u8; SALT_LEN];
    crate::random_bytes(&mut salt);
    let (lock_ct, lock_ss) = lock_public.encapsulate();
    let okm = wrap_okm(
        SELF_TAG,
        self_key.as_bytes(),
        &salt,
        &lock_ss,
        &lock_ct,
        lock_public,
        copy,
    )?;
    let wrapped = suite2::gcm_seal(&okm, vault_key.as_bytes(), &[SELF_TAG])?;
    let mut out = Vec::with_capacity(SELF_LOCKED_LEN);
    out.push(SELF_TAG);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&lock_ct);
    out.extend_from_slice(&wrapped);
    Ok(b64(&out))
}

/// What the account key alone opens.
pub enum Opened {
    /// A plain copy: the vault isn't locked for us.
    Plain(SymmetricKey, SealedKeyFormat),
    /// A locked copy: [`open_locked`] needs the lock key, from a touch of an
    /// enrolled security key or the recovery code.
    Locked(LockedKey, SealedKeyOrigin),
}

/// A locked copy after the account side: holds the account side's secret
/// until the lock key arrives.
pub struct LockedKey {
    tag: u8,
    account_part: Zeroizing<Vec<u8>>,
    outer_bind: Vec<u8>,
    lock_ct: Vec<u8>,
    wrapped: Vec<u8>,
    vault_id: String,
    member_id: String,
}

/// Open a sealed vault key with the account key: any plain format (as
/// [`sealed::open_vault_key_for`]) or a locked one. Locked copies need the
/// account seed.
pub fn open(
    me: &AccountSecret,
    copy: CopyBinding<'_>,
    sealed_b64: &str,
) -> Result<Opened, CryptoError> {
    let bytes = unb64(sealed_b64)?;
    let (tag, origin, account_part, outer_bind, rest) = match bytes.len() {
        TEAM_LOCKED_LEN if bytes[0] == TEAM_TAG => {
            let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
            let kem = seed.kem()?;
            let account_ct = &bytes[1..1 + KEM_CIPHERTEXT_LEN];
            let ss = kem.decapsulate(account_ct)?;
            (
                TEAM_TAG,
                SealedKeyOrigin::Anonymous,
                Zeroizing::new(ss.to_vec()),
                team_bind(account_ct, &kem.public()),
                &bytes[1 + KEM_CIPHERTEXT_LEN..],
            )
        }
        SELF_LOCKED_LEN if bytes[0] == SELF_TAG => {
            let seed = me.seed.as_ref().ok_or(CryptoError::Key)?;
            let self_key = seed.self_seal_key()?;
            (
                SELF_TAG,
                SealedKeyOrigin::SelfAuthenticated,
                Zeroizing::new(self_key.as_bytes().to_vec()),
                bytes[1..1 + SALT_LEN].to_vec(),
                &bytes[1 + SALT_LEN..],
            )
        }
        TEAM_LOCKED_LEN | SELF_LOCKED_LEN => return Err(CryptoError::Envelope),
        _ => {
            let (key, format) = sealed::open_vault_key_for(me, copy.vault_id, sealed_b64)?;
            return Ok(Opened::Plain(key, format));
        }
    };
    let (lock_ct, wrapped) = rest.split_at(KEM_CIPHERTEXT_LEN);
    Ok(Opened::Locked(
        LockedKey {
            tag,
            account_part,
            outer_bind,
            lock_ct: lock_ct.to_vec(),
            wrapped: wrapped.to_vec(),
            vault_id: copy.vault_id.to_owned(),
            member_id: copy.member_id.to_owned(),
        },
        origin,
    ))
}

/// Open the lock side with the lock key; `Decrypt` for any other lock key.
pub fn open_locked(lock: &LockKey, locked: &LockedKey) -> Result<SymmetricKey, CryptoError> {
    let lock_ss = lock.0.decapsulate(&locked.lock_ct)?;
    let okm = wrap_okm(
        locked.tag,
        &locked.account_part,
        &locked.outer_bind,
        &lock_ss,
        &locked.lock_ct,
        &lock.public(),
        CopyBinding {
            vault_id: &locked.vault_id,
            member_id: &locked.member_id,
        },
    )?;
    let mut key = suite2::gcm_open(&okm, &locked.wrapped, &[locked.tag])?;
    let out = SymmetricKey::from_slice(&key);
    key.zeroize();
    out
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
        kdf::derive_key_v2(
            secret,
            LabelV2::VaultLockKek,
            &self.canon("labterm/v2/vault-lock-kek"),
        )
    }

    fn aad(&self) -> Aad {
        Aad::from_canon(self.canon("labterm/v2/vault-lock-wrapper"))
    }
}

/// Wrap the lock key's seed under a wrapper secret (AES-256-GCM envelope v2).
pub fn wrap_lock_key(
    lock: &LockKey,
    binding: &WrapperBinding<'_>,
    secret: &[u8],
) -> Result<String, CryptoError> {
    let kek = binding.kek(secret)?;
    Ok(b64(&suite2::encrypt(&kek, &binding.aad(), lock.0.seed())?))
}

/// Unwrap the lock key; `Decrypt` for a wrong secret or a moved wrapper.
pub fn unwrap_lock_key(
    binding: &WrapperBinding<'_>,
    secret: &[u8],
    wrapped: &str,
) -> Result<LockKey, CryptoError> {
    let kek = binding.kek(secret)?;
    let raw = Zeroizing::new(suite2::decrypt(&kek, &binding.aad(), &unb64(wrapped)?)?);
    let seed: &[u8; KEM_SEED_LEN] = raw.as_slice().try_into().map_err(|_| CryptoError::Key)?;
    Ok(LockKey(KemKeyPair::from_seed(seed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyPair;
    use crate::recovery::RecoveryKey;
    use crate::suite2::AccountSeed;

    const COPY: CopyBinding<'static> = CopyBinding {
        vault_id: "vault-1",
        member_id: "member-1",
    };

    fn account() -> AccountSecret {
        AccountSecret {
            key_pair: KeyPair::generate(),
            seed: Some(AccountSeed::generate()),
        }
    }

    fn kem(me: &AccountSecret) -> KemPublicKey {
        me.seed.as_ref().unwrap().kem().unwrap().public()
    }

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
        let me = account();
        let lock = LockKey::generate();
        let vk = SymmetricKey::generate();
        let s = seal_locked(&kem(&me), &lock.public(), COPY, &vk).unwrap();
        assert_eq!(unb64(&s).unwrap().len(), TEAM_LOCKED_LEN);
        let (inner, origin) = locked(open(&me, COPY, &s).unwrap());
        assert_eq!(origin, SealedKeyOrigin::Anonymous);
        assert_eq!(
            open_locked(&lock, &inner).unwrap().as_bytes(),
            vk.as_bytes()
        );
        // Another lock key or another account opens nothing.
        assert!(open_locked(&LockKey::generate(), &inner).is_err());
        let (other, _) = locked(open(&account(), COPY, &s).unwrap());
        assert!(open_locked(&lock, &other).is_err());
        // A copy moved to another vault or member opens nothing.
        for copy in [
            CopyBinding {
                vault_id: "vault-2",
                ..COPY
            },
            CopyBinding {
                member_id: "member-2",
                ..COPY
            },
        ] {
            let (moved, _) = locked(open(&me, copy, &s).unwrap());
            assert!(open_locked(&lock, &moved).is_err());
        }
    }

    #[test]
    fn personal_copy_is_self_authenticated() {
        let me = account();
        let lock = LockKey::generate();
        let vk = SymmetricKey::generate();
        let s = seal_locked_self(&me, &lock.public(), COPY, &vk).unwrap();
        assert_eq!(unb64(&s).unwrap().len(), SELF_LOCKED_LEN);
        let (inner, origin) = locked(open(&me, COPY, &s).unwrap());
        assert_eq!(origin, SealedKeyOrigin::SelfAuthenticated);
        assert_eq!(
            open_locked(&lock, &inner).unwrap().as_bytes(),
            vk.as_bytes()
        );
        // Without our seed (another account) the lock key alone opens nothing.
        let (other, _) = locked(open(&account(), COPY, &s).unwrap());
        assert!(open_locked(&lock, &other).is_err());
        // A suite 1 account can't make or open one.
        let old = AccountSecret {
            key_pair: KeyPair::generate(),
            seed: None,
        };
        assert!(seal_locked_self(&old, &lock.public(), COPY, &vk).is_err());
        assert!(open(&old, COPY, &s).is_err());
    }

    #[test]
    fn plain_copies_still_open() {
        let me = account();
        let vk = SymmetricKey::generate();
        for s in [
            sealed::seal_vault_key(me.key_pair.public(), &vk).unwrap(),
            sealed::seal_vault_key_self(&me.key_pair, &vk).unwrap(),
            sealed::seal_vault_key_v2(&kem(&me), COPY.vault_id, &vk).unwrap(),
            sealed::seal_vault_key_self_v2(&me, COPY.vault_id, &vk).unwrap(),
        ] {
            match open(&me, COPY, &s).unwrap() {
                Opened::Plain(k, _) => assert_eq!(k.as_bytes(), vk.as_bytes()),
                Opened::Locked(..) => panic!("plain copy reported as locked"),
            }
        }
    }

    #[test]
    fn clients_without_locks_fail_closed() {
        // A client without vault locks only knows `open_vault_key_for`.
        let me = account();
        let lock = LockKey::generate();
        let vk = SymmetricKey::generate();
        for s in [
            seal_locked(&kem(&me), &lock.public(), COPY, &vk).unwrap(),
            seal_locked_self(&me, &lock.public(), COPY, &vk).unwrap(),
        ] {
            assert!(sealed::open_vault_key_for(&me, COPY.vault_id, &s).is_err());
        }
    }

    #[test]
    fn lock_public_key_is_signed_by_the_member() {
        let me = account();
        let sign = me.seed.as_ref().unwrap().signing().unwrap();
        let lock = LockKey::generate();
        let public = b64(&lock.public().to_bytes());
        let sig = sign_lock_public(&sign, "vault-1", "member-1", &lock.public()).unwrap();
        let ok = verify_lock_public(&sign.public(), "vault-1", "member-1", &public, &sig).unwrap();
        assert_eq!(ok.to_bytes(), lock.public().to_bytes());
        // A swapped key, another vault or member, or another signer: refused.
        let swapped = b64(&LockKey::generate().public().to_bytes());
        assert!(verify_lock_public(&sign.public(), "vault-1", "member-1", &swapped, &sig).is_err());
        assert!(verify_lock_public(&sign.public(), "vault-2", "member-1", &public, &sig).is_err());
        assert!(verify_lock_public(&sign.public(), "vault-1", "member-2", &public, &sig).is_err());
        let other = SigningKeyPair::generate();
        assert!(verify_lock_public(&other.public(), "vault-1", "member-1", &public, &sig).is_err());
    }

    #[test]
    fn wrappers_are_bound() {
        let lock = LockKey::generate();
        let secret = [9u8; 32];
        let b = binding("entry-1", "c2FsdA==");
        let w = wrap_lock_key(&lock, &b, &secret).unwrap();
        let back = unwrap_lock_key(&b, &secret, &w).unwrap();
        assert_eq!(back.public().to_bytes(), lock.public().to_bytes());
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
        let lock = LockKey::generate();
        let code = RecoveryKey::generate();
        let secret = code.vault_lock_secret().unwrap();
        assert_ne!(secret.as_bytes(), code.kek_v2().unwrap().as_bytes());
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
        assert_eq!(back.public().to_bytes(), lock.public().to_bytes());
    }
}
