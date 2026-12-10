//! Suite 2: the CNSA 2.0 algorithm set (`docs/CNSA2.md`).
//!
//! Building blocks only. Nothing in Labterm writes these formats yet; the
//! vault, sync and log code keep using suite 1 until later steps wire suite 2
//! in behind a protocol version.
//!
//! | Job | Suite 1 | Suite 2 |
//! | --- | --- | --- |
//! | Key derivation | HKDF-SHA256 | [`hkdf`]: HKDF-SHA-384 |
//! | Hashing | SHA-256, BLAKE3 | [`sha384`] |
//! | Encryption | XChaCha20-Poly1305 | [`encrypt`]: AES-256-GCM |
//! | Key establishment | X25519 sealed boxes | [`KemKeyPair`], [`seal_key`]: ML-KEM-1024 |
//! | Signatures | Ed25519 | [`SigningKeyPair`]: ML-DSA-87 |
//!
//! # Envelope v2
//!
//! ```text
//! ┌─────────┬──────────────┬──────────────────────────┐
//! │ version │ salt (32 B)  │ ciphertext ‖ tag (16 B)  │
//! │  0x02   │              │                          │
//! └─────────┴──────────────┴──────────────────────────┘
//! ```
//!
//! The AES key and the 12-byte nonce for each envelope come from
//! HKDF-SHA-384(key, salt). A fresh random salt per envelope means a key can
//! encrypt any number of envelopes without hitting AES-GCM's limit of 2^32
//! random 96-bit nonces.
//!
//! # Sealed key v2
//!
//! ```text
//! 0x02 ‖ ML-KEM-1024 ciphertext (1568 B) ‖ AES-256-GCM(key) ‖ tag (16 B)
//! ```
//!
//! The wrapping key comes from HKDF-SHA-384 over the KEM shared secret, and its
//! `info` binds the KEM ciphertext, the recipient's encapsulation key and the
//! caller's context (which vault, which collection, which version). A sealed
//! key moved to another context, or re-encapsulated to another recipient,
//! fails to open.
//!
//! # Account seed
//!
//! An account's suite 2 key pairs both come from one 32-byte seed through
//! HKDF-SHA-384 ([`AccountSeed`]). FIPS 203 and FIPS 204 key generation is
//! deterministic from a seed, so every device that unlocks the account derives
//! the same pairs and only the seed needs wrapping.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature as DsaSignature};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulationKey1024, MlKem1024};
use sha2::{Digest, Sha384};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;
use crate::aead::Aad;
use crate::canon::Canon;
use crate::keys::SymmetricKey;

/// Namespace for suite 2 labels.
pub const NAMESPACE: &str = "labterm/v2";

/// Envelope version byte for AES-256-GCM envelopes.
pub const ENVELOPE_V2: u8 = 0x02;
/// Version byte for ML-KEM-1024 sealed keys.
pub const SEALED_KEY_V2: u8 = 0x02;
/// Per-envelope salt length.
pub const SALT_LEN: usize = 32;
/// AES-GCM nonce length.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length.
pub const TAG_LEN: usize = 16;

/// ML-KEM-1024 encapsulation (public) key length.
pub const KEM_PUBLIC_LEN: usize = 1568;
/// ML-KEM-1024 ciphertext length.
pub const KEM_CIPHERTEXT_LEN: usize = 1568;
/// ML-KEM-1024 seed length (`d ‖ z`, FIPS 203).
pub const KEM_SEED_LEN: usize = 64;
/// ML-DSA-87 verifying (public) key length.
pub const DSA_PUBLIC_LEN: usize = 2592;
/// ML-DSA-87 signature length.
pub const DSA_SIGNATURE_LEN: usize = 4627;
/// ML-DSA-87 seed length (`ξ`, FIPS 204).
pub const DSA_SEED_LEN: usize = 32;
/// Length of a sealed 32-byte key.
pub const SEALED_KEY_LEN: usize = 1 + KEM_CIPHERTEXT_LEN + 32 + TAG_LEN;

/// SHA-384 of `data`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

/// HKDF-SHA-384 (RFC 5869) into `out`. `salt` may be empty.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    hkdf::Hkdf::<Sha384>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|_| CryptoError::Kdf)
}

/// A domain-separated label under [`NAMESPACE`].
fn label(name: &str) -> Vec<u8> {
    format!("{NAMESPACE}/{name}").into_bytes()
}

// ---------------------------------------------------------------------------
// AES-256-GCM envelopes
// ---------------------------------------------------------------------------

/// Per-envelope AES key and nonce from the long-term key and the salt.
fn envelope_key(key: &SymmetricKey, salt: &[u8]) -> Result<Zeroizing<[u8; 44]>, CryptoError> {
    let mut okm = Zeroizing::new([0u8; 44]);
    hkdf(key.as_bytes(), salt, &label("envelope"), okm.as_mut())?;
    Ok(okm)
}

pub(crate) fn gcm_seal(
    okm: &[u8; 44],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| CryptoError::Key)?;
    cipher
        .encrypt(
            Nonce::from_slice(&okm[32..]),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Encrypt)
}

pub(crate) fn gcm_open(
    okm: &[u8; 44],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&okm[..32]).map_err(|_| CryptoError::Key)?;
    cipher
        .decrypt(
            Nonce::from_slice(&okm[32..]),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

/// Encrypt `plaintext` under `key` into a v2 envelope bound to `aad`.
pub fn encrypt(key: &SymmetricKey, aad: &Aad, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    crate::random_bytes(&mut salt);
    encrypt_with_salt(key, &salt, aad, plaintext)
}

fn encrypt_with_salt(
    key: &SymmetricKey,
    salt: &[u8; SALT_LEN],
    aad: &Aad,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let okm = envelope_key(key, salt)?;
    let ct = gcm_seal(&okm, plaintext, aad.as_bytes())?;
    let mut out = Vec::with_capacity(1 + SALT_LEN + ct.len());
    out.push(ENVELOPE_V2);
    out.extend_from_slice(salt);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a v2 envelope made by [`encrypt`] with the same `key` and `aad`.
pub fn decrypt(key: &SymmetricKey, aad: &Aad, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if envelope.len() < 1 + SALT_LEN + TAG_LEN || envelope[0] != ENVELOPE_V2 {
        return Err(CryptoError::Envelope);
    }
    let okm = envelope_key(key, &envelope[1..1 + SALT_LEN])?;
    gcm_open(&okm, &envelope[1 + SALT_LEN..], aad.as_bytes())
}

/// Open a v2 envelope, or a v1 envelope ([`crate::aead::encrypt`]) made
/// before the data moved to suite 2. The version byte picks the format.
pub fn decrypt_any(key: &SymmetricKey, aad: &Aad, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
    match envelope.first() {
        Some(&ENVELOPE_V2) => decrypt(key, aad, envelope),
        Some(&crate::aead::ENVELOPE_V1) => crate::aead::decrypt_v1(key, aad, envelope),
        _ => Err(CryptoError::Envelope),
    }
}

/// Whether `envelope` is in the v1 format and should be re-sealed.
pub fn is_v1(envelope: &[u8]) -> bool {
    envelope.first() == Some(&crate::aead::ENVELOPE_V1)
}

// ---------------------------------------------------------------------------
// ML-KEM-1024
// ---------------------------------------------------------------------------

/// An ML-KEM-1024 key pair, kept as its 64-byte seed.
pub struct KemKeyPair {
    seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    dk: ml_kem::DecapsulationKey1024,
}

impl KemKeyPair {
    /// A fresh random key pair.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
        crate::random_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// The key pair FIPS 203 `ML-KEM.KeyGen_internal(d, z)` makes from
    /// `seed = d ‖ z`.
    pub fn from_seed(seed: &[u8; KEM_SEED_LEN]) -> Self {
        let dk = ml_kem::DecapsulationKey1024::from_seed((*seed).into());
        Self {
            seed: Zeroizing::new(*seed),
            dk,
        }
    }

    /// The seed, for wrapping.
    pub fn seed(&self) -> &[u8; KEM_SEED_LEN] {
        &self.seed
    }

    /// The encapsulation (public) key.
    pub fn public(&self) -> KemPublicKey {
        KemPublicKey(self.dk.encapsulation_key().clone())
    }

    /// Recover the shared secret from a ciphertext made for [`Self::public`].
    /// A wrong ciphertext gives a different secret (implicit rejection), so
    /// callers authenticate what they derive from it.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let ct: ml_kem::array::Array<u8, _> =
            ciphertext.try_into().map_err(|_| CryptoError::Envelope)?;
        let ct: ml_kem::Ciphertext<MlKem1024> = ct;
        let ss = self.dk.decapsulate(&ct);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        Ok(out)
    }
}

impl std::fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KemKeyPair").finish_non_exhaustive()
    }
}

/// An ML-KEM-1024 encapsulation key.
#[derive(Clone, PartialEq)]
pub struct KemPublicKey(EncapsulationKey1024);

impl KemPublicKey {
    /// Parse and validate the 1568-byte encoding (FIPS 203 input check).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr = bytes.try_into().map_err(|_| CryptoError::Key)?;
        EncapsulationKey1024::new(arr)
            .map(Self)
            .map_err(|_| CryptoError::Key)
    }

    /// The 1568-byte encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        use ml_kem::KeyExport;
        self.0.to_bytes().to_vec()
    }

    /// Make a fresh shared secret and its ciphertext for this key.
    pub fn encapsulate(&self) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        let mut m = Zeroizing::new([0u8; 32]);
        crate::random_bytes(m.as_mut());
        self.encapsulate_with(&m)
    }

    fn encapsulate_with(&self, m: &[u8; 32]) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
        let (ct, ss) = self.0.encapsulate_deterministic(&(*m).into());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        (ct.to_vec(), out)
    }
}

impl std::fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let h = sha384(&self.to_bytes());
        write!(
            f,
            "KemPublicKey({:02x}{:02x}{:02x}{:02x}…)",
            h[0], h[1], h[2], h[3]
        )
    }
}

/// Wrapping key and nonce for a sealed key.
fn sealed_key_kek(
    ss: &[u8; 32],
    ciphertext: &[u8],
    recipient: &KemPublicKey,
    context: &[u8],
) -> Result<Zeroizing<[u8; 44]>, CryptoError> {
    let mut info = Canon::new(&format!("{NAMESPACE}/sealed-key"));
    info.bytes(&sha384(ciphertext))
        .bytes(&sha384(&recipient.to_bytes()))
        .bytes(context);
    let mut okm = Zeroizing::new([0u8; 44]);
    hkdf(ss, &[], &info.finish(), okm.as_mut())?;
    Ok(okm)
}

/// Seal a 32-byte key to `recipient`, bound to `context`.
pub fn seal_key(
    recipient: &KemPublicKey,
    key: &SymmetricKey,
    context: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let (ct, ss) = recipient.encapsulate();
    let kek = sealed_key_kek(&ss, &ct, recipient, context)?;
    let wrapped = gcm_seal(&kek, key.as_bytes(), &[SEALED_KEY_V2])?;
    let mut out = Vec::with_capacity(SEALED_KEY_LEN);
    out.push(SEALED_KEY_V2);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

/// Open a key sealed by [`seal_key`] to `recipient` with the same `context`.
pub fn open_key(
    recipient: &KemKeyPair,
    sealed: &[u8],
    context: &[u8],
) -> Result<SymmetricKey, CryptoError> {
    if sealed.len() != SEALED_KEY_LEN || sealed[0] != SEALED_KEY_V2 {
        return Err(CryptoError::Envelope);
    }
    let ct = &sealed[1..1 + KEM_CIPHERTEXT_LEN];
    let ss = recipient.decapsulate(ct)?;
    let kek = sealed_key_kek(&ss, ct, &recipient.public(), context)?;
    let mut key = gcm_open(&kek, &sealed[1 + KEM_CIPHERTEXT_LEN..], &[SEALED_KEY_V2])?;
    let out = SymmetricKey::from_slice(&key);
    key.zeroize();
    out
}

// ---------------------------------------------------------------------------
// ML-DSA-87
// ---------------------------------------------------------------------------

/// An ML-DSA-87 signing key pair, kept as its 32-byte seed.
pub struct SigningKeyPair {
    seed: Zeroizing<[u8; DSA_SEED_LEN]>,
    sk: ml_dsa::SigningKey<MlDsa87>,
}

impl SigningKeyPair {
    /// A fresh random key pair.
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; DSA_SEED_LEN]);
        crate::random_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    /// The key pair FIPS 204 `ML-DSA.KeyGen_internal(ξ)` makes from `seed`.
    pub fn from_seed(seed: &[u8; DSA_SEED_LEN]) -> Self {
        let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*seed).into());
        Self {
            seed: Zeroizing::new(*seed),
            sk,
        }
    }

    /// The seed, for wrapping.
    pub fn seed(&self) -> &[u8; DSA_SEED_LEN] {
        &self.seed
    }

    /// The verifying (public) key.
    pub fn public(&self) -> VerifyingKey {
        use ml_dsa::Keypair;
        VerifyingKey(self.sk.verifying_key())
    }

    /// Sign `msg` under the context string `ctx` (at most 255 bytes) with
    /// FIPS 204 `ML-DSA.Sign` in its hedged form (fresh randomness each time).
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        crate::random_bytes(rnd.as_mut());
        self.sign_with(msg, ctx, &rnd)
    }

    /// `ML-DSA.Sign` with the given `rnd` (all zero = the deterministic variant).
    fn sign_with(&self, msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        // FIPS 204 Algorithm 2: M' = 0 ‖ |ctx| ‖ ctx ‖ M, then Sign_internal.
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| CryptoError::Signature)?;
        let sig = self
            .sk
            .expanded_key()
            .sign_internal(&[&[0, ctx_len], ctx, msg], &(*rnd).into());
        Ok(sig.encode().to_vec())
    }
}

impl std::fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyPair").finish_non_exhaustive()
    }
}

/// An ML-DSA-87 verifying key.
#[derive(Clone, PartialEq)]
pub struct VerifyingKey(ml_dsa::VerifyingKey<MlDsa87>);

impl VerifyingKey {
    /// Parse the 2592-byte encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let enc: &EncodedVerifyingKey<MlDsa87> = bytes.try_into().map_err(|_| CryptoError::Key)?;
        Ok(Self(ml_dsa::VerifyingKey::decode(enc)))
    }

    /// The 2592-byte encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().to_vec()
    }

    /// Check a signature made by [`SigningKeyPair::sign`] with the same `ctx`.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let sig =
            DsaSignature::<MlDsa87>::try_from(signature).map_err(|_| CryptoError::Signature)?;
        if self.0.verify_with_context(msg, ctx, &sig) {
            Ok(())
        } else {
            Err(CryptoError::Signature)
        }
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let h = sha384(&self.to_bytes());
        write!(
            f,
            "VerifyingKey({:02x}{:02x}{:02x}{:02x}…)",
            h[0], h[1], h[2], h[3]
        )
    }
}

// ---------------------------------------------------------------------------
// Account seed
// ---------------------------------------------------------------------------

/// The 32-byte secret an account's suite 2 key pairs come from.
pub struct AccountSeed(Zeroizing<[u8; 32]>);

impl AccountSeed {
    /// A fresh random seed.
    pub fn generate() -> Self {
        let mut s = Zeroizing::new([0u8; 32]);
        crate::random_bytes(s.as_mut());
        Self(s)
    }

    /// Wrap raw bytes (after unwrapping them with the account KEK).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The raw seed, for wrapping.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The account's ML-KEM-1024 key pair.
    pub fn kem(&self) -> Result<KemKeyPair, CryptoError> {
        let mut s = Zeroizing::new([0u8; KEM_SEED_LEN]);
        hkdf(self.0.as_ref(), &[], &label("account-kem"), s.as_mut())?;
        Ok(KemKeyPair::from_seed(&s))
    }

    /// The key that wraps vault keys an account seals to itself (suite 2
    /// personal vault). Only a holder of the seed can make or open them.
    pub fn self_seal_key(&self) -> Result<SymmetricKey, CryptoError> {
        let mut k = Zeroizing::new([0u8; 32]);
        hkdf(
            self.0.as_ref(),
            &[],
            &label("account-self-seal"),
            k.as_mut(),
        )?;
        Ok(SymmetricKey::from_bytes(*k))
    }

    /// The account's ML-DSA-87 signing key pair.
    pub fn signing(&self) -> Result<SigningKeyPair, CryptoError> {
        let mut s = Zeroizing::new([0u8; DSA_SEED_LEN]);
        hkdf(self.0.as_ref(), &[], &label("account-sign"), s.as_mut())?;
        Ok(SigningKeyPair::from_seed(&s))
    }
}

impl std::fmt::Debug for AccountSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountSeed(…)")
    }
}

// ---------------------------------------------------------------------------
// Account secret, identity and binding proof
// ---------------------------------------------------------------------------

/// What an account's wrapped private key holds: the suite 1 X25519 key and,
/// once the account has suite 2 keys, the [`AccountSeed`] after it.
///
/// Wrapped copies (password KEK, recovery KEK, local store) carry these bytes
/// as they are, so code that only re-wraps them never drops the seed:
///
/// ```text
/// suite 1 account: x25519 secret (32 B)
/// suite 2 account: x25519 secret (32 B) ‖ account seed (32 B)
/// ```
pub struct AccountSecret {
    /// The X25519 account key pair.
    pub key_pair: crate::keys::KeyPair,
    /// The suite 2 seed, if the account has one yet.
    pub seed: Option<AccountSeed>,
}

impl AccountSecret {
    /// Parse 32 bytes (suite 1 only) or 64 bytes (with the suite 2 seed).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            32 => Ok(Self {
                key_pair: crate::keys::KeyPair::from_secret_bytes(bytes)?,
                seed: None,
            }),
            64 => {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes[32..]);
                let out = Self {
                    key_pair: crate::keys::KeyPair::from_secret_bytes(&bytes[..32])?,
                    seed: Some(AccountSeed::from_bytes(seed)),
                };
                seed.zeroize();
                Ok(out)
            }
            _ => Err(CryptoError::Key),
        }
    }

    /// The bytes to wrap: 32 or 64, see the type docs.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(64));
        out.extend_from_slice(&self.key_pair.secret_bytes());
        if let Some(seed) = &self.seed {
            out.extend_from_slice(seed.as_bytes());
        }
        out
    }

    /// Add a fresh seed if there is none. Returns whether it added one.
    pub fn ensure_seed(&mut self) -> bool {
        if self.seed.is_some() {
            return false;
        }
        self.seed = Some(AccountSeed::generate());
        true
    }

    /// Wrap under `kek` with the AAD of that copy
    /// ([`Aad::account_private_key`] or [`Aad::recovery_private_key`]).
    pub fn wrap(&self, kek: &SymmetricKey, aad: &Aad) -> Result<String, CryptoError> {
        crate::aead::encrypt_b64(kek, aad, &self.to_bytes())
    }

    /// Unwrap a copy made by [`Self::wrap`], or a suite 1 copy made by
    /// [`crate::aead::wrap_key`].
    pub fn unwrap(kek: &SymmetricKey, aad: &Aad, wrapped: &str) -> Result<Self, CryptoError> {
        let bytes = Zeroizing::new(crate::aead::decrypt_b64(kek, aad, wrapped)?);
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSecret")
            .field("suite2", &self.seed.is_some())
            .finish_non_exhaustive()
    }
}

const ACCOUNT_BINDING: &str = "labterm/v2/account-binding";
const ACCOUNT_FINGERPRINT: &str = "labterm/v2/account-fingerprint";

/// An account's full public identity: the suite 1 keys members pin today and
/// the suite 2 keys bound to them.
#[derive(Clone, PartialEq)]
pub struct AccountIdentity2 {
    /// Suite 1 identity (X25519 + Ed25519).
    pub suite1: crate::signing::AccountIdentity,
    /// ML-KEM-1024 encapsulation key.
    pub kem: KemPublicKey,
    /// ML-DSA-87 verifying key.
    pub sign: VerifyingKey,
}

impl AccountIdentity2 {
    fn canon(&self, label: &str, user_id: Option<&str>) -> Vec<u8> {
        let mut c = Canon::new(label);
        if let Some(u) = user_id {
            c.str(u);
        }
        c.fixed(&self.suite1.box_public)
            .fixed(&self.suite1.sign_public)
            .bytes(&self.kem.to_bytes())
            .bytes(&self.sign.to_bytes());
        c.finish()
    }

    /// SHA-384 over all four public keys, under its own label.
    pub fn fingerprint(&self) -> [u8; 48] {
        sha384(&self.canon(ACCOUNT_FINGERPRINT, None))
    }

    /// First 160 bits of the fingerprint as ten groups of four hex digits.
    pub fn short_fingerprint(&self) -> String {
        self.fingerprint()[..20]
            .chunks(2)
            .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The fingerprint as lowercase hex, for storage and comparison.
    pub fn fingerprint_hex(&self) -> String {
        self.fingerprint()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Check both halves of a binding proof from [`AccountSuite2::binding_proof`]:
    /// the suite 1 key holder and the suite 2 key holder both bound these keys
    /// to `user_id`.
    pub fn verify_binding(&self, user_id: &str, proof: &BindingProof) -> Result<(), CryptoError> {
        let msg = self.canon(ACCOUNT_BINDING, Some(user_id));
        self.suite1.verify(&msg, &proof.ed25519)?;
        self.sign
            .verify(&msg, ACCOUNT_BINDING.as_bytes(), &proof.ml_dsa)
    }
}

impl std::fmt::Debug for AccountIdentity2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AccountIdentity2({})", self.short_fingerprint())
    }
}

/// Signatures by both the Ed25519 and the ML-DSA-87 account key over the
/// account id and all four public keys.
#[derive(Clone)]
pub struct BindingProof {
    /// Ed25519 signature (64 B).
    pub ed25519: [u8; crate::signing::SIGNATURE_LEN],
    /// ML-DSA-87 signature (4627 B).
    pub ml_dsa: Vec<u8>,
}

/// An account's suite 2 keys, with the suite 1 signer they are bound to.
pub struct AccountSuite2 {
    signer: crate::signing::AccountSigner,
    /// ML-KEM-1024 key pair.
    pub kem: KemKeyPair,
    /// ML-DSA-87 key pair.
    pub signing: SigningKeyPair,
}

impl AccountSuite2 {
    /// Derive everything from an account secret that has a seed.
    pub fn derive(secret: &AccountSecret) -> Result<Self, CryptoError> {
        let seed = secret.seed.as_ref().ok_or(CryptoError::Key)?;
        Ok(Self {
            signer: crate::signing::AccountSigner::derive(&secret.key_pair)?,
            kem: seed.kem()?,
            signing: seed.signing()?,
        })
    }

    /// The public identity.
    pub fn identity(&self) -> AccountIdentity2 {
        AccountIdentity2 {
            suite1: *self.signer.identity(),
            kem: self.kem.public(),
            sign: self.signing.public(),
        }
    }

    /// Proof for publishing the suite 2 keys of `user_id`.
    pub fn binding_proof(&self, user_id: &str) -> Result<BindingProof, CryptoError> {
        let msg = self.identity().canon(ACCOUNT_BINDING, Some(user_id));
        Ok(BindingProof {
            ed25519: self.signer.sign(&msg),
            ml_dsa: self.signing.sign(&msg, ACCOUNT_BINDING.as_bytes())?,
        })
    }
}

impl std::fmt::Debug for AccountSuite2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AccountSuite2({:?})", self.identity())
    }
}

#[cfg(test)]
mod tests;
