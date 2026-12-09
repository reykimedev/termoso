use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn aad() -> Aad {
    Aad::entity("host", "h1")
}

// --- primitives ---------------------------------------------------------

#[test]
fn sha384_matches_fips_180_vector() {
    // FIPS 180-4 example "abc".
    assert_eq!(
        hex(&sha384(b"abc")),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7"
    );
}

#[test]
fn hkdf_sha384_matches_reference() {
    // RFC 5869 test case 1 inputs, SHA-384 output, from `openssl kdf` and Python's hmac.
    let ikm = [0x0b; 22];
    let salt: Vec<u8> = (0x00..=0x0c).collect();
    let info: Vec<u8> = (0xf0..=0xf9).collect();
    let mut okm = [0u8; 42];
    hkdf(&ikm, &salt, &info, &mut okm).unwrap();
    assert_eq!(
        hex(&okm),
        "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f7\
         48b6457763e4f0204fc5"
    );
}

// --- envelopes ----------------------------------------------------------

#[test]
fn envelope_round_trip() {
    let key = SymmetricKey::generate();
    let env = encrypt(&key, &aad(), b"secret host").unwrap();
    assert_eq!(env[0], ENVELOPE_V2);
    assert_eq!(env.len(), 1 + SALT_LEN + 11 + TAG_LEN);
    assert_eq!(decrypt(&key, &aad(), &env).unwrap(), b"secret host");
}

#[test]
fn envelope_salts_differ() {
    let key = SymmetricKey::generate();
    let a = encrypt(&key, &aad(), b"x").unwrap();
    let b = encrypt(&key, &aad(), b"x").unwrap();
    assert_ne!(a, b);
}

#[test]
fn envelope_rejects_wrong_key_aad_tamper_and_version() {
    let key = SymmetricKey::generate();
    let env = encrypt(&key, &aad(), b"secret").unwrap();

    assert!(decrypt(&SymmetricKey::generate(), &aad(), &env).is_err());
    assert!(decrypt(&key, &Aad::entity("host", "h2"), &env).is_err());

    for i in [1, 1 + SALT_LEN, env.len() - 1] {
        let mut bad = env.clone();
        bad[i] ^= 1;
        assert!(decrypt(&key, &aad(), &bad).is_err(), "byte {i}");
    }

    let mut v1 = env.clone();
    v1[0] = crate::aead::ENVELOPE_V1;
    assert!(matches!(
        decrypt(&key, &aad(), &v1),
        Err(CryptoError::Envelope)
    ));
    assert!(matches!(
        decrypt(&key, &aad(), &env[..1 + SALT_LEN + TAG_LEN - 1]),
        Err(CryptoError::Envelope)
    ));
}

#[test]
fn envelope_format_is_stable() {
    // Pins the v2 layout and derivation: changing either breaks stored data.
    let key = SymmetricKey::from_bytes([7; 32]);
    let env = encrypt_with_salt(&key, &[9; SALT_LEN], &aad(), b"labterm").unwrap();
    // Made independently with Python `cryptography` (HKDF + AESGCM).
    assert_eq!(hex(&env), include_str!("vectors/envelope.hex").trim());
    assert_eq!(decrypt(&key, &aad(), &env).unwrap(), b"labterm");
}

// --- ML-KEM-1024 --------------------------------------------------------

#[test]
fn kem_sizes_and_round_trip() {
    let kp = KemKeyPair::generate();
    let pk = kp.public();
    assert_eq!(pk.to_bytes().len(), KEM_PUBLIC_LEN);
    let (ct, ss) = pk.encapsulate();
    assert_eq!(ct.len(), KEM_CIPHERTEXT_LEN);
    assert_eq!(*kp.decapsulate(&ct).unwrap(), *ss);
    assert!(kp.decapsulate(&ct[1..]).is_err());
}

#[test]
fn kem_from_seed_is_deterministic() {
    let a = KemKeyPair::from_seed(&[1; KEM_SEED_LEN]);
    let b = KemKeyPair::from_seed(&[1; KEM_SEED_LEN]);
    let c = KemKeyPair::from_seed(&[2; KEM_SEED_LEN]);
    assert_eq!(a.public().to_bytes(), b.public().to_bytes());
    assert_ne!(a.public().to_bytes(), c.public().to_bytes());
    assert_eq!(
        KemPublicKey::from_bytes(&a.public().to_bytes()).unwrap(),
        a.public()
    );
}

#[test]
fn kem_public_key_input_check() {
    // FIPS 203 7.2: coefficients must be below q. 0xff.. encodes 4095 > 3328.
    let mut bytes = KemKeyPair::generate().public().to_bytes();
    bytes[0] = 0xff;
    bytes[1] = 0xff;
    assert!(KemPublicKey::from_bytes(&bytes).is_err());
    assert!(KemPublicKey::from_bytes(&bytes[..100]).is_err());
}

#[test]
fn kem_wrong_ciphertext_gives_other_secret() {
    let kp = KemKeyPair::generate();
    let (mut ct, ss) = kp.public().encapsulate();
    ct[5] ^= 1;
    assert_ne!(*kp.decapsulate(&ct).unwrap(), *ss);
}

// --- sealed keys --------------------------------------------------------

#[test]
fn sealed_key_round_trip() {
    let kp = KemKeyPair::generate();
    let key = SymmetricKey::generate();
    let sealed = seal_key(&kp.public(), &key, b"vault:v1").unwrap();
    assert_eq!(sealed.len(), SEALED_KEY_LEN);
    let opened = open_key(&kp, &sealed, b"vault:v1").unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
}

#[test]
fn sealed_key_is_bound_to_context_recipient_and_bytes() {
    let kp = KemKeyPair::generate();
    let key = SymmetricKey::generate();
    let sealed = seal_key(&kp.public(), &key, b"vault:v1").unwrap();

    assert!(open_key(&kp, &sealed, b"vault:v2").is_err());
    assert!(open_key(&KemKeyPair::generate(), &sealed, b"vault:v1").is_err());
    for i in [0, 1, KEM_CIPHERTEXT_LEN, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        assert!(open_key(&kp, &bad, b"vault:v1").is_err(), "byte {i}");
    }
    assert!(open_key(&kp, &sealed[..sealed.len() - 1], b"vault:v1").is_err());
}

// --- ML-DSA-87 ----------------------------------------------------------

#[test]
fn dsa_sizes_and_round_trip() {
    let kp = SigningKeyPair::generate();
    let vk = kp.public();
    assert_eq!(vk.to_bytes().len(), DSA_PUBLIC_LEN);
    let sig = kp.sign(b"log entry", b"labterm/v2/memberlog").unwrap();
    assert_eq!(sig.len(), DSA_SIGNATURE_LEN);
    vk.verify(b"log entry", b"labterm/v2/memberlog", &sig)
        .unwrap();
    let vk2 = VerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
    vk2.verify(b"log entry", b"labterm/v2/memberlog", &sig)
        .unwrap();
}

#[test]
fn dsa_rejects_wrong_message_context_key_and_tamper() {
    let kp = SigningKeyPair::generate();
    let vk = kp.public();
    let sig = kp.sign(b"m", b"ctx").unwrap();
    assert!(vk.verify(b"n", b"ctx", &sig).is_err());
    assert!(vk.verify(b"m", b"other", &sig).is_err());
    assert!(
        SigningKeyPair::generate()
            .public()
            .verify(b"m", b"ctx", &sig)
            .is_err()
    );
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(vk.verify(b"m", b"ctx", &bad).is_err());
    assert!(vk.verify(b"m", b"ctx", &sig[1..]).is_err());
    assert!(kp.sign(b"m", &[0; 256]).is_err());
}

#[test]
fn dsa_signing_is_hedged() {
    let kp = SigningKeyPair::generate();
    assert_ne!(kp.sign(b"m", b"").unwrap(), kp.sign(b"m", b"").unwrap());
}

#[test]
fn dsa_message_encoding_is_fips_204_sign() {
    // With rnd = 0, ML-DSA.Sign is the deterministic variant, which the crate
    // implements itself: same bytes means our M' framing is FIPS 204's.
    let kp = SigningKeyPair::from_seed(&[3; DSA_SEED_LEN]);
    let ours = kp.sign_with(b"msg", b"ctx", &[0; 32]).unwrap();
    let theirs = kp
        .sk
        .expanded_key()
        .sign_deterministic(b"msg", b"ctx")
        .unwrap()
        .encode()
        .to_vec();
    assert_eq!(ours, theirs);
}

// --- account seed -------------------------------------------------------

#[test]
fn account_seed_derives_stable_distinct_keys() {
    let seed = AccountSeed::from_bytes([42; 32]);
    let kem = seed.kem().unwrap();
    let sign = seed.signing().unwrap();
    assert_eq!(kem.public(), seed.kem().unwrap().public());
    assert_eq!(sign.public(), seed.signing().unwrap().public());
    assert_ne!(
        AccountSeed::from_bytes([43; 32]).kem().unwrap().public(),
        kem.public()
    );
    // Pins the derivation labels: changing them changes every account's keys.
    let pins = include_str!("vectors/account.sha384");
    let mut lines = pins.lines();
    assert_eq!(
        hex(&sha384(&kem.public().to_bytes())),
        lines.next().unwrap()
    );
    assert_eq!(
        hex(&sha384(&sign.public().to_bytes())),
        lines.next().unwrap()
    );
}

// --- cross-checks against aws-lc-rs (FIPS 140-3 validated AWS-LC) --------

#[cfg(not(target_arch = "wasm32"))]
mod aws_lc {
    use super::*;
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024};
    use aws_lc_rs::signature::{
        KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
    };

    #[test]
    fn kem_ours_encapsulates_to_aws_lc() {
        let dk = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let ek = dk.encapsulation_key().unwrap();
        let pk = KemPublicKey::from_bytes(ek.key_bytes().unwrap().as_ref()).unwrap();
        let (ct, ss) = pk.encapsulate();
        let theirs = dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap();
        assert_eq!(theirs.as_ref(), ss.as_slice());
    }

    #[test]
    fn kem_aws_lc_encapsulates_to_ours() {
        let kp = KemKeyPair::generate();
        let ek = EncapsulationKey::new(&ML_KEM_1024, &kp.public().to_bytes()).unwrap();
        let (ct, ss) = ek.encapsulate().unwrap();
        let ours = kp.decapsulate(ct.as_ref()).unwrap();
        assert_eq!(ours.as_slice(), ss.as_ref());
    }

    #[test]
    fn dsa_keygen_from_seed_matches_aws_lc() {
        for b in [0u8, 1, 0x5a, 0xff] {
            let seed = [b; DSA_SEED_LEN];
            let theirs = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed).unwrap();
            let ours = SigningKeyPair::from_seed(&seed);
            assert_eq!(ours.public().to_bytes(), theirs.public_key().as_ref());
        }
    }

    #[test]
    fn dsa_signatures_verify_both_ways() {
        let seed = [9; DSA_SEED_LEN];
        let theirs = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &seed).unwrap();
        let ours = SigningKeyPair::from_seed(&seed);

        // aws-lc-rs signs with an empty context string.
        let mut sig = vec![0; DSA_SIGNATURE_LEN];
        let n = theirs.sign(b"release manifest", &mut sig).unwrap();
        ours.public()
            .verify(b"release manifest", b"", &sig[..n])
            .unwrap();

        let mine = ours.sign(b"release manifest", b"").unwrap();
        UnparsedPublicKey::new(&ML_DSA_87, ours.public().to_bytes())
            .verify(b"release manifest", &mine)
            .unwrap();
    }
}

// --- speed (run with --ignored --nocapture) -----------------------------

#[test]
#[ignore = "benchmark"]
fn speed() {
    use std::time::Instant;
    fn time(name: &str, n: u32, mut f: impl FnMut()) {
        let t = Instant::now();
        for _ in 0..n {
            f();
        }
        println!(
            "{name}: {:.3} ms",
            t.elapsed().as_secs_f64() * 1e3 / f64::from(n)
        );
    }
    let kem = KemKeyPair::generate();
    let pk = kem.public();
    let (ct, _) = pk.encapsulate();
    let dsa = SigningKeyPair::generate();
    let vk = dsa.public();
    let sig = dsa.sign(b"m", b"").unwrap();
    let key = SymmetricKey::generate();
    let row = vec![0u8; 1024];
    let env = encrypt(&key, &aad(), &row).unwrap();

    time("ml-kem-1024 keygen", 200, || drop(KemKeyPair::generate()));
    time("ml-kem-1024 encapsulate", 200, || drop(pk.encapsulate()));
    time("ml-kem-1024 decapsulate", 200, || {
        drop(kem.decapsulate(&ct))
    });
    time("ml-dsa-87 keygen", 100, || drop(SigningKeyPair::generate()));
    time("ml-dsa-87 sign", 100, || drop(dsa.sign(b"m", b"")));
    time("ml-dsa-87 verify", 100, || {
        vk.verify(b"m", b"", &sig).unwrap()
    });
    time("aes-256-gcm v2 encrypt 1 KiB", 2000, || {
        drop(encrypt(&key, &aad(), &row))
    });
    time("aes-256-gcm v2 decrypt 1 KiB", 2000, || {
        drop(decrypt(&key, &aad(), &env))
    });
}

// --- account secret and binding -----------------------------------------

#[test]
fn account_secret_round_trips_with_and_without_seed() {
    let kek = SymmetricKey::generate();
    let aad = Aad::account_private_key();
    let kp = crate::keys::KeyPair::generate();

    // A suite 1 copy made the old way still opens.
    let old =
        crate::aead::wrap_key(&kek, &aad, &SymmetricKey::from_bytes(kp.secret_bytes())).unwrap();
    let mut s = AccountSecret::unwrap(&kek, &aad, &old).unwrap();
    assert!(s.seed.is_none());
    assert_eq!(s.to_bytes().len(), 32);
    assert_eq!(s.key_pair.public_bytes(), kp.public_bytes());

    assert!(s.ensure_seed());
    assert!(!s.ensure_seed());
    let wrapped = s.wrap(&kek, &aad).unwrap();
    let back = AccountSecret::unwrap(&kek, &aad, &wrapped).unwrap();
    assert_eq!(back.to_bytes().len(), 64);
    assert_eq!(back.key_pair.public_bytes(), kp.public_bytes());
    assert_eq!(
        back.seed.unwrap().as_bytes(),
        s.seed.as_ref().unwrap().as_bytes()
    );

    // Old clients unwrap with `unwrap_key`, which refuses 64 bytes instead of
    // silently cutting the seed off.
    assert!(crate::aead::unwrap_key(&kek, &aad, &wrapped).is_err());
    assert!(AccountSecret::from_bytes(&[1; 33]).is_err());
}

#[test]
fn binding_proof_verifies_and_binds_everything() {
    let mut s = AccountSecret {
        key_pair: crate::keys::KeyPair::generate(),
        seed: None,
    };
    assert!(AccountSuite2::derive(&s).is_err());
    s.ensure_seed();
    let a = AccountSuite2::derive(&s).unwrap();
    let id = a.identity();
    let proof = a.binding_proof("user-1").unwrap();
    id.verify_binding("user-1", &proof).unwrap();
    assert!(id.verify_binding("user-2", &proof).is_err());

    // Each half alone is not enough, and keys can't be swapped in.
    let mut bad = proof.clone();
    bad.ed25519[0] ^= 1;
    assert!(id.verify_binding("user-1", &bad).is_err());
    let mut bad = proof.clone();
    bad.ml_dsa[0] ^= 1;
    assert!(id.verify_binding("user-1", &bad).is_err());
    let mut other = s.seed.take();
    s.ensure_seed();
    let b = AccountSuite2::derive(&s).unwrap().identity();
    let mut swapped = id.clone();
    swapped.kem = b.kem.clone();
    assert!(swapped.verify_binding("user-1", &proof).is_err());
    assert_ne!(swapped.fingerprint(), id.fingerprint());
    let mut swapped = id.clone();
    swapped.sign = b.sign.clone();
    assert!(swapped.verify_binding("user-1", &proof).is_err());

    // Same secret, same identity.
    s.seed = other.take();
    assert_eq!(AccountSuite2::derive(&s).unwrap().identity(), id);
    assert_eq!(id.short_fingerprint().len(), 10 * 4 + 9);
    assert_eq!(id.fingerprint_hex().len(), 96);
}
