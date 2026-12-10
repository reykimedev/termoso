use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn purpose(name: &str) -> Purpose {
    match name {
        "local-secrets" => Purpose::LocalSecrets,
        "web-lock" => Purpose::WebLock,
        "backup" => Purpose::Backup,
        other => panic!("unknown purpose {other}"),
    }
}

#[test]
fn matches_python_reference_vectors() {
    // Made with Python `cryptography` (PBKDF2HMAC, HKDF) and `argon2-cffi` by
    // make_vectors.py. Changing the derivation breaks stored data.
    let vectors = include_str!("vectors.txt");
    let mut seen = 0;
    for line in vectors.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 11, "bad vector line: {line}");
        let password = unhex(f[1]);
        let salts = PasswordSalts {
            pbkdf2: unhex(f[2]).try_into().unwrap(),
            argon2: unhex(f[3]).try_into().unwrap(),
        };
        let params = PasswordKdfParams {
            pbkdf2_iterations: f[4].parse().unwrap(),
            argon2_m_cost: f[5].parse().unwrap(),
            argon2_t_cost: f[6].parse().unwrap(),
            argon2_p_cost: f[7].parse().unwrap(),
        };
        let a = pbkdf2(&password, &salts.pbkdf2, params.pbkdf2_iterations).unwrap();
        assert_eq!(hex(a.as_ref()), f[8], "PBKDF2 for {}", f[0]);
        let b = argon2id(&password, &salts.argon2, &params).unwrap();
        assert_eq!(hex(b.as_ref()), f[9], "Argon2id for {}", f[0]);
        let key = derive(&password, &salts, &params, purpose(f[0])).unwrap();
        assert_eq!(hex(key.as_bytes()), f[10], "key for {}", f[0]);
        seen += 1;
    }
    assert_eq!(seen, 3);
}

#[test]
fn purposes_are_domain_separated() {
    let a = [1u8; PBKDF2_OUT_LEN];
    let b = [2u8; ARGON2_OUT_LEN];
    let salt = [3u8; PBKDF2_SALT_LEN];
    let keys: Vec<_> = [Purpose::LocalSecrets, Purpose::WebLock, Purpose::Backup]
        .into_iter()
        .map(|p| combine(&a, &b, &salt, p).unwrap())
        .collect();
    assert_ne!(keys[0].as_bytes(), keys[1].as_bytes());
    assert_ne!(keys[0].as_bytes(), keys[2].as_bytes());
    assert_ne!(keys[1].as_bytes(), keys[2].as_bytes());
}

#[test]
fn both_halves_count() {
    let a = [1u8; PBKDF2_OUT_LEN];
    let b = [2u8; ARGON2_OUT_LEN];
    let salt = [3u8; PBKDF2_SALT_LEN];
    let base = combine(&a, &b, &salt, Purpose::Backup).unwrap();
    let mut a2 = a;
    a2[63] ^= 1;
    let mut b2 = b;
    b2[0] ^= 1;
    let mut salt2 = salt;
    salt2[5] ^= 1;
    for other in [
        combine(&a2, &b, &salt, Purpose::Backup).unwrap(),
        combine(&a, &b2, &salt, Purpose::Backup).unwrap(),
        combine(&a, &b, &salt2, Purpose::Backup).unwrap(),
    ] {
        assert_ne!(base.as_bytes(), other.as_bytes());
    }
}

#[test]
fn default_params_pass_the_check() {
    PasswordKdfParams::default().check().unwrap();
}

#[test]
fn check_rejects_costs_out_of_range() {
    let ok = PasswordKdfParams::default();
    let bad = [
        PasswordKdfParams {
            pbkdf2_iterations: MIN_PBKDF2_ITERATIONS - 1,
            ..ok
        },
        PasswordKdfParams {
            pbkdf2_iterations: MAX_PBKDF2_ITERATIONS + 1,
            ..ok
        },
        PasswordKdfParams {
            argon2_m_cost: MIN_ARGON2_M_COST - 1,
            ..ok
        },
        PasswordKdfParams {
            argon2_m_cost: MAX_ARGON2_M_COST + 1,
            ..ok
        },
        PasswordKdfParams {
            argon2_t_cost: 0,
            ..ok
        },
        PasswordKdfParams {
            argon2_t_cost: MAX_ARGON2_T_COST + 1,
            ..ok
        },
        PasswordKdfParams {
            argon2_p_cost: 0,
            ..ok
        },
        PasswordKdfParams {
            argon2_p_cost: MAX_ARGON2_P_COST + 1,
            ..ok
        },
    ];
    for params in bad {
        assert!(params.check().is_err(), "{params:?} passed");
        // `derive` checks before doing any work.
        assert!(derive(b"pw", &PasswordSalts::generate(), &params, Purpose::Backup).is_err());
    }
    assert!(pbkdf2(b"pw", &[0; PBKDF2_SALT_LEN], 1).is_err());
}

#[test]
fn salts_are_random() {
    let a = PasswordSalts::generate();
    let b = PasswordSalts::generate();
    assert_ne!(a, b);
}

/// Cross-check the PBKDF2 half against AWS-LC, a FIPS 140-3 validated module.
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn pbkdf2_matches_aws_lc() {
    use std::num::NonZeroU32;

    let salt = [0x42u8; PBKDF2_SALT_LEN];
    let ours = pbkdf2(
        b"correct horse battery staple",
        &salt,
        MIN_PBKDF2_ITERATIONS,
    )
    .unwrap();
    let mut theirs = [0u8; PBKDF2_OUT_LEN];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512,
        NonZeroU32::new(MIN_PBKDF2_ITERATIONS).unwrap(),
        &salt,
        b"correct horse battery staple",
        &mut theirs,
    );
    assert_eq!(*ours, theirs);
}

#[test]
fn salts_from_slices_checks_lengths() {
    let s = PasswordSalts::generate();
    assert_eq!(PasswordSalts::from_slices(&s.pbkdf2, &s.argon2).unwrap(), s);
    assert!(PasswordSalts::from_slices(&s.pbkdf2[1..], &s.argon2).is_err());
    assert!(PasswordSalts::from_slices(&s.pbkdf2, &[0; 8]).is_err());
}
