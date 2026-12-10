use super::*;

fn register(server: &Server, user: &str, pw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (req, st) = client_registration_start(pw).unwrap();
    let resp = server.registration_start(user, &req).unwrap();
    let out = client_registration_finish(st, pw, user, &resp).unwrap();
    let record = Server::registration_finish(&out.upload_b64).unwrap();
    (record, out.export_key.to_vec())
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ksf_matches_python_reference() {
    // Made with Python `cryptography` and `argon2-cffi` (make_vectors.py --opaque-ksf).
    let line = include_str!("ksf_vector.txt").trim();
    let (input, expected) = line.split_once(' ').unwrap();
    let mut out = [0u8; 48];
    CombinedKsf::stretch(&unhex(input), &mut out).unwrap();
    assert_eq!(out.to_vec(), unhex(expected));
}

#[test]
fn full_flow_and_export_key_stability() {
    let server = Server::generate();
    let server = Server::from_bytes(&server.to_bytes()).unwrap();
    let (record, export_at_reg) = register(&server, "alice@example.com", b"correct horse");
    assert_eq!(export_at_reg.len(), 48);

    let (req, st) = client_login_start(b"correct horse").unwrap();
    let (resp, sstate) = server
        .login_start("alice@example.com", Some(&record), &req)
        .unwrap();
    let out = client_login_finish(st, b"correct horse", "alice@example.com", &resp).unwrap();
    let sk = Server::login_finish("alice@example.com", &sstate, &out.finalization_b64).unwrap();
    assert_eq!(sk.as_slice(), out.session_key.as_slice());
    assert_eq!(out.export_key.as_slice(), export_at_reg.as_slice());
}

#[test]
fn wrong_password_fails_on_client() {
    let server = Server::generate();
    let (record, _) = register(&server, "bob", b"pw1");
    let (req, st) = client_login_start(b"pw2").unwrap();
    let (resp, _) = server.login_start("bob", Some(&record), &req).unwrap();
    assert!(client_login_finish(st, b"pw2", "bob", &resp).is_err());
}

#[test]
fn unknown_user_gets_fake_response() {
    let server = Server::generate();
    let (req, st) = client_login_start(b"pw").unwrap();
    let (resp, _) = server.login_start("ghost", None, &req).unwrap();
    assert!(client_login_finish(st, b"pw", "ghost", &resp).is_err());
}

#[test]
fn suites_do_not_mix() {
    // A suite 1 server setup, record or request is not a suite 2 one, and the other way round.
    let s1 = crate::opaque::Server::generate();
    assert!(Server::from_bytes(&s1.to_bytes()).is_err());
    let s2 = Server::generate();
    assert!(crate::opaque::Server::from_bytes(&s2.to_bytes()).is_err());

    let (req1, _) = crate::opaque::client_login_start(b"pw").unwrap();
    assert!(s2.login_start("carol", None, &req1).is_err());
    let (req2, _) = client_login_start(b"pw").unwrap();
    assert!(s1.login_start("carol", None, &req2).is_err());

    let (record2, _) = register(&s2, "carol", b"pw");
    let (req1, _) = crate::opaque::client_login_start(b"pw").unwrap();
    assert!(s1.login_start("carol", Some(&record2), &req1).is_err());
}

#[test]
fn identities_are_bound() {
    let server = Server::generate();
    let (record, _) = register(&server, "dave", b"pw");
    let (req, st) = client_login_start(b"pw").unwrap();
    let (resp, _) = server.login_start("dave", Some(&record), &req).unwrap();
    // The same password, but the client believes it is someone else.
    assert!(client_login_finish(st, b"pw", "mallory", &resp).is_err());
}

#[test]
fn account_kek_is_hkdf_sha384_of_the_export_key() {
    let server = Server::generate();
    let (_, export_key) = register(&server, "erin", b"pw");
    let kek = account_kek(&export_key).unwrap();
    let mut want = [0u8; 32];
    crate::suite2::hkdf(&export_key, &[], b"labterm/v2/account-kek", &mut want).unwrap();
    assert_eq!(kek.as_bytes(), &want);
    // Not the suite 1 KEK of the same bytes.
    let v1 = crate::kdf::derive_key(&export_key, crate::kdf::Label::AccountKek).unwrap();
    assert_ne!(kek.as_bytes(), v1.as_bytes());
}
