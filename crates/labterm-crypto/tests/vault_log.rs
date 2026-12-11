//! Team vault keys on the collection machinery (docs/decisions/0004-team-vault-key-log.md):
//! a membership log with `KeyScope::vault` and scoped-key envelopes from its managers.
//! These tests pin down that the existing formats already do what the record relies on,
//! before server and client code depend on it. No format changes here.

use labterm_crypto::grant::{
    KeyScope, open_scoped_key, open_scoped_key_v2, seal_scoped_key, seal_scoped_key_v2,
};
use labterm_crypto::keys::{KeyPair, SymmetricKey};
use labterm_crypto::memberlog::{
    LogBody, LogEntry, LogSigner, LogState, Mode, Suite2Keys, verify_log,
};
use labterm_crypto::sealed;
use labterm_crypto::signing::AccountSigner;
use labterm_crypto::suite2::{AccountSecret, AccountSeed, AccountSuite2};

const VAULT: &str = "vault-1";

struct Account {
    secret: AccountSecret,
    suite1: AccountSigner,
    suite2: AccountSuite2,
}

impl Account {
    fn new() -> Self {
        let secret = AccountSecret {
            key_pair: KeyPair::generate(),
            seed: Some(AccountSeed::generate()),
        };
        Self {
            suite1: AccountSigner::derive(&secret.key_pair).unwrap(),
            suite2: AccountSuite2::derive(&secret).unwrap(),
            secret,
        }
    }

    fn signer(&self) -> LogSigner<'_> {
        LogSigner {
            suite1: &self.suite1,
            suite2: Some(&self.suite2.signing),
        }
    }

    fn keys(&self) -> Suite2Keys {
        Suite2Keys::of(&self.suite2.identity())
    }

    fn x25519(&self) -> crypto_box::PublicKey {
        crypto_box::PublicKey::from(self.secret.key_pair.public_bytes())
    }
}

fn vault() -> KeyScope {
    KeyScope::vault(VAULT)
}

/// Adoption as the record describes it, suite 2: alice (a manager) creates the vault's log,
/// names bob, switches the log to ML-DSA-87, seals the vault's *current* key at log version 1
/// (the proof), then rotates to version 2 with a fresh key.
struct Adopted {
    log: Vec<LogEntry>,
    state: LogState,
    alice: Account,
    bob: Account,
    old_key: SymmetricKey,
    proof_for_bob: String,
    new_key: SymmetricKey,
    new_for_bob: String,
}

/// alice creates a log for the vault, names bob and gives both suite 2 keys.
fn log_for(alice: &Account, bob: &Account) -> (Vec<LogEntry>, LogState) {
    let (e0, mut st) = LogState::create(vault(), "alice", &alice.suite1).unwrap();
    let mut log = vec![e0];
    log.push(
        st.append(
            "alice",
            &alice.suite1,
            LogBody::AddMember {
                user_id: "bob".into(),
                identity: *bob.suite1.identity(),
                mode: Mode::Edit,
            },
        )
        .unwrap(),
    );
    log.push(
        st.switch_to_suite2("alice", alice.signer(), &alice.suite2.identity())
            .unwrap(),
    );
    log.push(
        st.append_with(
            "alice",
            alice.signer(),
            LogBody::SetSuite2Keys {
                user_id: "bob".into(),
                keys: bob.keys(),
            },
        )
        .unwrap(),
    );
    (log, st)
}

fn adopt() -> Adopted {
    let (alice, bob) = (Account::new(), Account::new());
    let old_key = SymmetricKey::generate();
    let (mut log, mut st) = log_for(&alice, &bob);
    assert_eq!(st.version(), 1);
    let proof_for_bob = seal_scoped_key_v2(
        &alice.suite2.signing,
        &bob.suite2.kem.public(),
        &vault(),
        1,
        &old_key,
    )
    .unwrap();
    let new_key = SymmetricKey::generate();
    log.push(
        st.append_with(
            "alice",
            alice.signer(),
            LogBody::Rotate {
                version: 2,
                rows: vec![],
            },
        )
        .unwrap(),
    );
    let new_for_bob = seal_scoped_key_v2(
        &alice.suite2.signing,
        &bob.suite2.kem.public(),
        &vault(),
        2,
        &new_key,
    )
    .unwrap();
    Adopted {
        log,
        state: st,
        alice,
        bob,
        old_key,
        proof_for_bob,
        new_key,
        new_for_bob,
    }
}

/// What bob's client does: verify the log, take the manager's ML-DSA-87 key from it, check the
/// proof against the key it holds, then open the current key.
fn bob_accepts(a: &Adopted, log: &[LogEntry], proof: &str, current: &str) -> Option<SymmetricKey> {
    let st = verify_log(&vault(), log, None, None).ok()?;
    let manager = st.members().get("alice").filter(|m| m.manager)?;
    let verifying = manager.suite2.as_ref()?.verifying_key().ok()?;
    let proof = open_scoped_key_v2(&a.bob.suite2.kem, &verifying, &vault(), 1, proof).ok()?;
    if proof.as_bytes() != a.old_key.as_bytes() {
        return None;
    }
    open_scoped_key_v2(
        &a.bob.suite2.kem,
        &verifying,
        &vault(),
        st.version(),
        current,
    )
    .ok()
}

#[test]
fn a_vault_scoped_log_replays_and_adoption_hands_over_the_new_key() {
    let a = adopt();
    let replayed = verify_log(&vault(), &a.log, Some(a.alice.suite1.identity()), None).unwrap();
    assert_eq!(replayed, a.state);
    assert_eq!(replayed.scope(), &vault());
    assert_eq!(replayed.version(), 2);
    assert!(replayed.is_suite2());
    let key = bob_accepts(&a, &a.log, &a.proof_for_bob, &a.new_for_bob).unwrap();
    assert_eq!(key.as_bytes(), a.new_key.as_bytes());
}

#[test]
fn the_server_cannot_invent_a_log_for_a_vault_members_already_hold() {
    // The server makes its own log for the vault under alice's name, with its own keys, and
    // seals "the current key" to bob. It doesn't know the key bob holds, so the proof fails.
    let a = adopt();
    let server = Account::new();
    let (log, _) = log_for(&server, &a.bob);
    let planted = SymmetricKey::generate();
    let proof = seal_scoped_key_v2(
        &server.suite2.signing,
        &a.bob.suite2.kem.public(),
        &vault(),
        1,
        &planted,
    )
    .unwrap();
    // The forged log verifies on its own: only the proof stops it.
    assert!(verify_log(&vault(), &log, None, None).is_ok());
    assert!(bob_accepts(&a, &log, &proof, &proof).is_none());
    // Once bob has pinned alice, the forged log fails by itself too.
    assert!(verify_log(&vault(), &log, Some(a.alice.suite1.identity()), None).is_err());
}

#[test]
fn an_anonymous_envelope_never_passes_for_a_manager_one() {
    // Today's anonymous suite 2 sealed vault key, which anyone with bob's public key can make.
    let a = adopt();
    let planted = SymmetricKey::generate();
    let anonymous = sealed::seal_vault_key_v2(&a.bob.suite2.kem.public(), VAULT, &planted).unwrap();
    assert!(bob_accepts(&a, &a.log, &a.proof_for_bob, &anonymous).is_none());
    assert!(bob_accepts(&a, &a.log, &anonymous, &a.new_for_bob).is_none());
}

#[test]
fn envelopes_and_entries_do_not_cross_between_vault_and_collection_scopes() {
    let a = adopt();
    let collection = KeyScope::collection(VAULT, "coll-1");
    let verifying = a.alice.suite2.signing.public();
    // A vault-key envelope doesn't open as a collection key of the same vault, at another
    // version, or for another vault.
    for (scope, version) in [
        (collection.clone(), 2),
        (vault(), 1),
        (vault(), 3),
        (KeyScope::vault("vault-2"), 2),
    ] {
        assert!(
            open_scoped_key_v2(
                &a.bob.suite2.kem,
                &verifying,
                &scope,
                version,
                &a.new_for_bob
            )
            .is_err(),
            "{scope:?} v{version}"
        );
    }
    // The vault's log doesn't verify as a collection's, or as another vault's.
    assert!(verify_log(&collection, &a.log, None, None).is_err());
    assert!(verify_log(&KeyScope::vault("vault-2"), &a.log, None, None).is_err());
    // A collection's entry can't be spliced into the vault's log.
    let (c0, _) = LogState::create(collection, "alice", &a.alice.suite1).unwrap();
    let mut st = a.state.clone();
    assert!(st.apply(&c0).is_err());
    assert_eq!(st, a.state);
}

#[test]
fn rotation_is_only_by_a_manager_and_only_one_version_ahead() {
    let a = adopt();
    let mut st = a.state.clone();
    // bob is a member, not a manager.
    assert!(
        st.append_with(
            "bob",
            a.bob.signer(),
            LogBody::Rotate {
                version: 3,
                rows: vec![],
            },
        )
        .is_err()
    );
    // Skipping a version is refused.
    assert!(
        st.append_with(
            "alice",
            a.alice.signer(),
            LogBody::Rotate {
                version: 4,
                rows: vec![],
            },
        )
        .is_err()
    );
    assert_eq!(st, a.state);
}

#[test]
fn suite1_vault_logs_use_crypto_box_envelopes_from_a_manager() {
    // Suite 1 vaults (X25519 members) follow the same rules with `seal_scoped_key`.
    let (alice, bob, mallory) = (Account::new(), Account::new(), Account::new());
    let (e0, mut st) = LogState::create(vault(), "alice", &alice.suite1).unwrap();
    let log = vec![
        e0,
        st.append(
            "alice",
            &alice.suite1,
            LogBody::AddMember {
                user_id: "bob".into(),
                identity: *bob.suite1.identity(),
                mode: Mode::Read,
            },
        )
        .unwrap(),
    ];
    assert!(verify_log(&vault(), &log, Some(alice.suite1.identity()), None).is_ok());
    let key = SymmetricKey::generate();
    let env = seal_scoped_key(&alice.secret.key_pair, &bob.x25519(), &vault(), 1, &key).unwrap();
    let opened = open_scoped_key(&bob.secret.key_pair, &alice.x25519(), &vault(), 1, &env).unwrap();
    assert_eq!(opened.as_bytes(), key.as_bytes());
    // Not from a manager the client accepts.
    assert!(open_scoped_key(&bob.secret.key_pair, &mallory.x25519(), &vault(), 1, &env).is_err());
    // Not as a collection key.
    assert!(
        open_scoped_key(
            &bob.secret.key_pair,
            &alice.x25519(),
            &KeyScope::collection(VAULT, "coll-1"),
            1,
            &env
        )
        .is_err()
    );
}
