//! The host against a real plugin (`sshplug-guest`'s `test_plugin` example, built for
//! wasm32-unknown-unknown on first use, or taken from `SSHPLUG_TEST_WASM`).

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use sshplug_abi::package::{sha256_hex, signing_message};
use sshplug_abi::{
    Effect, EffectKind, EffectResult, Grants, Hook, Policy, TrustedPublishers, verify_package,
};
use sshplug_host::{Host, HostError, Limits, Plugin, Step};

fn test_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        if let Ok(path) = std::env::var("SSHPLUG_TEST_WASM") {
            return std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        }
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = root.join("target/sshplug-test-plugin");
        let status = Command::new(env!("CARGO"))
            .current_dir(&root)
            .args([
                "build",
                "--locked",
                "--release",
                "-p",
                "sshplug-guest",
                "--example",
                "test_plugin",
            ])
            .args(["--target", "wasm32-unknown-unknown", "--target-dir"])
            .arg(&target)
            .status()
            .expect("run cargo");
        assert!(
            status.success(),
            "building the test plugin failed; it needs `rustup target add wasm32-unknown-unknown`"
        );
        std::fs::read(target.join("wasm32-unknown-unknown/release/examples/test_plugin.wasm"))
            .unwrap()
    })
}

const KEY_SEED: [u8; 32] = [7; 32];

fn manifest(hooks: &str, effects: &str, wasm: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_bytes(&KEY_SEED);
    format!(
        "abi = 1\nid = \"dev.example.test-plugin\"\nname = \"Test plugin\"\nversion = \"0.1.0\"\n\
         publisher = \"{}\"\nwasm_sha256 = \"{}\"\nhooks = {hooks}\n[effects]\n{effects}\n\
         [[settings]]\nname = \"issuer\"\nkind = \"url\"\n",
        STANDARD.encode(key.verifying_key().as_bytes()),
        sha256_hex(wasm)
    )
    .into_bytes()
}

const ALL_EFFECTS: &str = "http = [\"{issuer}\"]\nui_notice = true\nssh_exec = true\ncache_bytes = 64\n\
     ssh_certify = { key_type = \"opkssh\", extensions = [\"openpubkey-pkt\"] }";

fn load_with(hooks: &str, effects: &str, limits: Limits) -> Plugin {
    let wasm = test_wasm().to_vec();
    let m = manifest(hooks, effects, &wasm);
    let key = SigningKey::from_bytes(&KEY_SEED);
    let sig = key.sign(&signing_message(&m)).to_bytes();
    let mut trusted = TrustedPublishers::new();
    trusted.add(key.verifying_key().to_bytes());
    let package = verify_package(&m, &sig, wasm, &trusted).unwrap();
    Host::new(limits).unwrap().load(package).unwrap()
}

fn load() -> Plugin {
    load_with(
        "[\"credential.provide\", \"host.action\"]",
        ALL_EFFECTS,
        Limits::default(),
    )
}

fn settings() -> Map<String, Value> {
    json!({"issuer": "https://id.example.com/application/o/lab/"})
        .as_object()
        .unwrap()
        .clone()
}

fn start(
    plugin: &Plugin,
    hook: Hook,
    input: Value,
) -> Result<(sshplug_host::Call, Step), HostError> {
    let m = plugin.manifest();
    let policy = Policy::new(m, Grants::all_declared(m), hook, &settings()).unwrap();
    plugin.start(policy, input, settings(), 1_764_500_000)
}

fn done(step: Step) -> Value {
    match step {
        Step::Done(v) => v,
        Step::Effect(e) => panic!("expected done, got effect {:?}", e.effect),
    }
}

#[test]
fn echo_round_trip() {
    let p = load();
    let (_, step) = start(&p, Hook::HostAction, json!({"do": "echo", "x": [1, 2]})).unwrap();
    let v = done(step);
    assert_eq!(v["hook"], "host.action");
    assert_eq!(v["input"]["x"], json!([1, 2]));
    assert_eq!(
        v["settings"]["issuer"],
        "https://id.example.com/application/o/lab/"
    );
    assert_eq!(v["now"], 1_764_500_000);
}

#[test]
fn allowed_effects_are_handed_out_and_resumed() {
    let p = load();
    let (mut call, step) = start(
        &p,
        Hook::CredentialProvide,
        json!({"do": "two_fetches", "url": "https://id.example.com/a", "url2": "https://id.example.com/b"}),
    )
    .unwrap();
    let Step::Effect(e) = step else {
        panic!("expected an effect")
    };
    assert_eq!(e.kind(), EffectKind::HttpFetch);
    assert_eq!(e.origin.as_deref(), Some("https://id.example.com"));
    let Step::Effect(e) = call
        .resume(EffectResult::Ok(json!({"status": 200, "body": "a"})))
        .unwrap()
    else {
        panic!("expected the second fetch")
    };
    assert!(
        matches!(e.effect, Effect::HttpFetch { ref url, .. } if url == "https://id.example.com/b")
    );
    let v = done(
        call.resume(EffectResult::Ok(json!({"status": 200, "body": "b"})))
            .unwrap(),
    );
    assert_eq!(
        v,
        json!([{"status": 200, "body": "a"}, {"status": 200, "body": "b"}])
    );
    assert_eq!(call.effects(), 2);
    assert!(matches!(
        call.resume(EffectResult::Ok(Value::Null)),
        Err(HostError::Finished)
    ));
}

#[test]
fn effect_errors_reach_the_plugin() {
    let p = load();
    let (mut call, _) = start(
        &p,
        Hook::CredentialProvide,
        json!({"do": "fetch", "url": "https://id.example.com/"}),
    )
    .unwrap();
    match call.resume(EffectResult::Error("offline".into())) {
        Err(HostError::Plugin { message, .. }) => assert_eq!(message, "offline"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn undeclared_origin_ends_the_call() {
    let p = load();
    let r = start(
        &p,
        Hook::CredentialProvide,
        json!({"do": "fetch", "url": "https://evil.example.net/"}),
    );
    assert!(
        matches!(r, Err(HostError::Refused { ref refusal, .. }) if refusal.kind == Some(EffectKind::HttpFetch)),
        "{:?}",
        r.map(|(_, s)| s)
    );
}

#[test]
fn hook_and_grants_bound_what_is_allowed() {
    let p = load();
    // Declared, but credential.provide may never run commands.
    assert!(matches!(
        start(
            &p,
            Hook::CredentialProvide,
            json!({"do": "exec", "script": "id"})
        ),
        Err(HostError::Refused { .. })
    ));
    let (_, step) = start(&p, Hook::HostAction, json!({"do": "exec", "script": "id"})).unwrap();
    assert!(matches!(step, Step::Effect(ref e) if e.kind() == EffectKind::SshExec));

    // Declared and allowed by the hook, but not granted.
    let m = p.manifest();
    let policy = Policy::new(
        m,
        Grants::of([EffectKind::UiNotice]),
        Hook::HostAction,
        &settings(),
    )
    .unwrap();
    assert!(matches!(
        p.start(policy, json!({"do": "exec", "script": "id"}), settings(), 0),
        Err(HostError::Refused { .. })
    ));
}

#[test]
fn certify_only_for_the_declared_key_type() {
    let p = load();
    let template = |key_type: &str| {
        json!({"do": "certify", "template": {
            "key_type": key_type, "principals": ["opkssh-wildcard"], "key_id": "alice@example.com",
            "valid_after": 0, "valid_before": u64::MAX, "extensions": {"openpubkey-pkt": "x"}}})
    };
    let (_, step) = start(&p, Hook::CredentialProvide, template("opkssh")).unwrap();
    assert!(matches!(step, Step::Effect(ref e) if e.kind() == EffectKind::SshCertify));
    assert!(matches!(
        start(&p, Hook::CredentialProvide, template("ssh-ed25519")),
        Err(HostError::Refused { .. })
    ));
}

#[test]
fn randomness_comes_from_the_host() {
    let p = load();
    let (_, step) = start(&p, Hook::HostAction, json!({"do": "random"})).unwrap();
    let v = done(step);
    assert_eq!(v["len"], 2000);
    assert!(v["nonzero"].as_u64().unwrap() > 1900);
}

fn small_limits() -> Limits {
    Limits {
        memory_bytes: 16 * 1024 * 1024,
        fuel_per_step: 50_000_000,
        ..Limits::default()
    }
}

#[test]
fn endless_loop_runs_out_of_fuel() {
    let p = load_with("[\"host.action\"]", "ui_notice = true", small_limits());
    match start(&p, Hook::HostAction, json!({"do": "spin"})) {
        Err(HostError::Trap { message, .. }) => assert!(message.contains("fuel"), "{message}"),
        other => panic!("{:?}", other.map(|(_, s)| s)),
    }
}

#[test]
fn memory_hog_is_stopped() {
    let p = load_with("[\"host.action\"]", "ui_notice = true", small_limits());
    assert!(matches!(
        start(&p, Hook::HostAction, json!({"do": "grow"})),
        Err(HostError::Trap { .. })
    ));
}

#[test]
fn panics_are_traps() {
    let p = load();
    assert!(matches!(
        start(&p, Hook::HostAction, json!({"do": "panic"})),
        Err(HostError::Trap { .. })
    ));
}

#[test]
fn effect_flood_hits_the_limit() {
    let p = load();
    let (mut call, mut step) = start(&p, Hook::HostAction, json!({"do": "flood"})).unwrap();
    let mut n = 0;
    loop {
        assert!(matches!(step, Step::Effect(_)));
        n += 1;
        match call.resume(EffectResult::Ok(Value::Null)) {
            Ok(s) => step = s,
            Err(HostError::Limit { limit, .. }) => {
                assert_eq!(limit, "effect count");
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(n, Limits::default().max_effects);
}

#[test]
fn oversized_output_is_refused() {
    let p = load();
    assert!(matches!(
        start(&p, Hook::HostAction, json!({"do": "huge_output"})),
        Err(HostError::Limit {
            limit: "message size",
            ..
        })
    ));
}

#[test]
fn wall_clock_covers_time_spent_in_effects() {
    let p = load_with(
        "[\"credential.provide\"]",
        "http = [\"{issuer}\"]",
        Limits {
            wall_clock: Duration::from_millis(50),
            ..Limits::default()
        },
    );
    let (mut call, _) = start(
        &p,
        Hook::CredentialProvide,
        json!({"do": "fetch", "url": "https://id.example.com/"}),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(80));
    assert!(matches!(
        call.resume(EffectResult::Ok(Value::Null)),
        Err(HostError::Limit { limit: "time", .. })
    ));
}

#[test]
fn modules_outside_the_abi_are_refused() {
    let host = Host::new(Limits::default()).unwrap();
    let key = SigningKey::from_bytes(&KEY_SEED);
    let mut trusted = TrustedPublishers::new();
    trusted.add(key.verifying_key().to_bytes());
    let package = |wasm: Vec<u8>| {
        let m = manifest("[\"host.action\"]", "ui_notice = true", &wasm);
        let sig = key.sign(&signing_message(&m)).to_bytes();
        verify_package(&m, &sig, wasm, &trusted).unwrap()
    };
    // (module (import "wasi" "x" (func)))
    let wasi_import = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section: () -> ()
        0x02, 0x0a, 0x01, 0x04, b'w', b'a', b's', b'i', 0x01, b'x', 0x00,
        0x00, // import section
    ];
    match host.load(package(wasi_import)) {
        Err(HostError::Load(m)) => assert!(m.contains("wasi.x"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    // (module) has no memory and no exports.
    let empty = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    assert!(matches!(host.load(package(empty)), Err(HostError::Load(_))));
    assert!(matches!(
        host.load(package(b"not wasm".to_vec())),
        Err(HostError::Load(_))
    ));
}

#[test]
fn a_policy_for_another_plugin_is_refused() {
    let p = load();
    let mut other = p.manifest().clone();
    other.id = "dev.example.other".into();
    let policy = Policy::new(
        &other,
        Grants::all_declared(&other),
        Hook::HostAction,
        &settings(),
    )
    .unwrap();
    assert!(matches!(
        p.start(policy, json!({"do": "echo"}), settings(), 0),
        Err(HostError::Policy(_))
    ));
}
