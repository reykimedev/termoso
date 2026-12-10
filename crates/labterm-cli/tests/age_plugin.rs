//! End to end: the real `age` CLI decrypts through `age-plugin-labterm` and
//! keyd's `age.sock`, with the identity only inside keyd. Skips where `age`
//! is not installed.
#![cfg(unix)]
#![allow(deprecated)] // classic X25519, as existing SOPS setups use

use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use labterm_cli::age::{AgeServer, plugin_identity};
use labterm_cli::secrets::{SecretPolicy, SecretRule, SecretValue};
use labterm_core::agent_rules::{AuditRecord, AuditSink, UserSpec};

struct Quiet;
impl AuditSink for Quiet {
    fn record(&self, _: &AuditRecord) -> labterm_core::error::Result<()> {
        Ok(())
    }
}

fn have_age() -> bool {
    Command::new("age").arg("--version").output().is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn age_cli_decrypts_through_keyd() {
    if !have_age() {
        eprintln!("skipped: no age CLI");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    std::fs::create_dir_all(&run).unwrap();
    let config = dir.path().join("keyd.toml");
    std::fs::write(
        &config,
        format!("[keyd]\nruntime_dir = \"{}\"\n", run.display()),
    )
    .unwrap();
    // SAFETY: getuid has no preconditions.
    let me = unsafe { libc::getuid() };

    for (identity, recipient) in [
        {
            let i = age::x25519::Identity::generate();
            let r = i.to_public().to_string();
            (i.to_string(), r)
        },
        {
            let i = age::pq::Identity::generate();
            let r = i.to_public().to_string();
            (i.to_string(), r)
        },
    ] {
        let rule = |uid| SecretRule {
            item: "sops-age".into(),
            units: vec![],
            uids: vec![UserSpec::Id(uid)],
            max_reads_per_minute: None,
        };
        let policy =
            SecretPolicy::with_passwd(vec![rule(me)], "", dir.path().join("deny"), Arc::new(Quiet))
                .unwrap()
                .for_age();
        policy.set_values(vec![SecretValue::new(
            "sops-age",
            identity.expose_secret().to_string(),
            None,
        )]);
        let server = AgeServer::bind(&run.join("age.sock"), 0o660, Arc::new(policy)).unwrap();

        let plain = b"sops data key: 0123456789";
        let file = dir.path().join("secret.age");
        let ciphertext = match age::pq::Recipient::from_str(&recipient) {
            Ok(r) => age::encrypt(&r, plain).unwrap(),
            Err(_) => age::encrypt(
                &age::x25519::Recipient::from_str(&recipient).unwrap(),
                plain,
            )
            .unwrap(),
        };
        std::fs::write(&file, ciphertext).unwrap();
        let ids = dir.path().join("identity.txt");
        std::fs::write(&ids, plugin_identity("sops-age").unwrap() + "\n").unwrap();
        // The identity file holds no key material.
        assert!(
            !std::fs::read_to_string(&ids)
                .unwrap()
                .contains("SECRET-KEY")
        );

        let plugin = std::path::Path::new(env!("CARGO_BIN_EXE_age-plugin-labterm"));
        let path = format!(
            "{}:{}",
            plugin.parent().unwrap().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let age_cmd = {
            let (file, path, config) = (file.clone(), path.clone(), config.clone());
            move |ids: std::path::PathBuf| {
                Command::new("age")
                    .args(["-d", "-i"])
                    .arg(ids)
                    .arg(&file)
                    .env("PATH", &path)
                    .env("LABTERM_KEYD_CONFIG", &config)
                    .output()
                    .unwrap()
            }
        };
        let out = tokio::task::spawn_blocking({
            let (ids, age_cmd) = (ids.clone(), age_cmd.clone());
            move || age_cmd(ids)
        })
        .await
        .unwrap();
        // age 1.1 can't parse the PQ stanza format natively but passes it to
        // the plugin all the same.
        assert!(
            out.status.success(),
            "age failed for {}: {}",
            &recipient[..8],
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, plain);
        drop(server);

        // Without a rule for this caller, nothing opens.
        let policy = SecretPolicy::with_passwd(
            vec![rule(me + 1)],
            "",
            dir.path().join("deny"),
            Arc::new(Quiet),
        )
        .unwrap()
        .for_age();
        policy.set_values(vec![SecretValue::new(
            "sops-age",
            identity.expose_secret().to_string(),
            None,
        )]);
        let _server = AgeServer::bind(&run.join("age.sock"), 0o660, Arc::new(policy)).unwrap();
        let out = tokio::task::spawn_blocking(move || age_cmd(ids))
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("refused"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
