//! Build the bundled plugins from source for `wasm32-unknown-unknown` with a nested cargo, and
//! write their manifests with the hash of the wasm just built. Needs the target installed:
//! `rustup target add wasm32-unknown-unknown`.

use std::env;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

/// (package, directory under plugins/, output name).
const PLUGINS: &[(&str, &str, &str)] = &[("opkssh-plugin", "opkssh", "opkssh")];
const TARGET: &str = "wasm32-unknown-unknown";
const PROFILE: &str = "plugin";

fn main() {
    let root = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../..")
        .canonicalize()
        .unwrap();
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    for dep in [
        "Cargo.lock",
        "crates/sshplug-abi/Cargo.toml",
        "crates/sshplug-abi/src",
        "crates/sshplug-guest/Cargo.toml",
        "crates/sshplug-guest/src",
        "plugins",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(dep).display());
    }
    println!("cargo:rerun-if-env-changed=LABTERM_PLUGINS_TARGET_DIR");

    // Its own target directory: the outer build holds the lock on the workspace one.
    let target_dir = env::var_os("LABTERM_PLUGINS_TARGET_DIR")
        .map(PathBuf::from)
        .or_else(|| env::var_os("CARGO_TARGET_DIR").map(|d| PathBuf::from(d).join("plugins")))
        .unwrap_or_else(|| root.join("target/plugins"));

    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(&root)
        .args([
            "build",
            "--locked",
            "--lib",
            "--target",
            TARGET,
            "--profile",
            PROFILE,
        ])
        .arg("--target-dir")
        .arg(&target_dir);
    for (package, _, _) in PLUGINS {
        cmd.args(["-p", package]);
    }
    // The outer build's flags are for its own target (an Android linker, clippy as the
    // compiler); none of them apply here. Remapping the paths keeps the wasm the same wherever
    // it is built.
    for var in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_PRIMARY_PACKAGE",
    ] {
        cmd.env_remove(var);
    }
    let mut flags = format!("--remap-path-prefix={}=/labterm", root.display());
    if let Some(home) = env::var_os("CARGO_HOME") {
        write!(
            flags,
            "\x1f--remap-path-prefix={}=/cargo",
            Path::new(&home).display()
        )
        .unwrap();
    }
    cmd.env("CARGO_ENCODED_RUSTFLAGS", flags);

    let status = cmd.status().expect("run cargo for the bundled plugins");
    if !status.success() {
        panic!(
            "building the bundled plugins for {TARGET} failed. Is the target installed? \
             rustup target add {TARGET}"
        );
    }

    for (package, dir, name) in PLUGINS {
        let wasm_path = target_dir
            .join(TARGET)
            .join(PROFILE)
            .join(format!("{}.wasm", package.replace('-', "_")));
        let wasm =
            std::fs::read(&wasm_path).unwrap_or_else(|e| panic!("{}: {e}", wasm_path.display()));
        let hash: String = Sha256::digest(&wasm)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let template =
            std::fs::read_to_string(root.join("plugins").join(dir).join("manifest.toml"))
                .expect("plugin manifest");
        assert!(
            template.contains("@WASM_SHA256@"),
            "plugins/{dir}/manifest.toml has no @WASM_SHA256@ placeholder"
        );
        std::fs::write(
            out.join(format!("{name}.manifest.toml")),
            template.replace("@WASM_SHA256@", &hash),
        )
        .unwrap();
        std::fs::write(out.join(format!("{name}.wasm")), &wasm).unwrap();
    }
}
