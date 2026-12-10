//! `age-plugin-labterm`: lets SOPS, `age` and `rage` decrypt with an age
//! identity that lives in keyd's vault (step K5, `docs/KEYD.md` section 4).
//!
//! ```text
//! age-plugin-labterm --age-plugin=identity-v1   started by an age client
//! age-plugin-labterm identity NAME              print the identity line for item NAME
//! ```
//!
//! The identity line (`AGE-PLUGIN-LABTERM-1...`) only names the vault item;
//! put it in the file `SOPS_AGE_KEY_FILE` points to. keyd's socket comes
//! from `/etc/labterm/keyd.toml`, or `LABTERM_KEYD_CONFIG` for tests.

use std::path::PathBuf;
use std::process::ExitCode;

use labterm_cli::age::{plugin::Handler, plugin_identity};
use labterm_cli::config::{self, CONFIG_PATH};

const USAGE: &str = "usage:
  age-plugin-labterm identity NAME   print the age identity line for vault item NAME
  (age clients start it with --age-plugin=identity-v1)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = std::env::var_os("LABTERM_KEYD_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(CONFIG_PATH));
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [flag] if flag.starts_with("--age-plugin=") => {
            let state_machine = &flag["--age-plugin=".len()..];
            // Callers are not root: the config only says where the socket is.
            let socket = match config::load(&config_path, false) {
                Ok(cfg) => cfg.age_socket(),
                Err(e) => {
                    eprintln!("age-plugin-labterm: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match age_plugin::run_state_machine(state_machine, Handler { socket }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("age-plugin-labterm: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ["identity", name] => match plugin_identity(name) {
            Ok(line) => {
                println!("# labterm keyd age identity {name}\n{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("age-plugin-labterm: {e}");
                ExitCode::from(2)
            }
        },
        [] | ["-h" | "--help"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
