//! A stand-in for a release's `phantab install`, for `phantab update`'s tests (`tests/update.rs`). It is
//! the `phantab` in a test's release bundle, and the installed one the update keeps as its rollback copy.
//!
//! Its role is `rollback` when it runs from a folder named `rollback`, else `bundle`. It reads
//! `fake-install.json` in the runtime `--runtime` names (`{role: {version, fail}}`), appends one JSON line
//! (`{role, args}`) to `fake-install.log` there, and writes its role's `version` into the install record's
//! `binary.version`, as a real install records what it installed. With `fail`, it exits 3 after that write,
//! as an install that broke halfway. After its log line, and before it writes, it refuses, as the real
//! install does, clients recorded under different server names without `--server-name`.

// A test fixture: a panic is the test's failure, as in the tests themselves.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::io::Write;
use std::path::PathBuf;

use serde_json::{Value, json};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let at = args.iter().position(|a| a == "--runtime").expect("--runtime");
    let runtime = PathBuf::from(&args[at + 1]);
    let exe = std::env::current_exe().unwrap();
    let in_rollback = exe.parent().and_then(|p| p.file_name()).is_some_and(|n| n == "rollback");
    let role = if in_rollback { "rollback" } else { "bundle" };
    let mut log =
        std::fs::OpenOptions::new().create(true).append(true).open(runtime.join("fake-install.log")).unwrap();
    writeln!(log, "{}", json!({ "role": role, "args": args })).unwrap();
    let control: Value =
        serde_json::from_slice(&std::fs::read(runtime.join("fake-install.json")).unwrap()).unwrap();
    let mine = &control[role];
    let record_path = runtime.join("registration-v2.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    if let Err(why) = server_name(&args, &record) {
        eprintln!("{why}");
        std::process::exit(1);
    }
    record["binary"]["version"] = mine["version"].clone();
    std::fs::write(&record_path, record.to_string()).unwrap();
    if mine["fail"] == json!(true) {
        eprintln!("the install broke halfway");
        std::process::exit(3);
    }
    println!("installed {}", mine["version"]);
}

/// The refusals of the real install's server-name choice (`install::server_name`), before it writes
/// anything: clients recorded under different names need `--server-name`, and a client recorded under
/// another name than the one passed is refused.
fn server_name(args: &[String], record: &Value) -> Result<(), String> {
    let passed = args.iter().position(|a| a == "--server-name").map(|i| args[i + 1].as_str());
    let mut names: Vec<&str> = args
        .windows(2)
        .filter(|w| w[0] == "--claude-config" || w[0] == "--codex-config")
        .filter_map(|w| record[w[1].as_str()]["serverName"].as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    match (passed, names.as_slice()) {
        (None, [_, _, ..]) => {
            Err(format!("The selected clients were registered under different names ({})", names.join(", ")))
        }
        (Some(name), _) if names.iter().any(|n| *n != name) => {
            Err(format!("a client has another name registered than {name}"))
        }
        _ => Ok(()),
    }
}
