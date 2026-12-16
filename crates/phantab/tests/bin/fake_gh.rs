//! A stand-in for the GitHub CLI, for `phantab update`'s tests (`tests/update.rs`). It never reaches the
//! network: it answers from the folder `PHANTAB_FAKE_GH_DIR` names, and appends one JSON line per run (its
//! arguments) to `calls.log` there.
//!
//! - `release view …` prints `release.json`, or exits 1 when there is none.
//! - `release download <tag> … -p <name> … -D <dir>` copies each named file from `assets/` into `<dir>`.
//! - `attestation verify <file> …` exits 1 as the real one does for a file with no attestation (HTTP 404)
//!   when `attest-fail` exists, else 0.

// A test fixture: a panic is the test's failure, as in the tests themselves.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = PathBuf::from(std::env::var_os("PHANTAB_FAKE_GH_DIR").expect("PHANTAB_FAKE_GH_DIR"));
    let mut log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("calls.log")).unwrap();
    writeln!(log, "{}", json!(args)).unwrap();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match words.as_slice() {
        ["api", "--include", endpoint] => {
            let key = endpoint.strip_prefix("repos/example/phantab/releases").unwrap();
            let name = key.strip_prefix("?per_page=100&page=").map_or_else(
                || format!("id-{}", key.strip_prefix('/').unwrap()),
                |page| format!("page-{page}"),
            );
            if let Ok(bytes) = std::fs::read(dir.join(name)) {
                std::io::stdout().write_all(&bytes).unwrap();
                0
            } else {
                eprintln!("rate limited");
                1
            }
        }
        ["release", "view", ..] => {
            if let Ok(text) = std::fs::read(dir.join("release.json")) {
                std::io::stdout().write_all(&text).unwrap();
                0
            } else {
                eprintln!("release not found");
                1
            }
        }
        ["release", "download", ..] => download(&dir, &words),
        ["attestation", "verify", ..] => {
            if dir.join("attest-fail").exists() {
                eprintln!("Error: failed to fetch attestations from example/phantab: HTTP 404: Not Found");
                1
            } else {
                println!("Loaded digest sha256:… for file");
                0
            }
        }
        _ => {
            eprintln!("fake gh: unexpected {args:?}");
            2
        }
    };
    std::process::exit(code);
}

fn download(dir: &Path, words: &[&str]) -> i32 {
    let mut names = Vec::new();
    let mut into = None;
    let mut i = 0;
    while i < words.len() {
        match words[i] {
            "-p" => names.push(words[i + 1]),
            "-D" => into = Some(PathBuf::from(words[i + 1])),
            _ => {
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    let Some(into) = into else { return 2 };
    for name in names {
        if std::fs::copy(dir.join("assets").join(name), into.join(name)).is_err() {
            eprintln!("no asset {name}");
            return 1;
        }
    }
    0
}
