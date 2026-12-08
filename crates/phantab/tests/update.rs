//! `phantab update` end to end, against a fake GitHub CLI and a fake release installer
//! (`tests/bin/fake_gh.rs`, `tests/bin/fake_installer.rs`), without the network or a real install
//! (docs/INSTALL-WINDOWS.md § Updating; THREAT-MODEL SR-54): the digests and the attestation are checked
//! before anything installs, a failed install is rolled back with the same flags, an interrupted one is
//! rolled back at the next run, a release that keeps failing is skipped, and a running service with no
//! page held hands over to the new build.
//!
//! Only where a release bundle is built (Windows x64, macOS arm64): elsewhere `update` refuses at once.
#![cfg(any(all(windows, target_arch = "x86_64"), all(target_os = "macos", target_arch = "aarch64")))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use common::Runtime;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FAKE_GH: &str = env!("CARGO_BIN_EXE_phantab-fake-gh");
const FAKE_INSTALLER: &str = env!("CARGO_BIN_EXE_phantab-fake-installer");
const EXE: &str = std::env::consts::EXE_SUFFIX;
const REPO: &str = "example/phantab";
const TAG: &str = "v0.2.0";

/// One run of the fake installer: its role and its arguments.
type Install = (String, Vec<String>);

#[cfg(windows)]
const BUNDLE: (&str, &str) = ("phantab-windows-x64-bundle.zip", "phantab-windows-x64");
#[cfg(target_os = "macos")]
const BUNDLE: (&str, &str) = ("phantab-macos-arm64-bundle.zip", "phantab-macos-arm64");

fn hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A runtime installed at 0.1.0 for one Claude config, and a published `v0.2.0` behind a fake `gh`.
struct Setup {
    rt: Runtime,
    /// The fake `gh`'s folder: `release.json`, `assets/`, `calls.log`.
    gh: PathBuf,
    /// The folder holding the fake as `gh`, first on the update's PATH.
    gh_bin: PathBuf,
    claude: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let rt = Runtime::new();
        let root = rt.path();
        let mut config: Value =
            serde_json::from_slice(&std::fs::read(root.join("config.json")).unwrap()).unwrap();
        config["updateRepository"] = json!(REPO);
        rt.write_config(&config);

        // What `phantab install` left: the binary (the fake, as the rollback copy runs it), the extension,
        // and the record naming the client config and the installed version.
        let claude = root.join("home").join(".claude.json");
        std::fs::create_dir_all(claude.parent().unwrap()).unwrap();
        std::fs::write(&claude, "{}").unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::copy(FAKE_INSTALLER, root.join("bin").join(format!("phantab{EXE}"))).unwrap();
        std::fs::create_dir_all(root.join("extension")).unwrap();
        std::fs::write(root.join("extension").join("manifest.json"), r#"{"version":"0.1.0"}"#).unwrap();
        let record = json!({
            (claude.to_string_lossy()): { "original": null, "installed": {}, "serverName": "phantab", "kind": "claude" },
            "binary": { "path": root.join("bin").join(format!("phantab{EXE}")), "sha256": "00", "version": "0.1.0" },
        });
        std::fs::write(root.join("registration-v2.json"), record.to_string()).unwrap();
        std::fs::write(
            root.join("fake-install.json"),
            json!({ "bundle": { "version": "0.2.0" }, "rollback": { "version": "0.1.0" } }).to_string(),
        )
        .unwrap();

        let gh = root.join("fake-gh");
        let gh_bin = root.join("fake-gh-bin");
        std::fs::create_dir_all(gh.join("assets")).unwrap();
        std::fs::create_dir_all(&gh_bin).unwrap();
        std::fs::copy(FAKE_GH, gh_bin.join(format!("gh{EXE}"))).unwrap();
        let setup = Self { rt, gh, gh_bin, claude };
        setup.publish();
        setup
    }

    /// Builds the release bundle (the fake installer as `phantab`, an extension, `SHA256SUMS.txt`) and
    /// publishes it as `v0.2.0` with its `.sha256` and GitHub's digest.
    fn publish(&self) {
        let (zip_name, folder) = BUNDLE;
        let staging = self.rt.path().join("staging");
        let dir = staging.join(folder);
        std::fs::create_dir_all(dir.join("extension")).unwrap();
        let installer = std::fs::read(FAKE_INSTALLER).unwrap();
        let manifest = br#"{"version":"0.2.0"}"#;
        std::fs::write(dir.join(format!("phantab{EXE}")), &installer).unwrap();
        std::fs::write(dir.join("extension").join("manifest.json"), manifest).unwrap();
        let sums = format!("{}  phantab{EXE}\n{}  extension/manifest.json\n", hex(&installer), hex(manifest));
        std::fs::write(dir.join("SHA256SUMS.txt"), sums).unwrap();

        let zip = self.gh.join("assets").join(zip_name);
        let status = zip_command(&staging, folder, &zip).status().unwrap();
        assert!(status.success(), "could not build the test bundle");
        let hash = hex(&std::fs::read(&zip).unwrap());
        std::fs::write(
            self.gh.join("assets").join(format!("{zip_name}.sha256")),
            format!("{hash}  {zip_name}\n"),
        )
        .unwrap();
        self.release(&format!("sha256:{hash}"));
    }

    /// `release.json`, with `digest` as GitHub's digest of the zip.
    fn release(&self, digest: &str) {
        let (zip_name, _) = BUNDLE;
        let release = json!({
            "tagName": TAG, "isDraft": false, "isPrerelease": false,
            "assets": [
                { "name": zip_name, "digest": digest },
                { "name": format!("{zip_name}.sha256"), "digest": "sha256:00" },
            ],
        });
        std::fs::write(self.gh.join("release.json"), release.to_string()).unwrap();
    }

    fn update_command(&self, args: &[&str], path: &Path) -> Command {
        let mut all = vec!["update"];
        all.extend_from_slice(args);
        let mut cmd = self.rt.command(&all);
        cmd.env("PATH", path).env("PHANTAB_FAKE_GH_DIR", &self.gh);
        cmd
    }

    /// The fake `gh` first on PATH, then the rest (the platform's own tools).
    fn path(&self) -> PathBuf {
        let rest = std::env::var_os("PATH").unwrap_or_default();
        let mut all = vec![self.gh_bin.clone()];
        all.extend(std::env::split_paths(&rest));
        PathBuf::from(std::env::join_paths(all).unwrap())
    }

    /// Runs `phantab update`; returns its JSON answer, and the exit code.
    fn update(&self) -> (Value, i32) {
        let out = self.update_command(&[], &self.path()).output().unwrap();
        answer(&out)
    }

    fn installed_version(&self) -> Value {
        let record: Value =
            serde_json::from_slice(&std::fs::read(self.rt.path().join("registration-v2.json")).unwrap())
                .unwrap();
        record["binary"]["version"].clone()
    }

    /// The fake installer's runs: `(role, args)`.
    fn installs(&self) -> Vec<Install> {
        lines(&self.rt.path().join("fake-install.log"))
            .into_iter()
            .map(|v| {
                let args =
                    v["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect();
                (v["role"].as_str().unwrap().to_owned(), args)
            })
            .collect()
    }

    /// The fake `gh`'s runs, each its arguments.
    fn gh_calls(&self) -> Vec<Vec<String>> {
        lines(&self.gh.join("calls.log"))
            .into_iter()
            .map(|v| v.as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_owned()).collect())
            .collect()
    }

    fn failures(&self) -> Value {
        std::fs::read(self.rt.path().join("updates").join("failures.json"))
            .map_or(json!({}), |t| serde_json::from_slice(&t).unwrap())
    }

    /// The flags a reinstall here must have.
    fn flags(&self) -> Vec<String> {
        let s = |p: &Path| p.to_string_lossy().into_owned();
        vec![
            "install".into(),
            "--runtime".into(),
            s(self.rt.path()),
            "--claude-config".into(),
            s(&self.claude),
        ]
    }
}

#[cfg(windows)]
fn zip_command(staging: &Path, folder: &str, zip: &Path) -> Command {
    let tar = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("tar.exe");
    let mut cmd = Command::new(tar);
    cmd.arg("-a").arg("-cf").arg(zip).arg("-C").arg(staging).arg(folder);
    cmd
}

#[cfg(target_os = "macos")]
fn zip_command(staging: &Path, folder: &str, zip: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/ditto");
    cmd.args(["-c", "-k", "--keepParent"]).arg(staging.join(folder)).arg(zip);
    cmd
}

fn lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn answer(out: &Output) -> (Value, i32) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last = stdout
        .lines()
        .last()
        .unwrap_or_else(|| panic!("no answer on stdout; stderr: {}", String::from_utf8_lossy(&out.stderr)));
    let value = serde_json::from_str(last).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    (value, out.status.code().unwrap_or(-1))
}

#[test]
fn nothing_newer_is_current() {
    let s = Setup::new();
    s.release("sha256:00");
    std::fs::write(
        s.rt.path().join("registration-v2.json"),
        std::fs::read_to_string(s.rt.path().join("registration-v2.json")).unwrap().replace("0.1.0", "0.2.0"),
    )
    .unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "current", "installed": "0.2.0", "latest": TAG }));
    assert_eq!(code, 0);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert!(!s.gh_calls().iter().any(|c| c[..2] == ["release", "download"]), "{:?}", s.gh_calls());
}

#[test]
fn a_newer_release_is_checked_then_installed_where_the_old_one_was() {
    let s = Setup::new();
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    assert_eq!(code, 0);
    assert_eq!(s.installed_version(), json!("0.2.0"));
    assert_eq!(s.installs(), [("bundle".to_owned(), s.flags())]);

    let calls = s.gh_calls();
    assert!(
        calls.iter().all(|c| c.windows(2).any(|w| w == ["-R", REPO])),
        "every call names the repository: {calls:?}"
    );
    let verify =
        calls.iter().find(|c| c[..2] == ["attestation", "verify"]).expect("the attestation is checked");
    let after = |flag: &str| verify.iter().position(|a| a == flag).map(|i| verify[i + 1].as_str());
    assert_eq!(after("--signer-workflow"), Some("example/phantab/.github/workflows/release.yml"));
    assert_eq!(after("--source-ref"), Some("refs/tags/v0.2.0"));
    assert!(verify.iter().any(|a| a == "--deny-self-hosted-runners"), "{verify:?}");
    assert!(!s.rt.path().join("updates").join(TAG).exists(), "the download is cleaned up");
    assert!(!s.rt.path().join("updates").join("transaction.json").exists());
    assert_eq!(s.failures(), json!({}));
}

#[test]
fn a_zip_that_does_not_match_githubs_digest_installs_nothing() {
    let s = Setup::new();
    s.release(&format!("sha256:{}", hex(b"another zip")));
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("digest"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.installed_version(), json!("0.1.0"));
    assert_eq!(s.failures(), json!({ TAG: 1 }));
}

#[test]
fn a_zip_with_no_build_attestation_installs_nothing() {
    let s = Setup::new();
    std::fs::write(s.gh.join("attest-fail"), "").unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("attestation"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.failures(), json!({ TAG: 1 }));
}

/// An install that breaks halfway is put back by the kept copy, with the same flags.
#[test]
fn a_failed_install_is_rolled_back_with_the_same_flags() {
    let s = Setup::new();
    std::fs::write(
        s.rt.path().join("fake-install.json"),
        json!({ "bundle": { "version": "0.2.0", "fail": true }, "rollback": { "version": "0.1.0" } })
            .to_string(),
    )
    .unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("0.1.0 was put back"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [("bundle".to_owned(), s.flags()), ("rollback".to_owned(), s.flags())]);
    assert_eq!(s.installed_version(), json!("0.1.0"));
    assert!(!s.rt.path().join("updates").join("transaction.json").exists());
    assert_eq!(s.failures(), json!({ TAG: 1 }));
}

/// A run that stopped mid-install (its journal still there) is rolled back first, and counted.
#[test]
fn an_interrupted_install_is_rolled_back_at_the_next_run() {
    let s = Setup::new();
    let updates = s.rt.path().join("updates");
    std::fs::create_dir_all(updates.join("rollback")).unwrap();
    std::fs::copy(FAKE_INSTALLER, updates.join("rollback").join(format!("phantab{EXE}"))).unwrap();
    let flags = &s.flags()[1..];
    let journal = json!({ "tag": "v0.1.5", "from": "0.1.0", "phase": "installing", "flags": flags });
    std::fs::write(updates.join("transaction.json"), journal.to_string()).unwrap();

    let (answer, _) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    let roles: Vec<_> = s.installs().into_iter().map(|(role, _)| role).collect();
    assert_eq!(roles, ["rollback", "bundle"]);
    assert!(!updates.join("transaction.json").exists());
    assert_eq!(s.failures(), json!({ "v0.1.5": 1 }));
}

#[test]
fn a_release_that_failed_three_times_is_skipped() {
    let s = Setup::new();
    std::fs::create_dir_all(s.rt.path().join("updates")).unwrap();
    std::fs::write(s.rt.path().join("updates").join("failures.json"), json!({ TAG: 3 }).to_string()).unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "skipped", "{answer}");
    assert_eq!((answer["installed"].clone(), answer["latest"].clone()), (json!("0.1.0"), json!(TAG)));
    assert_eq!(code, 0);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert!(!s.gh_calls().iter().any(|c| c[..2] == ["release", "download"]), "{:?}", s.gh_calls());
}

#[test]
fn no_github_cli_says_how_to_get_it() {
    let s = Setup::new();
    let empty = s.rt.path().join("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    let out = s.update_command(&[], &empty).output().unwrap();
    let (answer, code) = answer(&out);
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("install GitHub CLI (gh)"), "{answer}");
    assert_eq!(code, 1);
}

/// A running service with no page held hands over once the new build is in: it exits, and its next
/// start is from the new file.
#[test]
fn a_running_service_hands_over_to_the_new_build() {
    let s = Setup::new();
    let mut service = s.rt.serve();
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    assert_eq!(code, 0);
    assert!(service.wait_exit(Duration::from_secs(15)).is_some(), "the old service handed over and exited");
}

/// `--health` passes at once when the running service is the installed build.
#[test]
fn health_passes_when_the_service_runs_the_installed_build() {
    let s = Setup::new();
    let text = std::fs::read_to_string(s.rt.path().join("registration-v2.json")).unwrap();
    std::fs::write(
        s.rt.path().join("registration-v2.json"),
        text.replace("\"0.1.0\"", &format!("\"{}\"", env!("CARGO_PKG_VERSION"))),
    )
    .unwrap();
    let _service = s.rt.serve();
    let out = s.update_command(&["--health"], &s.path()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn an_unknown_argument_is_a_usage_error() {
    let s = Setup::new();
    let out = s.update_command(&["--force"], &s.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage: phantab update"));
}
