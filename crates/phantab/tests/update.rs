//! `phantab update` end to end, against a fake GitHub CLI and a fake release installer
//! (`tests/bin/fake_gh.rs`, `tests/bin/fake_installer.rs`), without the network or a real install
//! (docs/INSTALL-WINDOWS.md § Updating; THREAT-MODEL SR-54): the digests and the attestation are checked
//! before anything installs, and so are the bundle's shape and sums; a changed install is not kept to
//! roll back to; a failed install is rolled back with the same flags, an interrupted one at the next run;
//! a release that keeps failing is skipped, but only for failures of its checks or its install; one
//! update runs at a time; and a running service with no page held hands over to the new build.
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
        std::fs::write(&claude, r#"{"mcpServers":{"phantab":{"command":"p"}}}"#).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::copy(FAKE_INSTALLER, root.join("bin").join(format!("phantab{EXE}"))).unwrap();
        std::fs::create_dir_all(root.join("extension")).unwrap();
        std::fs::write(root.join("extension").join("manifest.json"), r#"{"version":"0.1.0"}"#).unwrap();
        let installed = hex(&std::fs::read(FAKE_INSTALLER).unwrap());
        let record = json!({
            (claude.to_string_lossy()): { "original": null, "installed": {}, "serverName": "phantab", "kind": "claude" },
            "binary": { "path": root.join("bin").join(format!("phantab{EXE}")), "sha256": installed, "version": "0.1.0" },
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
        self.publish_changed(|_| {});
    }

    /// [`Setup::publish`], with `change` run on the staging folder (holding the bundle folder) before it
    /// is zipped: the zip holds whatever is in it then.
    fn publish_changed(&self, change: impl FnOnce(&Path)) {
        let (zip_name, folder) = BUNDLE;
        let staging = self.rt.path().join("staging");
        let _ = std::fs::remove_dir_all(&staging);
        let dir = staging.join(folder);
        std::fs::create_dir_all(dir.join("extension")).unwrap();
        let installer = std::fs::read(FAKE_INSTALLER).unwrap();
        let manifest = br#"{"version":"0.2.0"}"#;
        std::fs::write(dir.join(format!("phantab{EXE}")), &installer).unwrap();
        std::fs::write(dir.join("extension").join("manifest.json"), manifest).unwrap();
        let sums = format!("{}  phantab{EXE}\n{}  extension/manifest.json\n", hex(&installer), hex(manifest));
        std::fs::write(dir.join("SHA256SUMS.txt"), sums).unwrap();
        change(&staging);

        let zip = self.gh.join("assets").join(zip_name);
        let _ = std::fs::remove_file(&zip);
        let status = zip_command(&staging, &zip).status().unwrap();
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
        self.release_marked(digest, false, false);
    }

    fn release_marked(&self, digest: &str, draft: bool, prerelease: bool) {
        let (zip_name, _) = BUNDLE;
        let release = json!({
            "tagName": TAG, "isDraft": draft, "isPrerelease": prerelease,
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

    /// The fake installer's control file: each role's version, and whether it fails.
    fn control(&self, bundle: &Value, rollback: &Value) {
        let control = json!({ "bundle": bundle, "rollback": rollback });
        std::fs::write(self.rt.path().join("fake-install.json"), control.to_string()).unwrap();
    }

    fn journal(&self) -> Option<Value> {
        let path = self.rt.path().join("updates").join("transaction.json");
        std::fs::read(path).ok().map(|t| serde_json::from_slice(&t).unwrap())
    }

    fn failures(&self) -> Value {
        std::fs::read(self.rt.path().join("updates").join("failures.json"))
            .map_or(json!({}), |t| serde_json::from_slice(&t).unwrap())
    }

    /// The flags a reinstall here must have.
    fn flags(&self) -> Vec<String> {
        self.flags_for("phantab", &self.claude)
    }

    /// The flags of a reinstall of the Claude config `client`, recorded under the server name `name`.
    fn flags_for(&self, name: &str, client: &Path) -> Vec<String> {
        let s = |p: &Path| p.to_string_lossy().into_owned();
        vec![
            "install".into(),
            "--runtime".into(),
            s(self.rt.path()),
            "--server-name".into(),
            name.into(),
            "--claude-config".into(),
            s(client),
        ]
    }

    /// Records a second Claude config, under the server name `name`, as an earlier install under that
    /// name left it. Returns its path.
    fn add_client(&self, name: &str) -> PathBuf {
        let client = self.rt.path().join("home").join(format!("{name}.claude.json"));
        std::fs::write(&client, json!({ "mcpServers": { name: { "command": "p" } } }).to_string()).unwrap();
        let path = self.rt.path().join("registration-v2.json");
        let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record[client.to_string_lossy().as_ref()] =
            json!({ "original": null, "installed": {}, "serverName": name, "kind": "claude" });
        std::fs::write(path, record.to_string()).unwrap();
        client
    }
}

/// Zips everything in `staging`, each at the zip's top.
#[cfg(windows)]
fn zip_command(staging: &Path, zip: &Path) -> Command {
    let tar = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("tar.exe");
    let mut cmd = Command::new(tar);
    cmd.arg("-a").arg("-cf").arg(zip).arg("-C").arg(staging);
    for entry in std::fs::read_dir(staging).unwrap() {
        cmd.arg(entry.unwrap().file_name());
    }
    cmd
}

#[cfg(target_os = "macos")]
fn zip_command(staging: &Path, zip: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/ditto");
    cmd.args(["-c", "-k"]).arg(staging).arg(zip);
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
    assert_eq!(
        after("--cert-identity"),
        Some("https://github.com/example/phantab/.github/workflows/release.yml@refs/tags/v0.2.0")
    );
    assert!(
        !verify.iter().any(|a| a == "--signer-workflow"),
        "a prefix regex, not an exact name: {verify:?}"
    );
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

/// A failed attestation check installs nothing. It is not counted against the release: an old `gh` or
/// Sigstore out of reach fails it the same way, and a good release must not be skipped for that.
#[test]
fn a_zip_with_no_build_attestation_installs_nothing() {
    let s = Setup::new();
    std::fs::write(s.gh.join("attest-fail"), "").unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    let reason = answer["reason"].as_str().unwrap();
    assert!(reason.contains("has no build attestation"), "{answer}");
    // What a person can fix is named: an older gh, or the repository's case.
    assert!(reason.contains("(gh 2.68 or later; an updateRepository must be spelled in"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.installed_version(), json!("0.1.0"));
    assert_eq!(s.failures(), json!({}));
}

/// The zip matches GitHub and is attested, but a file in it is not the one its sums name.
#[test]
fn a_bundle_that_does_not_match_its_sums_installs_nothing() {
    let s = Setup::new();
    s.publish_changed(|staging| {
        std::fs::write(staging.join(BUNDLE.1).join("extension").join("manifest.json"), "{}").unwrap();
    });
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("does not match SHA256SUMS.txt"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.failures(), json!({ TAG: 1 }));
}

/// The zip holds its bundle folder and something beside it: nothing is unzipped into use.
#[test]
fn a_zip_holding_more_than_the_bundle_folder_installs_nothing() {
    let s = Setup::new();
    s.publish_changed(|staging| std::fs::write(staging.join("extra.txt"), "x").unwrap());
    let (answer, code) = s.update();
    assert_eq!(answer["state"], "error", "{answer}");
    assert!(answer["reason"].as_str().unwrap().contains("does not hold just"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.failures(), json!({ TAG: 1 }));
}

/// GitHub's "latest" is never a draft or a pre-release; an answer that says otherwise is refused before
/// anything is downloaded.
#[test]
fn a_draft_or_pre_release_is_never_installed() {
    let s = Setup::new();
    for (draft, prerelease) in [(true, false), (false, true)] {
        let hash = hex(&std::fs::read(s.gh.join("assets").join(BUNDLE.0)).unwrap());
        s.release_marked(&format!("sha256:{hash}"), draft, prerelease);
        let (answer, code) = s.update();
        assert_eq!(answer["state"], "error", "{answer}");
        assert!(answer["reason"].as_str().unwrap().contains("not a published release"), "{answer}");
        assert_eq!(code, 1);
    }
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert!(!s.gh_calls().iter().any(|c| c[..2] == ["release", "download"]), "{:?}", s.gh_calls());
}

/// The rollback installs from its own copy, where install's refusal of a changed installed extension
/// never looks, so a changed binary or extension is refused before anything is copied or installed.
#[test]
fn a_changed_install_is_not_kept_to_roll_back_to() {
    let s = Setup::new();
    let root = s.rt.path();
    let binary = root.join("bin").join(format!("phantab{EXE}"));
    let original = std::fs::read(&binary).unwrap();
    std::fs::write(&binary, b"a changed binary").unwrap();
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("not the binary install wrote"), "{answer}");
    assert_eq!(code, 1);
    std::fs::write(&binary, original).unwrap();

    let extension = root.join("extension");
    let files = phantab::extension_files::hashes(&extension).unwrap();
    std::fs::write(root.join("extension-files.json"), phantab::extension_files::render(&files)).unwrap();
    std::fs::write(extension.join("manifest.json"), r#"{"version":"changed"}"#).unwrap();
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("extension's files changed"), "{answer}");
    assert_eq!(code, 1);

    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.installed_version(), json!("0.1.0"));
    assert_eq!(s.failures(), json!({}), "the release is not at fault");
    assert_eq!(s.journal(), None);
}

/// Marks the install as one that records its extension's files (SR-74), as every install since does.
fn mark_recorded(s: &Setup) {
    let mut config: Value =
        serde_json::from_slice(&std::fs::read(s.rt.path().join("config.json")).unwrap()).unwrap();
    config[phantab::extension_files::MARKER] = json!(true);
    s.rt.write_config(&config);
}

/// An install as it is since SR-74, its extension's files recorded and unchanged, is kept and updated.
#[test]
fn an_install_whose_files_match_their_record_updates() {
    let s = Setup::new();
    let root = s.rt.path();
    let files = phantab::extension_files::hashes(&root.join("extension")).unwrap();
    std::fs::write(root.join("extension-files.json"), phantab::extension_files::render(&files)).unwrap();
    mark_recorded(&s);
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    assert_eq!(code, 0);
}

/// Deleting the record of the extension's files must not turn its check off: an install that records
/// them and has none is refused, as `doctor` and install refuse it.
#[test]
fn an_install_whose_record_of_files_was_deleted_is_not_kept() {
    let s = Setup::new();
    mark_recorded(&s);
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("cannot be checked"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert_eq!(s.failures(), json!({}), "the release is not at fault");
}

/// A release tagged with another version than its build installs, but every later run would see it as
/// older than its tag and install it again: it is a failed install, put back and counted.
#[test]
fn a_release_whose_build_is_not_its_tag_is_put_back() {
    let s = Setup::new();
    s.control(&json!({ "version": "0.1.9" }), &json!({ "version": "0.1.0" }));
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("its tag and its build disagree"), "{answer}");
    assert_eq!(code, 1);
    let roles: Vec<_> = s.installs().into_iter().map(|(role, _)| role).collect();
    assert_eq!(roles, ["bundle", "rollback"]);
    assert_eq!(s.installed_version(), json!("0.1.0"));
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

/// Clients recorded under two server names (one left by a trial install under another name): one install
/// takes one name, so each name is installed on its own, with `--server-name`. Before, the update ran one
/// install for all of them, which refused, and so did the rollback, leaving the journal behind.
#[test]
fn clients_recorded_under_two_names_are_installed_one_name_at_a_time() {
    let s = Setup::new();
    let trial = s.add_client("trial");
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    assert_eq!(code, 0);
    let bundle = |name: &str, client: &Path| ("bundle".to_owned(), s.flags_for(name, client));
    assert_eq!(s.installs(), [bundle("phantab", &s.claude), bundle("trial", &trial)]);
    assert_eq!(s.journal(), None);
}

/// The rollback of a failed install puts back each server name the same way.
#[test]
fn clients_recorded_under_two_names_are_rolled_back_one_name_at_a_time() {
    let s = Setup::new();
    let trial = s.add_client("trial");
    s.control(&json!({ "version": "0.2.0", "fail": true }), &json!({ "version": "0.1.0" }));
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("0.1.0 was put back"), "{answer}");
    assert_eq!(code, 1);
    let rollback = |name: &str, client: &Path| ("rollback".to_owned(), s.flags_for(name, client));
    let installs = s.installs();
    assert_eq!(installs[1..], [rollback("phantab", &s.claude), rollback("trial", &trial)], "{installs:?}");
    assert_eq!(s.journal(), None);
}

/// When the rollback fails too, the error says how out, the journal stays, and the failure is counted
/// once: each later run tries the rollback first, and stops at it until it works.
#[test]
fn a_failed_rollback_keeps_the_journal_and_says_how_out() {
    let s = Setup::new();
    s.control(&json!({ "version": "0.2.0", "fail": true }), &json!({ "version": "0.1.0", "fail": true }));
    let (answer, code) = s.update();
    let reason = answer["reason"].as_str().unwrap();
    assert!(reason.contains("putting 0.1.0 back failed too"), "{answer}");
    assert!(reason.contains("phantab install from a release bundle by hand"), "{answer}");
    assert!(reason.contains("transaction.json"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.journal().unwrap()["counted"], json!(true));
    assert_eq!(s.failures(), json!({ TAG: 1 }));

    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("putting the old one back failed"), "{answer}");
    assert_eq!(code, 1);
    let roles: Vec<_> = s.installs().into_iter().map(|(role, _)| role).collect();
    assert_eq!(roles, ["bundle", "rollback", "rollback"], "the next run stops at the rollback");

    s.control(&json!({ "version": "0.2.0" }), &json!({ "version": "0.1.0" }));
    let (answer, _) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    assert_eq!(s.journal(), None);
    assert_eq!(s.failures(), json!({}), "counted once, and cleared by the install that worked");
}

/// The run whose rollback failed counted its failure; the next run, putting the old one back, does not
/// count it again. Its attestation then fails, which is not counted, so nothing clears the count.
#[test]
fn a_failed_rollback_is_counted_once() {
    let s = Setup::new();
    s.control(&json!({ "version": "0.2.0", "fail": true }), &json!({ "version": "0.1.0", "fail": true }));
    let _ = s.update();
    assert_eq!(s.failures(), json!({ TAG: 1 }));
    s.control(&json!({ "version": "0.2.0" }), &json!({ "version": "0.1.0" }));
    std::fs::write(s.gh.join("attest-fail"), "").unwrap();
    let (answer, _) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("attestation"), "{answer}");
    assert_eq!(s.journal(), None, "the old one is back");
    assert_eq!(s.failures(), json!({ TAG: 1 }), "counted once");
}

/// A journal with no install flags would reinstall with install's defaults, not where this install is.
#[test]
fn a_journal_with_no_flags_is_refused() {
    let s = Setup::new();
    let updates = s.rt.path().join("updates");
    std::fs::create_dir_all(updates.join("rollback")).unwrap();
    std::fs::copy(FAKE_INSTALLER, updates.join("rollback").join(format!("phantab{EXE}"))).unwrap();
    std::fs::write(updates.join("transaction.json"), json!({ "tag": "v0.1.5", "flags": [] }).to_string())
        .unwrap();
    let (answer, code) = s.update();
    assert!(answer["reason"].as_str().unwrap().contains("names no install flags"), "{answer}");
    assert_eq!(code, 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
}

/// A second update while one runs does nothing.
#[test]
fn a_second_update_while_one_runs_does_nothing() {
    let s = Setup::new();
    let updates = s.rt.path().join("updates");
    std::fs::create_dir_all(&updates).unwrap();
    let lock =
        std::fs::File::options().create(true).truncate(false).write(true).open(updates.join("update.lock"));
    let lock = lock.unwrap();
    lock.lock().unwrap();
    let (answer, code) = s.update();
    assert_eq!(answer, json!({ "state": "skipped", "reason": "another phantab update is running" }));
    assert_eq!(code, 0);
    assert_eq!(s.installs(), [] as [Install; 0]);
    assert!(s.gh_calls().is_empty(), "{:?}", s.gh_calls());
    drop(lock);
    assert_eq!(s.update().0["state"], "updated");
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

/// A run under two server names that stopped mid-install left one list of flags per install: the next
/// run puts each back, then updates.
#[test]
fn an_interrupted_install_under_two_names_is_rolled_back_at_the_next_run() {
    let s = Setup::new();
    let trial = s.add_client("trial");
    let updates = s.rt.path().join("updates");
    std::fs::create_dir_all(updates.join("rollback")).unwrap();
    std::fs::copy(FAKE_INSTALLER, updates.join("rollback").join(format!("phantab{EXE}"))).unwrap();
    let flags = [&s.flags()[1..], &s.flags_for("trial", &trial)[1..]];
    let journal = json!({ "tag": "v0.1.5", "from": "0.1.0", "phase": "installing", "flags": flags });
    std::fs::write(updates.join("transaction.json"), journal.to_string()).unwrap();

    let (answer, _) = s.update();
    assert_eq!(answer, json!({ "state": "updated", "from": "0.1.0", "to": "0.2.0" }), "{answer}");
    let installs = s.installs();
    let rollback = |name: &str, client: &Path| ("rollback".to_owned(), s.flags_for(name, client));
    assert_eq!(installs[..2], [rollback("phantab", &s.claude), rollback("trial", &trial)], "{installs:?}");
    assert_eq!(installs.len(), 4, "then the update installs both: {installs:?}");
    assert!(!updates.join("transaction.json").exists());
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

/// `--health` passes at once when the running service is the installed build, and lists it as a piece.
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
    let said: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(said["state"], "current", "{said}");
    assert_eq!(said["pieces"]["service"]["state"], "current", "{said}");
    assert_eq!(said["pieces"]["mcp"], json!([]), "no agent process here: {said}");
}

/// `--health` names each agent process on another build by the client app its heartbeat named, and says
/// one with no front needs its client restarted, without failing (THREAT-MODEL SR-98). The heartbeats
/// are written here in the shape a chat's `phantab mcp` sends; the client id is never shown.
#[test]
fn health_names_an_older_agent_process_by_its_client_app() {
    let s = Setup::new();
    let text = std::fs::read_to_string(s.rt.path().join("registration-v2.json")).unwrap();
    std::fs::write(
        s.rt.path().join("registration-v2.json"),
        text.replace("\"0.1.0\"", &format!("\"{}\"", env!("CARGO_PKG_VERSION"))),
    )
    .unwrap();
    let service = s.rt.serve();
    let beat = json!({
        "version": "0.6.15", "pid": 4242, "started": 1_700,
        "client": { "name": "claude-code", "version": "2.1.348" }, "front": null, "switch": null,
    });
    assert_eq!(
        service.rpc("heartbeat", &beat, "session:secret-chat")["result"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    // One from before 0.6.15 sends nothing.
    service.rpc("heartbeat", &json!({}), "session:secret-older");
    let out = s.update_command(&["--health"], &s.path()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let said: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(said["state"], "current", "{said}");
    let reason = said["reason"].as_str().unwrap();
    assert!(
        reason.ends_with(&format!(
            "2 agent connections run 0.6.15, a build before 0.6.15, not the installed {}. Needs its client \
             restarted once: claude-code 2.1.348 (pid 4242), an agent.",
            env!("CARGO_PKG_VERSION")
        )),
        "{reason}"
    );
    let mcp = said["pieces"]["mcp"].as_array().unwrap();
    assert_eq!(mcp[0]["client"], json!({ "name": "claude-code", "version": "2.1.348" }), "{said}");
    assert_eq!((&mcp[0]["moves"], &mcp[1]["moves"]), (&json!("restart"), &json!("restart")), "{said}");
    assert!(!out.stdout.windows(6).any(|w| w == b"secret"), "{said}");
}

#[test]
fn an_unknown_argument_is_a_usage_error() {
    let s = Setup::new();
    let out = s.update_command(&["--force"], &s.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Usage: phantab update"));
}

impl Setup {
    fn candidate(&self, tag: &str, date: &str) -> Value {
        let mut v: Value =
            serde_json::from_slice(&std::fs::read(self.gh.join("release.json")).unwrap()).unwrap();
        for (id, a) in v["assets"].as_array_mut().unwrap().iter_mut().enumerate() {
            a["id"] = json!(id + 1);
            a["created_at"] = json!(date);
            a["state"] = json!("uploaded");
        }
        json!({"id":42,"tag_name":tag,"published_at":date,"draft":false,"prerelease":false,"assets":v["assets"]})
    }

    fn api(&self, name: &str, body: &Value, more: bool) {
        let link = if more { "Link: <https://example.invalid/>; rel=\"next\"\r\n" } else { "" };
        std::fs::write(
            self.gh.join(name),
            format!("HTTP/2.0 200 OK\r\nDate: Tue, 15 Dec 2026 21:45:00 GMT\r\n{link}\r\n{body}"),
        )
        .unwrap();
    }

    fn aged(&self) -> (Value, i32) {
        answer(&self.update_command(&["--min-age", "48h"], &self.path()).output().unwrap())
    }
}

#[test]
fn age_selects_highest_eligible_across_pages() {
    let s = Setup::new();
    let old = "2026-12-13T21:45:00Z";
    let eligible = s.candidate(TAG, old);
    s.api(
        "page-1",
        &json!([s.candidate("v0.10.0", "2026-12-15T15:45:00Z"), s.candidate("v0.1.9", old)]),
        true,
    );
    s.api("page-2", &json!([eligible]), false);
    s.api("id-42", &eligible, false);
    let (v, exit) = s.aged();
    assert_eq!(exit, 0, "{v}");
    assert_eq!(v["selected"], TAG);
    assert_eq!(v["latest"], "v0.10.0");
    assert_eq!(s.installed_version(), "0.2.0");
}

#[test]
fn replacements_restart_age_and_waiting_never_downloads() {
    let s = Setup::new();
    let old = "2026-12-12T00:00:00Z";
    let mut zip = s.candidate(TAG, old);
    zip["assets"][0]["created_at"] = json!("2026-12-14T01:00:00Z");
    let mut side = s.candidate("v0.3.0", old);
    side["assets"][1]["created_at"] = json!("2026-12-14T00:00:00Z");
    let mut preview = s.candidate("v0.4.0", old);
    preview["prerelease"] = json!(true);
    let mut draft = s.candidate("v0.5.0", old);
    draft["draft"] = json!(true);
    s.api(
        "page-1",
        &json!([
            zip,
            side,
            preview,
            draft,
            s.candidate("v0.6.0-beta", old),
            s.candidate("v0.7.0", "2027-01-01T00:00:00Z")
        ]),
        false,
    );
    let (v, exit) = s.aged();
    assert_eq!(exit, 0, "{v}");
    assert_eq!(v["code"], "waiting_for_age");
    assert_eq!(v["nextEligibleAt"], "2026-12-16T00:00:00Z");
    s.api("page-1", &json!([s.candidate("v0.0.9", old)]), false);
    assert_eq!(s.aged().0["code"], "up_to_date");
    assert!(s.gh_calls().iter().all(|a| a[0] == "api"));
}

#[test]
fn incomplete_or_changed_release_fails_closed() {
    let s = Setup::new();
    let mut row = s.candidate(TAG, "2026-12-10T00:00:00Z");
    s.api("page-1", &json!([row]), true);
    assert_eq!(s.aged().1, 1);
    s.api("page-1", &json!([row]), false);
    row["assets"][0]["id"] = json!(98);
    s.api("id-42", &row, false);
    assert!(s.aged().0["reason"].as_str().unwrap().contains("changed during download"));
    row["published_at"] = Value::Null;
    s.api("page-1", &json!([row]), false);
    assert_eq!(s.aged().1, 1);
    assert_eq!(s.installed_version(), "0.1.0");
    assert_eq!(s.installs(), Vec::<Install>::new());
}

#[test]
fn remembered_block_stops_before_download_until_explicit_retry() {
    let s = Setup::new();
    let row = s.candidate(TAG, "2026-12-10T00:00:00Z");
    s.api("page-1", &json!([row]), false);
    s.api("id-42", &row, false);
    let dir = s.rt.path().join("updates");
    let mut old = s.rt.serve();
    let out = s
        .update_command(&["--min-age", "48h"], &s.path())
        .env("PHANTAB_TEST_DENY_UPDATE", "1")
        .output()
        .unwrap();
    let (first, status) = answer(&out);
    assert_eq!(status, 1);
    assert_eq!(first["code"], "execution_blocked", "{first}");
    assert_eq!(first["firstOccurrence"], true);
    assert_eq!(first["handover"]["to"], "0.1.0");
    assert!(old.wait_exit(Duration::from_secs(15)).is_some());
    assert_eq!(s.installed_version(), "0.1.0");
    assert!(!dir.join("transaction.json").exists());
    assert!(!dir.join("failures.json").exists());
    let mut stale = s.rt.serve();
    let calls = s.gh_calls().len();
    let (v, exit) = s.aged();
    assert_eq!(exit, 1);
    assert_eq!(v["code"], "execution_blocked");
    assert_eq!(v["firstOccurrence"], false);
    assert_eq!(v["handover"]["to"], "0.1.0");
    assert!(stale.wait_exit(Duration::from_secs(15)).is_some());
    assert_eq!(s.gh_calls().len(), calls + 1);
    assert_eq!(s.installs(), Vec::<Install>::new());
    let out = s.update_command(&["--retry-blocked", "--min-age", "48h"], &s.path()).output().unwrap();
    assert_eq!(answer(&out).0["code"], "installed");
    assert_eq!(s.installed_version(), "0.2.0");
}

#[test]
fn second_launch_denied_restores_both_clients_before_remembering_the_block() {
    let s = Setup::new();
    let trial = s.add_client("trial");
    let row = s.candidate(TAG, "2026-12-10T00:00:00Z");
    s.api("page-1", &json!([row]), false);
    s.api("id-42", &row, false);
    let out = s
        .update_command(&["--min-age", "48h"], &s.path())
        .env("PHANTAB_TEST_DENY_UPDATE", "trial")
        .output()
        .unwrap();
    let (v, status) = answer(&out);
    assert_eq!(status, 1);
    assert_eq!(v["code"], "execution_blocked", "{v}");
    assert_eq!(v["firstOccurrence"], true);
    assert_eq!(
        s.installs(),
        [
            ("bundle".to_owned(), s.flags_for("phantab", &s.claude)),
            ("rollback".to_owned(), s.flags_for("phantab", &s.claude)),
            ("rollback".to_owned(), s.flags_for("trial", &trial)),
        ]
    );
    assert_eq!(s.installed_version(), "0.1.0");
    assert_eq!(s.journal(), None);
    assert_eq!(s.failures(), json!({}));
    assert_eq!(s.aged().0["firstOccurrence"], false);
    assert_eq!(s.installs().len(), 3);
}

#[test]
fn failed_recovery_takes_priority_over_a_denied_second_launch() {
    let s = Setup::new();
    s.add_client("trial");
    s.control(&json!({"version":"0.2.0"}), &json!({"version":"0.1.0","fail":true}));
    let row = s.candidate(TAG, "2026-12-10T00:00:00Z");
    s.api("page-1", &json!([row]), false);
    s.api("id-42", &row, false);
    let out = s
        .update_command(&["--min-age", "48h"], &s.path())
        .env("PHANTAB_TEST_DENY_UPDATE", "trial")
        .output()
        .unwrap();
    let calls = s.gh_calls();
    for (v, exit) in [answer(&out), s.aged()] {
        assert_eq!(exit, 1);
        assert_eq!(v["code"], "recovery_required", "{v}");
        assert!(v["reason"].as_str().unwrap().contains("transaction.json"));
    }
    assert!(s.journal().is_some());
    assert!(!s.rt.path().join("updates/blocked.json").exists());
    assert_eq!(s.gh_calls(), calls);
    assert_eq!(s.installs().len(), 3);
}

#[test]
fn invalid_age_options_are_usage_errors() {
    let s = Setup::new();
    for args in [
        "--min-age",
        "--retry-blocked",
        "--min-age 0h",
        "--min-age 1d",
        "--min-age -1h",
        "--min-age 18446744073709551615h",
        "--min-age 1h --health",
        "--min-age 1h --min-age 2h",
    ] {
        let out = s.update_command(&args.split_whitespace().collect::<Vec<_>>(), &s.path()).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args}");
    }
    assert_eq!(s.gh_calls(), Vec::<Vec<String>>::new());
}

#[test]
fn december_releases_pick_0611_and_ignore_an_unrelated_upload() {
    let s = Setup::new();
    let path = s.rt.path().join("registration-v2.json");
    let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["binary"]["version"] = json!("0.6.4");
    std::fs::write(path, record.to_string()).unwrap();
    std::fs::write(s.rt.path().join("fake-install.json"), json!({"bundle":{"version":"0.6.11"}}).to_string())
        .unwrap();
    let mut row = s.candidate("v0.6.11", "2026-12-13T21:05:55Z");
    row["assets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":"other.zip","created_at":"2026-12-15T18:00:00Z"}));
    s.api(
        "page-1",
        &json!([
            s.candidate("v0.6.15", "2026-12-15T18:47:10Z"),
            s.candidate("v0.6.14", "2026-12-15T06:31:59Z"),
            s.candidate("v0.6.13", "2026-12-15T03:07:02Z"),
            s.candidate("v0.6.12", "2026-12-14T23:33:40Z"),
            row,
            s.candidate("v0.6.10", "2026-12-13T06:06:11Z")
        ]),
        false,
    );
    s.api("id-42", &row, false);
    let dir = s.rt.path().join("updates");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("blocked.json"),
        json!({(format!("{REPO}/{}",BUNDLE.0)):"sha256:older"}).to_string(),
    )
    .unwrap();
    let (v, exit) = s.aged();
    assert_eq!(exit, 0, "{v}");
    assert_eq!(v["selected"], "v0.6.11");
    assert_eq!(s.installed_version(), "0.6.11");
    let downloads: Vec<_> = s.gh_calls().into_iter().filter(|a| a[0] == "release").collect();
    assert_eq!(downloads.len(), 1);
    assert_eq!(downloads[0][2], "v0.6.11");
}

#[test]
fn quarantine_still_retries_an_earlier_handover() {
    let s = Setup::new();
    let mut stale = s.rt.serve();
    let row = s.candidate(TAG, "2026-12-10T00:00:00Z");
    s.api("page-1", &json!([row]), false);
    let dir = s.rt.path().join("updates");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("failures.json"), json!({ TAG: 3 }).to_string()).unwrap();
    let (v, exit) = s.aged();
    assert_eq!(exit, 0);
    assert_eq!(v["code"], "quarantined");
    assert_eq!(v["handover"]["to"], "0.1.0");
    assert!(stale.wait_exit(Duration::from_secs(15)).is_some());
    assert_eq!(s.gh_calls().len(), 1);
    assert_eq!(s.installs(), [] as [Install; 0]);
}
