//! A release, from GitHub through `gh` to a checked folder: which release is the latest, its download,
//! the three checks on the zip (the API digest, the `.sha256` beside it, the build attestation), the
//! unzip, and the bundle's own `SHA256SUMS.txt`.
//!
//! Everything that leaves the machine goes through the owner's GitHub CLI, so phantab carries no HTTP or
//! TLS client of its own for this (THREAT-MODEL SR-54).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;
use sha2::Digest as _;

/// This platform's release bundle: the zip's asset name and the one folder it holds. `None` where no
/// bundle is built.
#[must_use]
pub fn bundle() -> Option<(&'static str, &'static str)> {
    if cfg!(all(windows, target_arch = "x86_64")) {
        Some(("phantab-windows-x64-bundle.zip", "phantab-windows-x64"))
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some(("phantab-macos-arm64-bundle.zip", "phantab-macos-arm64"))
    } else {
        None
    }
}

/// `owner/name`, in the characters GitHub allows, and never starting with `-`, so it can never be read
/// as a flag by `gh`.
#[must_use]
pub fn repository_ok(repo: &str) -> bool {
    let ok = |part: &str| {
        !part.is_empty()
            && !part.starts_with(['-', '.'])
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    matches!(repo.split('/').collect::<Vec<_>>().as_slice(), [owner, name] if ok(owner) && ok(name))
}

/// A tag as `vMAJOR.MINOR.PATCH` (the `v` optional), as numbers. A pre-release or build suffix is no
/// version here: `update` follows published releases only.
#[must_use]
pub fn version(tag: &str) -> Option<(u64, u64, u64)> {
    let mut parts = tag.strip_prefix('v').unwrap_or(tag).split('.');
    let mut next =
        || parts.next().filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))?.parse().ok();
    let found = (next()?, next()?, next()?);
    parts.next().is_none().then_some(found)
}

/// `gh`, found on `PATH` by its full name. Relative `PATH` entries are skipped, so a `gh` in whatever folder
/// the caller runs from is never the one run.
#[must_use]
pub fn find_gh() -> Option<PathBuf> {
    let name = format!("gh{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|path| path.is_file())
}

/// The latest release of a repository, as `gh release view` gives it.
#[derive(Debug, Clone)]
pub struct Release {
    pub tag: String,
    /// The `sha256:…` digest GitHub computed for each asset, by name.
    pub digests: BTreeMap<String, String>,
}

/// The owner's `gh`, for one repository.
#[derive(Debug)]
pub struct Gh {
    pub program: PathBuf,
    pub repo: String,
}

impl Gh {
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        // Never a prompt or a pager, and plain text in any error it prints.
        cmd.env("GH_PROMPT_DISABLED", "1").env("GH_PAGER", "").env("NO_COLOR", "1").stdin(Stdio::null());
        cmd
    }

    pub(super) fn run(&self, what: &str, args: &[&std::ffi::OsStr]) -> Result<Vec<u8>> {
        let out =
            self.command().args(args).output().with_context(|| format!("Could not run gh to {what}"))?;
        if !out.status.success() {
            bail!("gh could not {what}: {}", last_line(&out.stderr));
        }
        Ok(out.stdout)
    }

    /// The latest published release: GitHub's "latest", which is never a draft or a pre-release (both
    /// are checked again here).
    ///
    /// # Errors
    /// `gh` failed, or its answer is not a published release.
    pub fn latest(&self) -> Result<Release> {
        let words = ["release", "view", "-R", &self.repo, "--json", "tagName,isDraft,isPrerelease,assets"];
        let out = self.run("read the latest release", &words.map(std::ffi::OsStr::new))?;
        let v: Value = serde_json::from_slice(&out).context("gh's release answer is not JSON")?;
        let tag = v["tagName"].as_str().context("gh's release answer names no tag")?.to_owned();
        if v["isDraft"] != Value::Bool(false) || v["isPrerelease"] != Value::Bool(false) {
            bail!("{tag} is a draft or a pre-release, not a published release");
        }
        let digests = v["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| Some((a["name"].as_str()?.to_owned(), a["digest"].as_str()?.to_owned())))
            .collect();
        Ok(Release { tag, digests })
    }

    /// Downloads `names` of release `tag` into `dir`, which must be empty.
    ///
    /// # Errors
    /// `gh` failed.
    pub fn download(&self, tag: &str, names: &[&str], dir: &Path) -> Result<()> {
        let mut args: Vec<&std::ffi::OsStr> =
            ["release", "download", tag, "-R", &self.repo].into_iter().map(std::ffi::OsStr::new).collect();
        for name in names {
            args.extend(["-p", name].map(std::ffi::OsStr::new));
        }
        args.extend([std::ffi::OsStr::new("-D"), dir.as_os_str()]);
        self.run(&format!("download {tag}"), &args).map(drop)
    }

    /// `gh attestation verify`: `file` was built by this repository's release workflow, from tag `tag`,
    /// on a GitHub-hosted runner. The only check of who made the file; the digests only say it is whole.
    ///
    /// The signer is named exactly, as the certificate's identity: before gh 2.102, `--signer-workflow`
    /// was a regular expression anchored only at its start, so `…/release.yml` also admitted a
    /// `release.ymlX.yml`. The identity holds the workflow file's path at the tag, not its content:
    /// whoever can push a tag can change that file in it (THREAT-MODEL T101). The identity is compared
    /// with its case: an `updateRepository` spelled `owner/name` in another case than GitHub's fails
    /// here on every release, so its error names that.
    ///
    /// # Errors
    /// No such attestation, or `gh` could not check.
    pub fn verify_attestation(&self, file: &Path, tag: &str) -> Result<()> {
        let source_ref = format!("refs/tags/{tag}");
        let identity = format!("https://github.com/{}/.github/workflows/release.yml@{source_ref}", self.repo);
        let args: Vec<&std::ffi::OsStr> = vec![
            "attestation".as_ref(),
            "verify".as_ref(),
            file.as_os_str(),
            "-R".as_ref(),
            self.repo.as_ref(),
            "--cert-identity".as_ref(),
            identity.as_ref(),
            "--source-ref".as_ref(),
            source_ref.as_ref(),
            "--deny-self-hosted-runners".as_ref(),
        ];
        self.run(&format!("verify the build attestation of {tag}"), &args).map(drop).with_context(|| {
            format!(
                "{tag} has no build attestation from {}'s release.yml that gh could find (gh 2.68 or later; \
                 an updateRepository must be spelled in GitHub's own case)",
                self.repo
            )
        })
    }
}

/// The last non-empty line a program wrote, for an error message.
pub(super) fn last_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no message").trim();
    line.chars().take(300).collect()
}

fn sha256_file(path: &Path) -> Result<String> {
    let data = std::fs::read(path).with_context(|| format!("Could not read {}", path.display()))?;
    Ok(crate::util::hex(&sha2::Sha256::digest(&data)))
}

/// The zip's two digest checks: GitHub's own `digest` of the asset, and the `.sha256` uploaded beside it.
///
/// # Errors
/// Either is missing or names another hash.
pub fn check_digests(release: &Release, zip: &Path, name: &str, sha256_file_path: &Path) -> Result<()> {
    let actual = sha256_file(zip)?;
    let digest = release.digests.get(name).with_context(|| format!("GitHub gave no digest for {name}"))?;
    if digest.strip_prefix("sha256:") != Some(actual.as_str()) {
        bail!("{name} does not match GitHub's digest of it");
    }
    let text = std::fs::read_to_string(sha256_file_path).context("Could not read the .sha256 file")?;
    match text.split_whitespace().collect::<Vec<_>>().as_slice() {
        [hash, file] if *file == name && hash.eq_ignore_ascii_case(&actual) => Ok(()),
        _ => bail!("{name} does not match its .sha256 file"),
    }
}

/// Unzips `zip` into the empty folder `into` with the system's own tool (Windows' `tar.exe`, macOS'
/// `ditto`), and returns the bundle folder `folder` in it, the only thing the zip may hold.
///
/// # Errors
/// The tool failed, or the zip holds anything but `folder`.
pub fn unzip(zip: &Path, into: &Path, folder: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(into).with_context(|| format!("Could not create {}", into.display()))?;
    let mut cmd = unzip_command(zip, into)?;
    let out = cmd.stdin(Stdio::null()).output().context("Could not run the unzip tool")?;
    if !out.status.success() {
        bail!("Could not unzip the bundle: {}", last_line(&out.stderr));
    }
    let names: Vec<_> = std::fs::read_dir(into)?.filter_map(|e| e.ok().map(|e| e.file_name())).collect();
    let dir = into.join(folder);
    if names != [std::ffi::OsString::from(folder)] || !dir.is_dir() {
        bail!("The bundle zip does not hold just {folder}/");
    }
    Ok(dir)
}

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // the same signature as the other platforms'
fn unzip_command(zip: &Path, into: &Path) -> Result<Command> {
    // By full path, so a same-named program on PATH is never the one run. Windows' bsdtar reads zips, and
    // refuses absolute paths and `..` in the archive unless told otherwise.
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    let mut cmd = Command::new(system.join("System32").join("tar.exe"));
    cmd.arg("-xf").arg(zip).arg("-C").arg(into);
    Ok(cmd)
}

#[cfg(target_os = "macos")]
#[allow(clippy::unnecessary_wraps)] // the same signature as the other platforms'
fn unzip_command(zip: &Path, into: &Path) -> Result<Command> {
    let mut cmd = Command::new("/usr/bin/ditto");
    cmd.args(["-x", "-k"]).arg(zip).arg(into);
    Ok(cmd)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn unzip_command(_zip: &Path, _into: &Path) -> Result<Command> {
    Err(anyhow!("phantab update supports Windows and macOS only."))
}

/// The bundle's `SHA256SUMS.txt` names every other file in `dir`, each by its hash: nothing is missing,
/// changed or added. Only plain files and folders: a link anywhere is refused.
///
/// # Errors
/// A file is missing, changed, unlisted or a link, or the list is malformed.
pub fn check_sums(dir: &Path) -> Result<()> {
    let text =
        std::fs::read_to_string(dir.join("SHA256SUMS.txt")).context("The bundle has no SHA256SUMS.txt")?;
    let mut listed = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) =
            line.split_once("  ").with_context(|| format!("SHA256SUMS.txt: bad line {line:?}"))?;
        let safe = Path::new(name).components().all(|c| matches!(c, Component::Normal(_)));
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || !safe {
            bail!("SHA256SUMS.txt: bad line {line:?}");
        }
        if listed.insert(name.to_owned(), hash.to_ascii_lowercase()).is_some() {
            bail!("SHA256SUMS.txt lists {name} twice");
        }
    }
    let mut found = Vec::new();
    walk(dir, "", &mut found)?;
    found.retain(|name| name != "SHA256SUMS.txt");
    for name in &found {
        let want = listed
            .remove(name)
            .with_context(|| format!("{name} is in the bundle but not in SHA256SUMS.txt"))?;
        if sha256_file(&dir.join(name))? != want {
            bail!("{name} does not match SHA256SUMS.txt");
        }
    }
    if let Some(name) = listed.keys().next() {
        bail!("{name} is in SHA256SUMS.txt but not in the bundle");
    }
    Ok(())
}

/// Every plain file under `dir`, as `/`-separated paths below it.
fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("Could not read {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| anyhow!("a bundle file name is not UTF-8"))?;
        let path = format!("{prefix}{name}");
        let kind = entry.file_type()?;
        if kind.is_dir() {
            walk(&entry.path(), &format!("{path}/"), out)?;
        } else if kind.is_file() {
            out.push(path);
        } else {
            bail!("{path} in the bundle is a link or not a plain file");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn versions_are_three_numbers() {
        assert_eq!(version("v0.7.0"), Some((0, 7, 0)));
        assert_eq!(version("1.10.2"), Some((1, 10, 2)));
        assert!(version("v0.7.0") > version("v0.6.12"));
        for bad in ["v0.7", "v0.7.0-rc1", "v0.7.0.1", "va.b.c", "", "v0..1", "v+1.0.0"] {
            assert_eq!(version(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_repository_is_owner_slash_name() {
        assert!(repository_ok("example/phantab"));
        assert!(repository_ok("a-b/c.d_e"));
        for bad in ["phantab", "a/b/c", "-R/x", "a/-x", "a/", "/b", "a b/c", "../x", "a/.."] {
            assert!(!repository_ok(bad), "{bad}");
        }
    }

    fn write_bundle(dir: &Path, files: &[(&str, &[u8])]) {
        let mut sums = String::new();
        for (name, data) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            let _ = writeln!(sums, "{}  {name}", crate::util::hex(&sha2::Sha256::digest(data)));
        }
        std::fs::write(dir.join("SHA256SUMS.txt"), sums).unwrap();
    }

    #[test]
    fn the_sums_must_name_every_file_exactly() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        write_bundle(dir, &[("phantab.exe", b"bin"), ("extension/manifest.json", b"{}")]);
        check_sums(dir).unwrap();

        std::fs::write(dir.join("extension/manifest.json"), b"{\"changed\":1}").unwrap();
        assert!(format!("{:#}", check_sums(dir).unwrap_err()).contains("does not match"));
        std::fs::write(dir.join("extension/manifest.json"), b"{}").unwrap();

        std::fs::write(dir.join("extra.js"), b"x").unwrap();
        assert!(format!("{:#}", check_sums(dir).unwrap_err()).contains("not in SHA256SUMS.txt"));
        std::fs::remove_file(dir.join("extra.js")).unwrap();

        std::fs::remove_file(dir.join("phantab.exe")).unwrap();
        assert!(format!("{:#}", check_sums(dir).unwrap_err()).contains("not in the bundle"));
    }

    #[test]
    fn a_sums_line_cannot_leave_the_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let hash = "0".repeat(64);
        std::fs::write(tmp.path().join("SHA256SUMS.txt"), format!("{hash}  ../outside\n")).unwrap();
        assert!(format!("{:#}", check_sums(tmp.path()).unwrap_err()).contains("bad line"));
    }

    /// A link in the bundle is refused wherever it points: the sums name plain files and folders only.
    #[test]
    fn a_link_in_the_bundle_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("bundle");
        std::fs::create_dir_all(&dir).unwrap();
        write_bundle(&dir, &[("phantab.exe", b"bin")]);
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        link_folder(&outside, &dir.join("extension"));
        assert!(format!("{:#}", check_sums(&dir).unwrap_err()).contains("is a link"));
    }

    #[cfg(unix)]
    fn link_folder(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    /// A junction: the folder link any Windows user may make (a symlink needs developer mode).
    #[cfg(windows)]
    fn link_folder(target: &Path, link: &Path) {
        let out =
            Command::new("cmd").arg("/c").arg("mklink").arg("/J").arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "mklink /J failed: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn both_digests_must_match() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("b.zip");
        std::fs::write(&zip, b"zip bytes").unwrap();
        let hash = crate::util::hex(&sha2::Sha256::digest(b"zip bytes"));
        let side = tmp.path().join("b.zip.sha256");
        std::fs::write(&side, format!("{hash}  b.zip\n")).unwrap();
        let release = |digest: &str| Release {
            tag: "v1.0.0".into(),
            digests: BTreeMap::from([("b.zip".to_owned(), digest.to_owned())]),
        };
        check_digests(&release(&format!("sha256:{hash}")), &zip, "b.zip", &side).unwrap();
        assert!(check_digests(&release("sha256:00"), &zip, "b.zip", &side).is_err());
        std::fs::write(&side, format!("{hash}  other.zip\n")).unwrap();
        assert!(check_digests(&release(&format!("sha256:{hash}")), &zip, "b.zip", &side).is_err());
    }
}
