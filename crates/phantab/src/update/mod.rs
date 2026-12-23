//! `phantab update`: brings this install up to the latest published release of the configured
//! repository, without closing a page (docs/INSTALL-WINDOWS.md § Updating; THREAT-MODEL SR-54).
//!
//! One run, for the owner by hand or for any scheduler of theirs. Prints one JSON object on stdout:
//!
//! - `{"state":"current","installed","latest"}`: nothing newer, and the service runs the installed build
//!   (or none runs).
//! - `{"state":"updated","from","to"}`: a newer release was installed, and the running service, if any,
//!   handed its pages over to the next one, which the native host or the next client starts from the new
//!   build. Also the answer when an earlier run's handover was deferred and this one completed it.
//! - `{"state":"pending","reason",…}`: the new build is installed, but the running service refused the
//!   handover for now (a sign-in, a live check, a trace…). Run it again later; nothing was lost.
//! - `{"state":"skipped","reason",…}`: this run did nothing. The latest release failed three times here,
//!   so it is left alone until a newer one is published; or another update is running.
//! - `{"state":"error","reason"}`, exit 1: nothing changed, or what changed was put back. The one
//!   exception says so in its reason: an install failed and putting the old one back failed too. Then
//!   every later run stops at that, until the owner reinstalls by hand and deletes the journal.
//!
//! The order matters. The new files go in first, then the old service is asked to hand over. The other
//! way round, Chrome's native host would start the next service from the old file the moment the old one
//! exits, before the swap, and that service would keep running the old build.
//!
//! `phantab update --health` waits up to 30 s for the running service to be the installed build, then
//! up to 150 s more for a bridge the service is reloading to run it in every connected Chrome profile,
//! and prints `{"state":"current"|"notRunning"|"pending"|"error","reason","bridges","pieces"}`, every
//! running piece (service, bridges, agent processes) with its own state: see [`health`].

mod age;
pub(crate) mod release;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Map, Value, json};
use sha2::Digest as _;

use crate::extension_files::{self, Verdict};
use crate::install::fsops;
use crate::paths;
pub use release::{repository_ok, version};

/// The repository `update` follows when `config.json` names none in `updateRepository`.
pub const DEFAULT_REPOSITORY: &str = "Mmore35/phantab";
/// The `config.json` key naming the repository to follow, as `owner/name`.
pub const REPOSITORY_KEY: &str = "updateRepository";
/// Failed runs on one release before it is skipped.
pub const QUARANTINE_AFTER: u64 = 3;
/// How long `--health` waits for the installed build to be the one running.
const HEALTH_WAIT: Duration = Duration::from_secs(30);
/// How long `--health` then waits for the service to reload a bridge running other code: its settle
/// (20 s), tick (15 s) and reconnect deadline (60 s) in `engine/reload.rs`, with room to spare.
const BRIDGE_WAIT: Duration = Duration::from_secs(150);

/// Under the runtime: downloads, the rollback copy, the journal and the failure counts.
const UPDATES: &str = "updates";
const JOURNAL: &str = "transaction.json";
const FAILURES: &str = "failures.json";
const ROLLBACK: &str = "rollback";
const LOCK: &str = "update.lock";
/// The installer's recovery record (`install/mod.rs`): the client files this install registered in.
const RECORD: &str = "registration-v2.json";

const USAGE: &str = "\
Usage: phantab update            install the latest published release, handing pages over
       phantab update --min-age 48h [--retry-blocked]   highest stable upgrade old enough
       phantab update --health   check that every running piece (service, bridges, agent processes)
                                 is current

Needs the GitHub CLI (gh), signed in. Prints one JSON object; see docs/INSTALL-WINDOWS.md § Updating.
";

#[derive(Clone, Copy)]
struct Options {
    age: chrono::TimeDelta,
    retry: bool,
}

fn parse_age(args: &[String]) -> Option<Options> {
    let mut age = None;
    let mut retry = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--min-age" if age.is_none() => {
                let hours = it.next()?.strip_suffix('h')?;
                if !hours.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                age = chrono::TimeDelta::try_hours(hours.parse().ok()?);
                if age? <= chrono::TimeDelta::zero() {
                    return None;
                }
            }
            "--retry-blocked" if !retry => retry = true,
            _ => return None,
        }
    }
    Some(Options { age: age?, retry })
}

fn outcome(v: &Value) -> &'static str {
    match v["state"].as_str() {
        Some("updated") => "installed",
        Some("current") => "up_to_date",
        Some("pending")
            if v["reason"]
                .as_str()
                .is_some_and(|s| s.contains("Handover refused:") && s.contains("Retry once it is over")) =>
        {
            "waiting_for_idle"
        }
        Some("pending") => "handover_deferred",
        Some("skipped") if v.get("installed").is_some() => "quarantined",
        Some("skipped") => "update_in_progress",
        _ => "check_failed",
    }
}

#[derive(Debug, thiserror::Error)]
#[error("The operating system refused to run {0}. The policy is unknown. Check system logs.")]
struct Denied(PathBuf);

struct Block {
    path: PathBuf,
    entries: Map<String, Value>,
    key: String,
    digest: String,
    remembered: bool,
}

impl Block {
    fn read(updates: &Path, gh: &release::Gh, release: &release::Release, bundle: &str) -> Result<Self> {
        let path = updates.join("blocked.json");
        let entries = load_object(&path)?.unwrap_or_default();
        let key = format!("{}/{}", gh.repo.to_ascii_lowercase(), bundle);
        let digest = release.digests.get(bundle).context("No bundle digest")?.clone();
        let remembered = entries.get(&key).is_some_and(|d| d == &digest);
        Ok(Self { path, entries, key, digest, remembered })
    }

    fn save(&mut self, blocked: bool) -> Result<()> {
        if blocked {
            self.entries.insert(self.key.clone(), json!(self.digest));
        } else {
            self.entries.remove(&self.key);
        }
        write_json(&self.path, &Value::Object(std::mem::take(&mut self.entries)))
    }

    fn answer(&self) -> Value {
        json!({"state":"error","code":"execution_blocked","firstOccurrence":!self.remembered,
        "reason":format!("The operating system blocked {} in this bundle. The policy is unknown. Check system logs and use --retry-blocked after resolving it.",exe_name())})
    }
}

/// Runs `phantab update` with the arguments after `update`. Returns the exit code.
#[allow(clippy::print_stdout)] // stdout is the result
pub async fn run(args: &[String]) -> i32 {
    let options = match args {
        [] => None,
        [flag] if flag == "--health" => return health().await,
        [flag] if flag == "--help" || flag == "-h" => {
            print!("{USAGE}");
            return 0;
        }
        _ => {
            if let Some(o) = parse_age(args) {
                Some(o)
            } else {
                eprintln!("{USAGE}");
                return 2;
            }
        }
    };
    let mut answer = update(&paths::runtime_dir(), &Service, options).await;
    if options.is_some() && answer.get("code").is_none() {
        answer["code"] = json!(outcome(&answer));
    }
    let code = i32::from(answer["state"] == "error");
    println!("{answer}");
    code
}

fn error(reason: impl std::fmt::Display) -> Value {
    json!({ "state": "error", "reason": reason.to_string() })
}

/// The running service, as `update` needs it. A trait so the tests can stand in for it.
pub(crate) trait Running {
    /// A service method with no arguments, as the operator; never starts the service.
    async fn call(&self, method: &str) -> Result<Value>;
    /// Whether a service answers `/health` at its endpoint at all, even one this build cannot talk to.
    async fn answering(&self) -> bool;
}

/// The real service at this runtime's endpoint.
struct Service;

impl Running for Service {
    async fn call(&self, method: &str) -> Result<Value> {
        crate::runtime::rpc(method, json!({}), "operator", false).await
    }

    async fn answering(&self) -> bool {
        match crate::runtime::read_endpoint() {
            Ok(e) => crate::runtime::healthy(e.port, Duration::from_secs(1)).await,
            Err(_) => false,
        }
    }
}

/// What asking the running service to move onto the installed build came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Handover {
    /// No service runs: its next start runs the installed build.
    NoService,
    /// The service already runs the installed build.
    Current,
    /// It handed its pages over and exited; it ran `from`.
    Done { from: String },
    /// It refused, or could not be asked; it keeps running `from` for now.
    Refused { from: String, reason: String },
}

/// Moves the running service onto `installed`: a handover when it runs anything else. Never starts one.
pub(crate) async fn hand_over(service: &impl Running, installed: &str) -> Handover {
    let status = match service.call("status").await {
        Ok(status) => status,
        // Up, but not talking to this build (another protocol, a refused proof): it cannot be asked.
        Err(e) if service.answering().await => {
            return Handover::Refused { from: "an unknown build".to_owned(), reason: e.to_string() };
        }
        Err(_) => return Handover::NoService,
    };
    let from = status.get("version").and_then(Value::as_str).unwrap_or("an older build").to_owned();
    if from == installed {
        return Handover::Current;
    }
    match service.call("handover").await {
        Ok(_) => Handover::Done { from },
        Err(e) => Handover::Refused { from, reason: e.to_string() },
    }
}

/// The version of the phantab installed in `runtime`: what install recorded beside the binary's hash, or,
/// for an install from before that, this binary's own when it is the installed one.
///
/// # Errors
/// No install record, or one that names no version while this binary is not the installed one.
pub fn installed_version(runtime: &Path) -> Result<String> {
    let record = load_object(&runtime.join(RECORD))?.with_context(|| {
        format!("phantab is not installed in {}; run phantab install first", runtime.display())
    })?;
    let binary =
        record.get("binary").context("The install record names no installed binary; run phantab install")?;
    if let Some(v) = binary.get("version").and_then(Value::as_str) {
        return Ok(v.to_owned());
    }
    let ours =
        std::env::current_exe().and_then(std::fs::read).map(|b| crate::util::hex(&sha2::Sha256::digest(&b)));
    if ours.ok().as_deref() == binary.get("sha256").and_then(Value::as_str) {
        return Ok(env!("CARGO_PKG_VERSION").to_owned());
    }
    bail!(
        "The install record names no version, and this is not the installed phantab: run {} update",
        binary.get("path").and_then(Value::as_str).unwrap_or("the installed phantab")
    )
}

/// The `phantab install` runs that register again exactly where this install did, each its flags:
/// `--runtime`, a `--server-name`, and each client file the record names under that name that is still
/// there. One install takes one server name, and refuses clients recorded under several without
/// `--server-name`, so clients recorded under two names (a trial install under another name, say) take
/// one run each. The browser binding, profiles, sign-in providers, developer tools and quiet debugging
/// come from the runtime's own files, as at any later install.
///
/// # Errors
/// No record, or no client file left in it.
pub fn install_flags(runtime: &Path) -> Result<Vec<Vec<String>>> {
    let record = load_object(&runtime.join(RECORD))?.with_context(|| {
        format!("phantab is not installed in {}; run phantab install first", runtime.display())
    })?;
    let mut by_name: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (key, entry) in &record {
        let Some((name, kind)) = crate::install::recorded_client(key, entry) else { continue };
        if !Path::new(key).is_file() {
            eprintln!("phantab update: {key} is gone, so it is left out of the reinstall.");
            continue;
        }
        // The record keeps an uninstalled client. One whose entry was edited stays in, and so does a file
        // that cannot be read: install says why.
        if matches!(crate::install::entry_now(Path::new(key), kind, name), Ok(None)) {
            eprintln!(
                "phantab update: phantab is not registered in {key}, so it is left out of the reinstall."
            );
            continue;
        }
        let flags = by_name.entry(name).or_default();
        flags.push(
            if kind == crate::install::Kind::Codex { "--codex-config" } else { "--claude-config" }.to_owned(),
        );
        flags.push(key.clone());
    }
    if by_name.is_empty() {
        bail!(
            "The install record names no client config that still has phantab; run phantab install with yours"
        );
    }
    let runtime = runtime.to_string_lossy().into_owned();
    Ok(by_name
        .into_iter()
        .map(|(name, clients)| {
            let mut flags =
                vec!["--runtime".to_owned(), runtime.clone(), "--server-name".to_owned(), name.to_owned()];
            flags.extend(clients);
            flags
        })
        .collect())
}

fn load_object(path: &Path) -> Result<Option<Map<String, Value>>> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Could not read {}", path.display())),
    };
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&text);
    match serde_json::from_slice(text).with_context(|| format!("Could not read {}", path.display()))? {
        Value::Object(map) => Ok(Some(map)),
        _ => bail!("{} is not a JSON object", path.display()),
    }
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    fsops::atomic(path, serde_json::to_string_pretty(value)?.as_bytes(), None)
}

/// Failed runs per release tag (`updates/failures.json`).
fn failures(updates: &Path) -> Map<String, Value> {
    load_object(&updates.join(FAILURES)).ok().flatten().unwrap_or_default()
}

fn count_failure(updates: &Path, tag: &str) {
    let mut all = failures(updates);
    let n = all.get(tag).and_then(Value::as_u64).unwrap_or(0) + 1;
    all.insert(tag.to_owned(), json!(n));
    if let Err(e) = write_json(&updates.join(FAILURES), &Value::Object(all)) {
        eprintln!("phantab update: could not count the failure: {e:#}");
    }
}

fn clear_failures(updates: &Path, tag: &str) {
    let mut all = failures(updates);
    if all.remove(tag).is_some() {
        let _ = write_json(&updates.join(FAILURES), &Value::Object(all));
    }
}

/// Runs `program install` once with each of `installs`' flags, in turn, stopping at the first that fails.
fn run_installs(program: &Path, installs: &[Vec<String>]) -> Result<()> {
    installs.iter().try_for_each(|flags| run_install(program, flags))
}

fn launch_error(program: &Path, e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::PermissionDenied
        || (cfg!(windows) && matches!(e.raw_os_error(), Some(577 | 1260)))
    {
        anyhow::Error::new(e).context(Denied(program.to_owned()))
    } else {
        anyhow::Error::new(e).context(format!("Could not run {}", program.display()))
    }
}

/// Runs `program install <flags>`, its output going to our stderr (the log), never our stdout.
fn run_install(program: &Path, flags: &[String]) -> Result<()> {
    #[cfg(feature = "test-seams")]
    if let Ok(deny) = std::env::var("PHANTAB_TEST_DENY_UPDATE")
        && (deny == "1" || flags.windows(2).any(|pair| pair[0] == "--server-name" && pair[1] == deny))
        && program.components().any(|part| part.as_os_str() == "unpacked")
    {
        return Err(launch_error(program, std::io::ErrorKind::PermissionDenied.into()));
    }
    let out = Command::new(program)
        .arg("install")
        .args(flags)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| launch_error(program, e))?
        .wait_with_output()?;
    for stream in [&out.stdout, &out.stderr] {
        for line in String::from_utf8_lossy(stream).lines().filter(|l| !l.trim().is_empty()) {
            eprintln!("install: {line}");
        }
    }
    if !out.status.success() {
        bail!("{} install failed: {}", program.display(), release::last_line(&out.stderr));
    }
    Ok(())
}

fn exe_name() -> String {
    format!("phantab{}", std::env::consts::EXE_SUFFIX)
}

/// What to do when neither the update nor its rollback could finish: the way out, in the error itself.
fn way_out(updates: &Path) -> String {
    format!(
        "The install may be half done. Run phantab install from a release bundle by hand, then delete {} \
         so the next update does not put the old copy back",
        updates.join(JOURNAL).display()
    )
}

/// Copies the installed binary and extension to `updates/rollback`, laid out as a bundle (the extension
/// beside the binary), so `rollback/phantab install` puts this install back as it was.
///
/// Only what install wrote is kept (SR-53, SR-74): the binary must have its recorded hash, and the copy
/// of the extension must match the record of its files. The rollback installs from this copy, not from
/// the installed folder, so install's own refusal of a changed installed extension never sees it: a
/// changed file kept here would be recorded as installed again, and `doctor` would stop naming it.
fn keep_rollback(runtime: &Path, updates: &Path) -> Result<PathBuf> {
    const CHANGED: &str = "so there is no clean copy to put back if the update fails. Run phantab doctor, \
                           then reinstall from a release by hand";
    let record = load_object(&runtime.join(RECORD))?.context("The install record is gone")?;
    let binary = runtime.join("bin").join(exe_name());
    let data = std::fs::read(&binary).with_context(|| format!("Could not read {}", binary.display()))?;
    let recorded = record.get("binary").and_then(|b| b.get("sha256")).and_then(Value::as_str);
    if recorded != Some(crate::util::hex(&sha2::Sha256::digest(&data)).as_str()) {
        bail!("{} is not the binary install wrote (its SHA-256 differs), {CHANGED}", binary.display());
    }

    let rollback = updates.join(ROLLBACK);
    fsops::remove_tree(&rollback)?;
    std::fs::create_dir_all(&rollback).with_context(|| format!("Could not create {}", rollback.display()))?;
    let kept = rollback.join(exe_name());
    fsops::atomic(&kept, &data, None)?;
    fsops::set_executable(&kept)?;
    let extension = runtime.join("extension");
    fsops::copy_tree(&extension, &rollback.join("extension"))?;
    // The record of the extension's files goes beside the copy, as beside the installed folder, so the copy
    // itself is what is checked: the bytes kept are the bytes install wrote.
    let files = extension_files::record_path(&extension);
    if files.is_file() {
        let bytes = std::fs::read(&files).with_context(|| format!("Could not read {}", files.display()))?;
        fsops::atomic(&rollback.join(extension_files::RECORD), &bytes, None)?;
    }
    let config = load_object(&runtime.join("config.json"))?.unwrap_or_default();
    let marked = config.get(extension_files::MARKER) == Some(&Value::Bool(true));
    match extension_files::check(&rollback.join("extension")) {
        Verdict::Intact => {}
        // An install from before SR-74 recorded no files: there is nothing to compare with.
        Verdict::Unrecorded if !marked => {}
        Verdict::Changed(files) => bail!(
            "The installed extension's files changed since install ({}), {CHANGED}",
            extension_files::listed(&files)
        ),
        _ => bail!("The installed extension's files cannot be checked against their record, {CHANGED}"),
    }
    Ok(kept)
}

/// The journal of a run between the rollback copy and the end of the install. Found at the next run's
/// start, it means that run stopped in between (a crash, a power cut), so its rollback runs then.
/// `counted`: the failure was already counted against the release, so the rollback does not count it again.
/// `flags` is the one install's flags when there is one, the shape every phantab reads, so an older one
/// can still put it back; with several (clients under several server names), a list of each one's.
fn write_journal(
    updates: &Path,
    tag: &str,
    from: &str,
    installs: &[Vec<String>],
    counted: bool,
) -> Result<()> {
    let flags = match installs {
        [one] => json!(one),
        all => json!(all),
    };
    write_json(
        &updates.join(JOURNAL),
        &json!({ "tag": tag, "from": from, "phase": "installing", "flags": flags, "counted": counted }),
    )
}

fn remove_journal(updates: &Path) {
    let _ = std::fs::remove_file(updates.join(JOURNAL));
}

/// Puts the kept install back with the installs the failed update ran, each with its flags.
fn roll_back(updates: &Path, installs: &[Vec<String>]) -> Result<()> {
    let kept = updates.join(ROLLBACK).join(exe_name());
    if !kept.is_file() {
        bail!("there is no rollback copy at {}", kept.display());
    }
    run_installs(&kept, installs)
}

/// A run interrupted mid-install, or one whose rollback failed: roll back as that run would have, and
/// count it against its release unless that run already did.
fn recover(updates: &Path) -> Result<()> {
    let Some(journal) = load_object(&updates.join(JOURNAL))? else { return Ok(()) };
    let tag = journal.get("tag").and_then(Value::as_str).unwrap_or_default().to_owned();
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| a.iter().filter_map(|f| f.as_str().map(str::to_owned)).collect())
            .unwrap_or_default()
    };
    // One install's flags, or a list of each install's ([`write_journal`]).
    let installs: Vec<Vec<String>> = match journal.get("flags") {
        Some(Value::Array(all)) if all.iter().all(Value::is_array) => all.iter().map(strings).collect(),
        Some(one) => vec![strings(one)],
        None => Vec::new(),
    };
    // Install with no flags would register its defaults, not where this install is: never that.
    if installs.is_empty() || installs.iter().any(|f| f.first().map(String::as_str) != Some("--runtime")) {
        bail!(
            "An earlier update of {tag} stopped mid-install, and its journal names no install flags. {}",
            way_out(updates)
        );
    }
    // `counted` is written only when the install failed and putting the old one back failed too.
    let counted = journal.get("counted") == Some(&Value::Bool(true));
    let (what, now) = if counted {
        ("failed, and putting the old one back failed too", "trying that again failed")
    } else {
        ("stopped mid-install", "putting the old one back failed")
    };
    eprintln!("phantab update: an earlier update of {tag} {what}; putting the old one back.");
    if let Err(e) = roll_back(updates, &installs) {
        bail!("An earlier update of {tag} {what}; {now}: {e:#}. {}", way_out(updates));
    }
    remove_journal(updates);
    if !tag.is_empty() && !counted {
        count_failure(updates, &tag);
    }
    Ok(())
}

/// The whole run. Returns the JSON answer.
async fn update(runtime: &Path, service: &impl Running, options: Option<Options>) -> Value {
    if !runtime.join("config.json").is_file() {
        return error(format!(
            "phantab is not installed in {}; run phantab install first",
            runtime.display()
        ));
    }
    let updates = runtime.join(UPDATES);
    if let Err(e) = std::fs::create_dir_all(&updates) {
        return error(format!("Could not create {}: {e}", updates.display()));
    }
    // One run at a time: a second does nothing and waits for the next turn. The lock goes with the process.
    let lock =
        match std::fs::File::options().create(true).truncate(false).write(true).open(updates.join(LOCK)) {
            Ok(file) => file,
            Err(e) => return error(format!("Could not open the update lock: {e}")),
        };
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            return json!({ "state": "skipped", "reason": "another phantab update is running" });
        }
        Err(std::fs::TryLockError::Error(e)) => return error(format!("Could not take the update lock: {e}")),
    }
    if let Err(e) = recover(&updates) {
        return recovery_error(&e, options);
    }
    match checked_update(runtime, &updates, service, options).await {
        Ok(answer) => answer,
        Err(e) if updates.join(JOURNAL).exists() => recovery_error(&e, options),
        Err(e) => error(format!("{e:#}")),
    }
}

fn recovery_error(e: &anyhow::Error, options: Option<Options>) -> Value {
    let mut v = error(format!("{e:#}"));
    if options.is_some() {
        v["code"] = json!("recovery_required");
    }
    v
}

async fn checked_update(
    runtime: &Path,
    updates: &Path,
    service: &impl Running,
    options: Option<Options>,
) -> Result<Value> {
    let Some((bundle, folder)) = release::bundle() else {
        bail!("No release bundle is built for this platform; update by hand");
    };
    let config = load_object(&runtime.join("config.json"))?.unwrap_or_default();
    let repo = match config.get(REPOSITORY_KEY) {
        None => DEFAULT_REPOSITORY.to_owned(),
        Some(Value::String(repo)) if repository_ok(repo) => repo.clone(),
        Some(other) => bail!("config.json's {REPOSITORY_KEY} is not owner/name: {other}"),
    };
    let program = release::find_gh().ok_or_else(|| {
        anyhow!("phantab update needs the GitHub CLI: install GitHub CLI (gh), then run gh auth login")
    })?;
    let gh = release::Gh { program, repo };
    let installed = installed_version(runtime)?;
    let ours =
        version(&installed).with_context(|| format!("The installed version {installed} is not a version"))?;
    let selection = options.map(|o| age::select(&gh, bundle, ours, o.age)).transpose()?;
    let candidate = selection.as_ref().and_then(|s| s.selected.as_ref());
    let latest_release = match (&selection, candidate) {
        (None, _) => gh.latest()?,
        (_, Some(c)) => c.release(),
        (Some(s), None) => return Ok(resume(service, &installed, s.latest.as_deref(), s.next).await),
    };
    let tag = latest_release.tag.clone();
    let latest =
        version(&tag).with_context(|| format!("The latest release's tag {tag} is not vMAJOR.MINOR.PATCH"))?;
    if ours >= latest {
        return Ok(resume(service, &installed, Some(&tag), None).await);
    }
    let newest = selection.as_ref().and_then(|s| s.latest.as_deref()).unwrap_or(&tag);
    let mut answer = install_target(
        runtime,
        updates,
        service,
        &installed,
        Target { gh: &gh, release: &latest_release, candidate, options, bundle, folder },
    )
    .await?;
    if options.is_some() {
        // A blocked or quarantined candidate may persist for weeks. Give the service a
        // chance to finish a previous handover without hiding the candidate's outcome.
        if answer["code"] == "execution_blocked" || answer["state"] == "skipped" {
            let mut handover = resume(service, &installed, Some(newest), None).await;
            if handover["state"] != "current" {
                handover["code"] = json!(outcome(&handover));
                answer["handover"] = handover;
            }
        }
        answer["latest"] = json!(newest);
        answer["selected"] = json!(tag);
    }
    Ok(answer)
}

async fn resume(
    service: &impl Running,
    installed: &str,
    latest: Option<&str>,
    next: Option<chrono::DateTime<chrono::Utc>>,
) -> Value {
    match hand_over(service, installed).await {
        Handover::NoService | Handover::Current => match next {
            Some(at) => {
                json!({
                    "state":"skipped", "code":"waiting_for_age", "installed":installed,
                    "latest":latest, "nextEligibleAt":at,
                    "reason":format!("No upgrade is old enough until {at}")
                })
            }
            None => json!({"state":"current","installed":installed,"latest":latest}),
        },
        Handover::Done { from } => json!({ "state": "updated", "from": from, "to": installed }),
        Handover::Refused { from, reason } => json!({
            "state": "pending", "reason": reason, "installed": installed, "running": from, "latest": latest
        }),
    }
}

struct Target<'a> {
    gh: &'a release::Gh,
    release: &'a release::Release,
    candidate: Option<&'a age::Candidate>,
    options: Option<Options>,
    bundle: &'a str,
    folder: &'a str,
}

async fn install_target(
    runtime: &Path,
    updates: &Path,
    service: &impl Running,
    installed: &str,
    target: Target<'_>,
) -> Result<Value> {
    let Target { gh, release: latest_release, candidate, options, bundle, folder } = target;
    let tag = latest_release.tag.clone();
    let latest = version(&tag).context("Invalid target version")?;
    let block = options.map(|_| Block::read(updates, gh, latest_release, bundle)).transpose()?;
    if let (Some(b), Some(o)) = (&block, options)
        && b.remembered
        && !o.retry
    {
        return Ok(b.answer());
    }
    let failed = failures(updates).get(&tag).and_then(Value::as_u64).unwrap_or(0);
    if failed >= QUARANTINE_AFTER {
        return Ok(json!({
            "state": "skipped", "installed": installed, "latest": tag,
            "reason": format!("{tag} failed {failed} times here; it is skipped until a newer release")
        }));
    }

    // A fresh folder per run. A failed download is the network's, not the release's: it is not counted.
    let dir = updates.join(&tag);
    fsops::remove_tree(&dir)?;
    std::fs::create_dir_all(&dir).with_context(|| format!("Could not create {}", dir.display()))?;
    let side = format!("{bundle}.sha256");
    gh.download(&tag, &[bundle, &side], &dir)?;

    let to = format!("{}.{}.{}", latest.0, latest.1, latest.2);
    let step = Step { runtime, updates, gh, latest: latest_release, candidate, dir: &dir, bundle, folder };
    match install_release(&step, installed, &to) {
        Ok(()) => {
            clear_failures(updates, &tag);
            if let Some(mut b) = block.filter(|b| b.remembered) {
                b.save(false).context("Installed, but could not clear block record")?;
            }
        }
        Err(f) if f.error.is::<Denied>() && block.is_some() && !updates.join(JOURNAL).exists() => {
            let mut b = block.context("Missing block record")?;
            b.save(true).context("Execution blocked. Could not save the block record")?;
            let _ = fsops::remove_tree(&dir);
            return Ok(b.answer());
        }
        Err(Failed { error, counts }) => {
            if counts {
                count_failure(updates, &tag);
            }
            return Err(error);
        }
    }
    let _ = fsops::remove_tree(&dir);
    Ok(match hand_over(service, &to).await {
        Handover::NoService | Handover::Current | Handover::Done { .. } => {
            json!({ "state": "updated", "from": installed, "to": to })
        }
        Handover::Refused { from, reason } => json!({
            "state": "pending", "reason": reason, "installed": to, "running": from, "latest": tag
        }),
    })
}

/// Where one run's release is, and what it is.
struct Step<'a> {
    runtime: &'a Path,
    updates: &'a Path,
    gh: &'a release::Gh,
    latest: &'a release::Release,
    candidate: Option<&'a age::Candidate>,
    /// The run's download folder.
    dir: &'a Path,
    bundle: &'a str,
    folder: &'a str,
}

/// A failed run, and whether it counts against the release ([`QUARANTINE_AFTER`]). Only the release's
/// checks and its install count: files that are not what it says they are, or an install of it that
/// fails (for whatever reason) or installs another version than its tag. What may be this machine's or
/// the network's, and comes before the install, does not: `gh` and the attestation lookup (an old `gh`,
/// Sigstore out of reach), the install record, the rollback copy. Those change nothing, and the next
/// run tries again, so a good release is never skipped for them.
struct Failed {
    error: anyhow::Error,
    counts: bool,
}

#[allow(clippy::needless_pass_by_value)] // used as `map_err(counted)`
fn counted(error: anyhow::Error) -> Failed {
    Failed { error, counts: true }
}

#[allow(clippy::needless_pass_by_value)]
fn not_counted(error: anyhow::Error) -> Failed {
    Failed { error, counts: false }
}

/// The checks, then the install of version `to`, rolled back if it fails.
fn install_release(step: &Step, installed: &str, to: &str) -> Result<(), Failed> {
    let (updates, tag) = (step.updates, &step.latest.tag);
    let zip = step.dir.join(step.bundle);
    let side = step.dir.join(format!("{}.sha256", step.bundle));
    release::check_digests(step.latest, &zip, step.bundle, &side).map_err(counted)?;
    step.gh.verify_attestation(&zip, tag).map_err(not_counted)?;
    let unpacked = release::unzip(&zip, &step.dir.join("unpacked"), step.folder).map_err(counted)?;
    release::check_sums(&unpacked).map_err(counted)?;
    let program = unpacked.join(exe_name());
    // The macOS bundle's zip records every file as 0644 (scripts/bundle-macos.sh), so `phantab` comes out
    // of it not executable; install.sh marks it so for a first install, and this does for an update.
    fsops::set_executable(&program).map_err(not_counted)?;

    if let Some(c) = step.candidate {
        c.recheck(step.gh).map_err(not_counted)?;
    }
    let installs = install_flags(step.runtime).map_err(not_counted)?;
    keep_rollback(step.runtime, updates).map_err(not_counted)?;
    write_journal(updates, tag, installed, &installs, false).map_err(not_counted)?;
    // A release whose tag is not its build's version would install, then look older than its tag to
    // every later run and install again each time: it is a failed install.
    // Only a refused first spawn proves that no installer touched the working copy.
    // A refused second registration still needs the same rollback as any partial install.
    let mut started = false;
    let done = installs
        .iter()
        .try_for_each(|flags| {
            run_install(&program, flags)?;
            started = true;
            Ok::<_, anyhow::Error>(())
        })
        .and_then(|()| match installed_version(step.runtime)? {
            v if v == to => Ok(()),
            v => bail!("{tag} installed version {v}, not {to}: its tag and its build disagree"),
        });
    let Err(e) = done else {
        remove_journal(updates);
        return Ok(());
    };
    if !started && e.is::<Denied>() && step.candidate.is_some() {
        std::fs::remove_file(updates.join(JOURNAL)).map_err(|err| not_counted(err.into()))?;
        return Err(not_counted(e));
    }
    match roll_back(updates, &installs) {
        Ok(()) => {
            remove_journal(updates);
            Err(counted(e.context(format!("{installed} was put back"))))
        }
        // The journal stays, so the next run tries the rollback again. The failure is counted once: here
        // when the journal says so, else by the run whose rollback works.
        Err(back) => {
            let error =
                anyhow!("{e:#}, and putting {installed} back failed too: {back:#}. {}", way_out(updates));
            match write_journal(updates, tag, installed, &installs, true) {
                Ok(()) => Err(counted(error)),
                Err(_) => Err(not_counted(error)),
            }
        }
    }
}

/// `phantab update --health`: prints one JSON object, `state` and `reason`, with every running piece
/// under `pieces` (the service, each Chrome profile's bridge, each agent process: [`pieces`]) and each
/// profile's `bridgeUpdate` under `bridges` as well, and says `reason` on stderr.
/// - `current` (exit 0): the service runs the installed build and each connected bridge runs its expected
///   version (for the Store, the pinned package or a newer one Google signed). A reload counts only after
///   the new worker's handshake. A profile with no Chrome open is checked when it next connects (`deferred`
///   names it); one `connecting` just after the service's start is asked about again until it connects or
///   is closed.
/// - `notRunning` (exit 0): no service runs. Its next start runs the installed build, as every start is
///   from the installed file, but nothing running proves it: it is not `current`.
/// - `pending` (exit 0): a bridge the service reloads by itself has not yet (an agent page is open in its
///   profile, or the reload is under way), or its Chrome closed before it did. Asking again later settles it.
/// - `error` (exit 1): a service on another build after 30 s, or a bridge that will not run this code
///   without someone: a reload that failed, Developer mode off or unknown, old files.
///
/// An agent process on another build changes no state: it keeps working, and moves on by itself or when
/// its client restarts it ([`moves`]). `reason` names them, by client app and pid where they said.
/// Just after the service's start, the answer waits until every agent process the service already
/// knows of (a handover's, or one that called it) has checked in (`mcpSettling`, at most a heartbeat).
/// One that has not called a service started cold is listed from its first heartbeat, within 30 s.
#[allow(clippy::print_stdout)] // stdout is the result
async fn health() -> i32 {
    let runtime = paths::runtime_dir();
    let installed = installed_version(&runtime).unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_owned());
    let answer = healthy(&Service, &installed, HEALTH_WAIT, BRIDGE_WAIT, Duration::from_millis(500)).await;
    eprintln!("{}", answer["reason"].as_str().unwrap_or_default());
    println!("{answer}");
    i32::from(answer["state"] == "error")
}

/// [`health`]'s answer.
async fn healthy(
    service: &impl Running,
    installed: &str,
    wait: Duration,
    bridge_wait: Duration,
    poll: Duration,
) -> Value {
    let answer = |state: &str, reason: String, status: Option<&Value>| {
        let mut reason = reason;
        let pieces = pieces(status, installed);
        if let Some(older) = older_agents(&pieces, installed) {
            reason = format!("{reason} {older}");
        }
        let mut a = json!({ "state": state, "reason": reason, "version": installed, "pieces": pieces });
        if let Some(s) = status {
            a["bridges"] = bridge_updates(s);
        }
        a
    };
    let mut status = match service_status(service, installed, wait, poll).await {
        Ok(status) => status,
        Err((state, reason, status)) => return answer(state, reason, status.as_ref()),
    };
    let deadline = tokio::time::Instant::now() + bridge_wait;
    // The profiles seen running other code: each counts only once a handshake names this code.
    let mut watched: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    loop {
        let bridges = bridge_updates(&status);
        let (mut failed, mut waiting, mut gone, mut deferred) = (vec![], vec![], vec![], vec![]);
        let mut connecting = false;
        let mut same_version = true;
        for (profile, update) in bridges.as_object().into_iter().flatten() {
            let said = bridge_said(&status, profile, update);
            match update.get("state").and_then(Value::as_str).unwrap_or("current") {
                // The Store bridge can be current on a different version from the service.
                "current" => same_version &= update["code"] == installed,
                "closed" if watched.contains(profile) => gone.push(said),
                "closed" => deferred.push(profile.clone()),
                // Its bridge may be on its way back after the service's start: asked again until it
                // connects or the service says closed.
                "connecting" => {
                    connecting = true;
                    deferred.push(profile.clone());
                }
                "due" | "reloading" => {
                    watched.insert(profile.clone());
                    waiting.push(said);
                }
                _ => failed.push(said),
            }
        }
        if !failed.is_empty() {
            return answer("error", failed.join(" "), Some(&status));
        }
        // An agent process that called the service before its start may not have checked in yet.
        let settling = status.get("mcpSettling").and_then(Value::as_bool).unwrap_or(false);
        let early = tokio::time::Instant::now() < deadline;
        if waiting.is_empty() && !((connecting || settling) && early) {
            if !gone.is_empty() {
                let why = format!(
                    "{} Its Chrome closed before the bridge was reloaded; it is reloaded when it next connects.",
                    gone.join(" ")
                );
                return answer("pending", why, Some(&status));
            }
            let said = if same_version {
                format!("The browser service and every connected bridge run {installed}.")
            } else {
                format!("The browser service runs {installed}. Every connected bridge is current.")
            };
            if deferred.is_empty() {
                return answer("current", said, Some(&status));
            }
            let later = format!(
                "{said} Chrome profile {} has no Chrome open: it is checked when it next connects.",
                deferred.join(", ")
            );
            let mut a = answer("current", later, Some(&status));
            a["deferred"] = json!(deferred);
            return a;
        }
        if !early {
            return answer("pending", waiting.join(" "), Some(&status));
        }
        tokio::time::sleep(poll).await;
        status = match service.call("status").await {
            Ok(s) => s,
            Err(e) => {
                // The last status's pieces, but the service no longer answers for them.
                let gone = |mut a: Value| {
                    a["pieces"]["service"]["state"] = json!("notAnswering");
                    a
                };
                let why = if waiting.is_empty() {
                    format!("The browser service stopped answering just after its start ({e}).")
                } else {
                    format!(
                        "The browser service stopped answering while a bridge reloaded ({e}). {}",
                        waiting.join(" ")
                    )
                };
                return gone(answer("error", why, Some(&status)));
            }
        };
    }
}

/// The running service's status once it runs `installed`, within `wait`; else [`healthy`]'s state and
/// reason, with the last status: no service is `notRunning`, another build an `error`.
async fn service_status(
    service: &impl Running,
    installed: &str,
    wait: Duration,
    poll: Duration,
) -> std::result::Result<Value, (&'static str, String, Option<Value>)> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let (running, last) = match service.call("status").await {
            Ok(status) => {
                let v = status.get("version").and_then(Value::as_str).unwrap_or("an older build").to_owned();
                if v == installed {
                    return Ok(status);
                }
                (Some(v), Some(status))
            }
            // Running all the same: its piece is `stale`, of a version it cannot say, never `notRunning`.
            Err(e) if service.answering().await => {
                (Some(format!("a build it cannot talk to ({e})")), Some(json!({})))
            }
            Err(_) => (None, None),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(match running {
                Some(v) => (
                    "error",
                    format!("The browser service still runs {v}, not the installed {installed}."),
                    last,
                ),
                None => (
                    "notRunning",
                    format!("No browser service is running; its next start runs the installed {installed}."),
                    None,
                ),
            });
        }
        tokio::time::sleep(poll).await;
    }
}

/// Every running piece in a status, each with its own `state`:
/// - `service`: `{state, version, pid, started}`, `current` on the installed build, `stale` on another
///   (or one this build cannot talk to: no version), `notRunning` with no status, and `notAnswering`
///   when it stopped answering during the check ([`healthy`] sets that one);
/// - `bridges`: each Chrome profile's `bridgeUpdate` by its folder, as [`bridge_updates`];
/// - `mcp`: each agent process the service has heard from, `{state, version, pid, started, client}`,
///   `current` on the installed build, else `stale` (`version` null: a build before 0.6.15, which does
///   not say). `client` is its client app `{name, version}`, or null. A `stale` one also has `moves`,
///   as [`moves`] says.
fn pieces(status: Option<&Value>, installed: &str) -> Value {
    let Some(status) = status else {
        return json!({ "service": { "state": "notRunning" }, "bridges": {}, "mcp": [] });
    };
    let on = |v: Option<&str>| if v == Some(installed) { "current" } else { "stale" };
    let version = status.get("version").and_then(Value::as_str);
    let mcp: Vec<Value> = status
        .get("mcp")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|p| {
            let v = p.get("version").and_then(Value::as_str);
            let client = p.get("client").cloned().unwrap_or(Value::Null);
            let mut row = json!({
                "state": on(v), "version": v, "pid": p.get("pid"), "started": p.get("started"), "client": client,
            });
            if row["state"] == "stale" {
                row["moves"] = json!(moves(p, installed));
            }
            row
        })
        .collect();
    json!({
        "service": {
            "state": on(version),
            "version": version,
            "pid": status.get("pid"),
            "started": status.get("started"),
        },
        "bridges": bridge_updates(status),
        "mcp": mcp,
    })
}

/// How an agent process of the service's `status` on another build than `installed` gets to it:
/// - `switching`: its front speaks a protocol the installed back serves, and no switch to `installed`
///   failed, so it switches by itself at its first idle moment once the service runs `installed`;
/// - `restart`: it says it has no front (a build before 0.6.17), its front is one the installed back no
///   longer serves, or its switch to `installed` failed: its client must restart it once;
/// - `unknown`: the service does not list `front` at all (a service before 0.6.17, as during a rollback
///   or a handover held back). A missing field is never read as needing a restart.
fn moves(p: &Value, installed: &str) -> &'static str {
    let Some(front) = p.get("front") else {
        return "unknown";
    };
    let switch = &p["switch"];
    let failed = switch["to"].as_str() == Some(installed) && switch["failed"].as_bool() == Some(true);
    if paths::front_protocol_ok(&front["protocol"]) && !failed { "switching" } else { "restart" }
}

/// The sentence `reason` gains when agent processes run another build than `installed`, if any do: how
/// many, on which builds, then which switch by themselves and which need their client restarted.
fn older_agents(pieces: &Value, installed: &str) -> Option<String> {
    let stale: Vec<&Value> = pieces["mcp"].as_array()?.iter().filter(|p| p["state"] == "stale").collect();
    if stale.is_empty() {
        return None;
    }
    let mut builds: Vec<&str> =
        stale.iter().map(|p| p["version"].as_str().unwrap_or("a build before 0.6.15")).collect();
    builds.sort_unstable();
    builds.dedup();
    let count = match stale.len() {
        1 => "1 agent connection runs".to_owned(),
        n => format!("{n} agent connections run"),
    };
    let mut said = format!("{count} {}, not the installed {installed}.", builds.join(", "));
    for (mark, heading) in [
        ("switching", "Switches to it by itself"),
        ("restart", "Needs its client restarted once"),
        ("unknown", "Switches by itself or needs its client restarted (the running service does not say)"),
    ] {
        let named: Vec<String> =
            stale.iter().filter(|p| p["moves"] == mark).map(|p| agent_named(p)).collect();
        if !named.is_empty() {
            let _ = write!(said, " {heading}: {}.", named.join(", "));
        }
    }
    Some(said)
}

/// An agent process as [`older_agents`] names it: its client app and that app's version where it said
/// them, else "an agent", then its pid where it said one.
fn agent_named(p: &Value) -> String {
    let app = &p["client"];
    let mut named = match (app["name"].as_str(), app["version"].as_str()) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (Some(name), None) => name.to_owned(),
        _ => "an agent".to_owned(),
    };
    if let Some(pid) = p["pid"].as_u64() {
        let _ = write!(named, " (pid {pid})");
    }
    named
}

/// Each profile's `bridgeUpdate` in a status, by its folder: the usual profile's under `profile` (its
/// folder) or `default`. A service with none says nothing of its bridges, and has none here.
fn bridge_updates(status: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(u) = status.get("bridgeUpdate") {
        let usual = status.get("profile").and_then(Value::as_str).unwrap_or("default");
        out.insert(usual.to_owned(), u.clone());
    }
    if let Some(Value::Object(others)) = status.get("otherProfiles") {
        for (profile, entry) in others {
            if let Some(u) = entry.get("bridgeUpdate") {
                out.insert(profile.clone(), u.clone());
            }
        }
    }
    Value::Object(out)
}

/// What a status says of `profile`'s bridge: its `staleBridge` while connected, else `update`'s reason,
/// named as Chrome profile `profile`.
fn bridge_said(status: &Value, profile: &str, update: &Value) -> String {
    let usual = status.get("profile").and_then(Value::as_str).unwrap_or("default") == profile
        && status.get("bridgeUpdate").is_some();
    let stale = if usual {
        status.get("staleBridge")
    } else {
        status.get("otherProfiles").and_then(|o| o.get(profile)).and_then(|e| e.get("staleBridge"))
    };
    let text = stale
        .or_else(|| update.get("reason"))
        .and_then(Value::as_str)
        .unwrap_or("Its bridge does not run this version.");
    format!("Chrome profile {profile}: {text}")
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_launch_denials_are_distinct_from_missing_files() {
        let launch = |code| launch_error(Path::new("phantab.exe"), std::io::Error::from_raw_os_error(code));
        for code in [5, 577, 1260] {
            assert!(launch(code).is::<Denied>(), "Windows error {code}");
        }
        assert!(!launch(2).is::<Denied>());
    }

    #[test]
    fn age_wait_still_completes_or_defers_handover() {
        let mut fake = Fake::running("0.6.3");
        let next = Some(chrono::DateTime::UNIX_EPOCH);
        let run = |service: &Fake| block(resume(service, "0.7.0", Some("v0.8.0"), next));
        assert_eq!(outcome(&run(&fake)), "installed");
        fake.handover =
            Err("Handover refused: a sign-in is running. Retry once it is over, or close the page.".into());
        assert_eq!(outcome(&run(&fake)), "waiting_for_idle");
        fake.handover = Err("Handover refused: writing state failed".into());
        assert_eq!(outcome(&run(&fake)), "handover_deferred");
    }

    /// A stand-in service: answers by method, and records the calls.
    struct Fake {
        status: Option<Value>,
        handover: std::result::Result<Value, String>,
        answering: bool,
        calls: Mutex<Vec<String>>,
        /// Status answers to give first, in order, before `status`.
        first: Mutex<std::collections::VecDeque<Value>>,
    }

    impl Fake {
        fn running(version: &str) -> Self {
            Self {
                status: Some(json!({ "version": version })),
                handover: Ok(json!({ "handedOver": 1 })),
                answering: true,
                calls: Mutex::new(Vec::new()),
                first: Mutex::new(std::collections::VecDeque::new()),
            }
        }
    }

    impl Running for Fake {
        #[allow(clippy::unused_async_trait_impl)] // the trait's methods are async
        async fn call(&self, method: &str) -> Result<Value> {
            self.calls.lock().unwrap().push(method.to_owned());
            match method {
                "status" => match self.first.lock().unwrap().pop_front() {
                    Some(v) => Ok(v),
                    None => self.status.clone().ok_or_else(|| anyhow!("Browser service is not running.")),
                },
                "handover" => self.handover.clone().map_err(|e| anyhow!(e)),
                _ => bail!("unexpected {method}"),
            }
        }

        #[allow(clippy::unused_async_trait_impl)]
        async fn answering(&self) -> bool {
            self.answering
        }
    }

    fn block<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    /// [`healthy`] with short waits.
    fn health_of(fake: &Fake) -> Value {
        let ms = Duration::from_millis;
        block(healthy(fake, "0.7.0", ms(20), ms(200), ms(1)))
    }

    /// A status of the installed 0.7.0 whose usual profile `P`'s bridge is `update`.
    fn with_bridge(update: &Value) -> Value {
        json!({ "version": "0.7.0", "profile": "P", "bridgeUpdate": update })
    }

    fn state(update: &str) -> Value {
        json!({ "state": update, "reason": format!("why {update}") })
    }

    /// No service is its own state, never `current`: nothing running proves the installed build. Exit 0
    /// all the same, as its next start runs it.
    #[test]
    fn health_says_no_service_runs_and_fails_on_another_build() {
        let none = Fake { status: None, answering: false, ..Fake::running("") };
        let answer = health_of(&none);
        assert_eq!(answer["state"], "notRunning");
        assert!(answer["reason"].as_str().unwrap().starts_with("No browser service is running"));
        assert_eq!(
            answer["pieces"],
            json!({ "service": { "state": "notRunning" }, "bridges": {}, "mcp": [] })
        );
        assert!(answer.get("bridges").is_none(), "{answer}");
        let other = Fake::running("0.6.8");
        let answer = health_of(&other);
        assert_eq!(answer["state"], "error");
        assert_eq!(answer["reason"], "The browser service still runs 0.6.8, not the installed 0.7.0.");
        assert_eq!(
            answer["pieces"]["service"],
            json!({ "state": "stale", "version": "0.6.8", "pid": null, "started": null })
        );
        // Up, but on a protocol this build cannot talk to: running, so `stale`, never `notRunning`.
        let unreachable = Fake { status: None, answering: true, ..Fake::running("") };
        let answer = health_of(&unreachable);
        assert_eq!(answer["state"], "error", "{answer}");
        assert_eq!(answer["pieces"]["service"]["state"], "stale", "{answer}");
        assert_eq!(answer["pieces"]["service"]["version"], Value::Null, "{answer}");
    }

    /// Every running piece with its own state: the service, each profile's bridge, each agent process.
    /// One on another build changes no state; the reason names it.
    #[test]
    fn health_lists_every_piece_and_names_agent_processes_on_another_build() {
        let running = json!({
            "version": "0.7.0", "pid": 7, "started": 1_000, "profile": "P",
            "bridgeUpdate": { "state": "current", "code": "0.7.0" },
            "mcp": [
                { "version": "0.7.0", "pid": 11, "started": 900, "lastSeenMs": 3, "client": null, "front": null, "switch": null },
                { "version": "0.6.9", "pid": 12, "started": 800, "lastSeenMs": 4, "client": null, "front": null, "switch": null },
                { "version": null, "pid": null, "started": null, "lastSeenMs": 5, "client": null, "front": null, "switch": null },
            ],
        });
        let fake = Fake { status: Some(running), ..Fake::running("") };
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current", "{answer}");
        assert_eq!(
            answer["pieces"],
            json!({
                "service": { "state": "current", "version": "0.7.0", "pid": 7, "started": 1_000 },
                "bridges": { "P": { "state": "current", "code": "0.7.0" } },
                "mcp": [
                    { "state": "current", "version": "0.7.0", "pid": 11, "started": 900, "client": null },
                    { "state": "stale", "version": "0.6.9", "pid": 12, "started": 800, "client": null, "moves": "restart" },
                    { "state": "stale", "version": null, "pid": null, "started": null, "client": null, "moves": "restart" },
                ],
            })
        );
        assert_eq!(
            answer["reason"],
            "The browser service and every connected bridge run 0.7.0. 2 agent connections run 0.6.9, a build \
             before 0.6.15, not the installed 0.7.0. Needs its client restarted once: an agent (pid 12), an agent."
        );
        let one = json!({ "version": "0.7.0", "mcp": [{ "version": "0.6.9", "front": null }] });
        let fake = Fake { status: Some(one), ..Fake::running("") };
        let reason = health_of(&fake)["reason"].as_str().unwrap().to_owned();
        assert!(
            reason.ends_with("1 agent connection runs 0.6.9, not the installed 0.7.0. Needs its client restarted once: an agent."),
            "{reason}"
        );
    }

    /// Each agent process on another build is marked by how it gets to the installed one, and named by
    /// its client app: one whose front the installed back serves switches by itself; one with no front,
    /// a front too old, or a failed switch to this build needs a restart; one a service before 0.6.17
    /// lists (no `front` at all) is unknown, never read as needing a restart. None changes the state.
    #[test]
    fn health_says_which_agent_processes_switch_by_themselves() {
        let front = json!({ "protocol": paths::FRONT_PROTOCOL, "version": "0.6.17" });
        let too_old = json!({ "protocol": paths::MIN_FRONT_PROTOCOL - 1, "version": "0.6.17" });
        let claude = json!({ "name": "claude-code", "version": "2.1.348" });
        let running = json!({
            "version": "0.7.0", "profile": "P",
            "bridgeUpdate": { "state": "current", "code": "0.7.0" },
            "mcp": [
                { "version": "0.7.0", "pid": 10, "client": claude, "front": front, "switch": null },
                { "version": "0.6.17", "pid": 11, "client": claude, "front": front, "switch": null },
                // A switch to an earlier install failed; this build is still tried.
                { "version": "0.6.17", "pid": 12, "client": { "name": "codex", "version": null }, "front": front,
                  "switch": { "to": "0.6.18", "failed": true, "reason": "init" } },
                { "version": "0.6.17", "pid": 13, "client": claude, "front": front,
                  "switch": { "to": "0.7.0", "failed": true, "reason": "tool-missing" } },
                { "version": "0.6.17", "pid": 14, "client": null, "front": too_old, "switch": null },
                { "version": "0.6.16", "pid": 15, "client": { "name": "codex", "version": "0.9" }, "front": null, "switch": null },
                { "version": null, "pid": 16 },
            ],
        });
        let fake = Fake { status: Some(running), ..Fake::running("") };
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current", "{answer}");
        let marks: Vec<Value> =
            answer["pieces"]["mcp"].as_array().unwrap().iter().map(|p| p["moves"].clone()).collect();
        // The current process has no mark. The last stands for one listed by an older service.
        let want = [
            Value::Null,
            json!("switching"),
            json!("switching"),
            json!("restart"),
            json!("restart"),
            json!("restart"),
            json!("unknown"),
        ];
        assert_eq!(marks, want, "{answer}");
        assert_eq!(answer["pieces"]["mcp"][1]["client"], claude);
        assert_eq!(
            answer["reason"],
            "The browser service and every connected bridge run 0.7.0. 6 agent connections run 0.6.16, 0.6.17, \
             a build before 0.6.15, not the installed 0.7.0. Switches to it by itself: claude-code 2.1.348 (pid 11), \
             codex (pid 12). Needs its client restarted once: claude-code 2.1.348 (pid 13), an agent (pid 14), \
             codex 0.9 (pid 15). Switches by itself or needs its client restarted (the running service does not \
             say): an agent (pid 16)."
        );
    }

    /// An old back can keep asking a compatible front to switch without ever hearing that it failed.
    #[test]
    fn health_stops_promising_a_switch_that_never_finishes() {
        let installed = paths::build_version();
        let beat = json!({
            "version": "0.6.17", "pid": 9, "started": 5, "client": null,
            "front": { "protocol": paths::FRONT_PROTOCOL, "version": "0.6.17" },
            "switch": { "to": installed, "failed": false, "reason": null },
        });
        let mut processes = crate::service::McpProcesses::default();
        let mut now = std::time::Instant::now();
        let health = |rows: Value| {
            let status = json!({
                "version": installed, "profile": "P", "mcp": rows,
                "bridgeUpdate": { "state": "current", "code": installed },
            });
            let fake = Fake { status: Some(status), ..Fake::running("") };
            let ms = Duration::from_millis;
            block(healthy(&fake, installed, ms(20), ms(200), ms(1)))
        };
        // Even a very old chat gets the full wait for an idle moment.
        for i in 0..=60 {
            processes.heard("session:a", &beat, now);
            if i == 10 {
                assert_eq!(health(processes.listed(now))["pieces"]["mcp"][0]["moves"], "switching");
            }
            now += crate::mcp::HEARTBEAT_EVERY;
        }
        let rows = processes.listed(now);
        let answer = health(rows.clone());
        assert_eq!(answer["pieces"]["mcp"][0]["moves"], "restart", "{answer}");
        assert_eq!(answer["state"], "current");
        assert_eq!(
            answer["reason"],
            format!(
                "The browser service and every connected bridge run {installed}. 1 agent connection runs \
                 0.6.17, not the installed {installed}. Needs its client restarted once: an agent (pid 9)."
            )
        );
        assert_eq!(rows[0]["switch"], json!({ "to": installed, "failed": true, "reason": "timeout" }));
    }

    /// Just after the service's start, the answer waits until every agent process has checked in.
    #[test]
    fn health_waits_for_every_agent_process_to_check_in_after_a_start() {
        let fake = Fake::running("0.7.0");
        let settling = json!({ "version": "0.7.0", "mcpSettling": true, "mcp": [] });
        let heard =
            json!({ "version": "0.7.0", "mcpSettling": false, "mcp": [{ "version": "0.7.0", "pid": 9 }] });
        fake.first.lock().unwrap().extend([settling.clone(), settling, heard]);
        let answer = health_of(&fake);
        assert_eq!(fake.calls.lock().unwrap().len(), 3, "it asked again until none was unheard");
        assert_eq!(answer["pieces"]["mcp"][0]["pid"], 9, "{answer}");
        // Bounded by the bridge wait: a client that never beats does not hold it.
        let fake =
            Fake { status: Some(json!({ "version": "0.7.0", "mcpSettling": true })), ..Fake::running("") };
        assert_eq!(health_of(&fake)["state"], "current");
        // A service that stops answering meanwhile is an error, and its piece says so.
        let fake = Fake { status: None, answering: false, ..Fake::running("") };
        fake.first.lock().unwrap().push_back(json!({ "version": "0.7.0", "mcpSettling": true }));
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "error", "{answer}");
        assert_eq!(answer["pieces"]["service"]["state"], "notAnswering", "{answer}");
    }

    #[test]
    fn health_passes_once_the_service_and_every_connected_bridge_run_the_installed_build() {
        let fake = Fake::running("0.7.0");
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current");
        assert_eq!(answer["reason"], "The browser service and every connected bridge run 0.7.0.");
        let current = json!({ "state": "current", "code": "0.7.0" });
        let fake = Fake { status: Some(with_bridge(&current)), ..Fake::running("") };
        assert_eq!(health_of(&fake)["bridges"], json!({ "P": current }));
    }

    #[test]
    fn health_accepts_a_current_store_bridge_on_its_own_version() {
        let current = json!({ "state": "current", "code": "0.6.11" });
        let fake = Fake { status: Some(with_bridge(&current)), ..Fake::running("") };
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current");
        assert_eq!(answer["bridges"]["P"], current);
        assert_eq!(answer["reason"], "The browser service runs 0.7.0. Every connected bridge is current.");
    }

    /// A bridge being reloaded is waited for through the link's drop, which says nothing of its code, and
    /// counts only once it is current: never on a poll where it is closed, and a failure is not reported
    /// before the reload has ended.
    #[test]
    fn health_waits_for_a_bridge_the_service_is_reloading_until_its_new_handshake() {
        let fake = Fake::running("0.7.0");
        fake.first.lock().unwrap().extend([
            with_bridge(&state("due")),
            with_bridge(&state("reloading")),
            with_bridge(&state("reloading")),
            with_bridge(&json!({ "state": "current", "code": "0.7.0" })),
        ]);
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current", "{answer}");
        assert_eq!(fake.calls.lock().unwrap().len(), 4, "it asked again until the bridge was current");

        // The link down with no reconnect: its Chrome closed before the reload. Not proven, so pending.
        let fake = Fake::running("0.7.0");
        fake.first.lock().unwrap().extend([with_bridge(&state("reloading")), with_bridge(&state("closed"))]);
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "pending", "{answer}");
    }

    #[test]
    fn health_is_pending_while_a_reload_waits_for_an_agent_page() {
        let fake = Fake { status: Some(with_bridge(&state("due"))), ..Fake::running("") };
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "pending", "{answer}");
        assert_eq!(answer["reason"], "Chrome profile P: why due");
    }

    /// What will not change without someone fails at once, each failure by name; a closed profile never
    /// seen running other code is left for its next connect.
    #[test]
    fn health_fails_on_what_will_not_change_by_itself_and_defers_closed_profiles() {
        for failed in ["launchFailed", "timedOut", "stillOld", "oldFiles", "devModeOff", "devModeUnknown"] {
            let fake = Fake { status: Some(with_bridge(&state(failed))), ..Fake::running("") };
            let answer = health_of(&fake);
            assert_eq!(answer["state"], "error", "{failed}: {answer}");
            assert_eq!(answer["reason"], format!("Chrome profile P: why {failed}"));
            assert_eq!(fake.calls.lock().unwrap().len(), 1, "no wait for what will not change");
        }
        let stale = "Chrome runs phantab bridge code of 0.6.2; this phantab is 0.7.0. Developer mode is off.";
        let other = json!({
            "version": "0.7.0", "profile": "P", "bridgeUpdate": { "state": "closed" },
            "otherProfiles": { "Profile 4": { "staleBridge": stale, "bridgeUpdate": state("devModeOff") } },
        });
        let fake = Fake { status: Some(other), ..Fake::running("") };
        assert_eq!(health_of(&fake)["reason"], format!("Chrome profile Profile 4: {stale}"));

        // Just after a start or a handover, a profile whose bridge has not connected yet is asked again,
        // and counted only once it connects, or is closed.
        let fake = Fake::running("0.7.0");
        fake.first.lock().unwrap().extend([
            with_bridge(&state("connecting")),
            with_bridge(&state("connecting")),
            with_bridge(&state("due")),
            with_bridge(&state("stillOld")),
        ]);
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "error", "a bridge that connected after the start is checked: {answer}");
        let fake = Fake::running("0.7.0");
        fake.first.lock().unwrap().extend([with_bridge(&state("connecting")), with_bridge(&state("closed"))]);
        let answer = health_of(&fake);
        assert_eq!((answer["state"].clone(), answer["deferred"].clone()), (json!("current"), json!(["P"])));

        let closed = json!({
            "version": "0.7.0", "profile": "P", "bridgeUpdate": { "state": "current", "code": "0.7.0" },
            "otherProfiles": { "Profile 4": { "bridgeUpdate": { "state": "closed" } } },
        });
        let fake = Fake { status: Some(closed), ..Fake::running("") };
        let answer = health_of(&fake);
        assert_eq!(answer["state"], "current", "{answer}");
        assert_eq!(answer["deferred"], json!(["Profile 4"]));
    }

    #[test]
    fn no_service_needs_no_handover() {
        let fake = Fake { status: None, answering: false, ..Fake::running("") };
        assert_eq!(block(hand_over(&fake, "0.7.0")), Handover::NoService);
        assert_eq!(*fake.calls.lock().unwrap(), ["status"]);
    }

    #[test]
    fn a_service_on_the_installed_build_is_left_alone() {
        let fake = Fake::running("0.7.0");
        assert_eq!(block(hand_over(&fake, "0.7.0")), Handover::Current);
        assert_eq!(*fake.calls.lock().unwrap(), ["status"]);
    }

    #[test]
    fn a_service_on_another_build_hands_over() {
        let fake = Fake::running("0.6.3");
        assert_eq!(block(hand_over(&fake, "0.7.0")), Handover::Done { from: "0.6.3".into() });
        assert_eq!(*fake.calls.lock().unwrap(), ["status", "handover"]);
    }

    /// A refusal (a sign-in running, say) is a deferral with the service's own reason, never an error.
    #[test]
    fn a_refused_handover_is_pending_with_its_reason() {
        let why = "Handover refused: a sign-in is running. Retry once it is over, or close the page.";
        let fake = Fake { handover: Err(why.to_owned()), ..Fake::running("0.6.3") };
        assert_eq!(
            block(hand_over(&fake, "0.7.0")),
            Handover::Refused { from: "0.6.3".into(), reason: why.into() }
        );
    }

    /// A service that is up but cannot be talked to (another protocol) is not "no service": it would keep
    /// the old build running, so the update waits.
    #[test]
    fn a_service_this_build_cannot_talk_to_is_refused_not_absent() {
        let fake = Fake { status: None, answering: true, ..Fake::running("") };
        assert!(matches!(block(hand_over(&fake, "0.7.0")), Handover::Refused { .. }));
    }

    fn record(dir: &Path, record: &Value) {
        std::fs::write(dir.join(RECORD), record.to_string()).unwrap();
    }

    #[test]
    fn the_install_flags_are_the_recorded_clients_still_registered() {
        let tmp = tempfile::tempdir().unwrap();
        let (claude, codex, gone) =
            (tmp.path().join("claude.json"), tmp.path().join("config.toml"), tmp.path().join("gone.json"));
        let removed = tmp.path().join("removed.json");
        std::fs::write(&claude, r#"{ "mcpServers": { "phantab": { "command": "edited" } } }"#).unwrap();
        std::fs::write(&codex, "[mcp_servers.phantab]\ncommand = \"p\"\n").unwrap();
        std::fs::write(&removed, "{}").unwrap();
        let entry = json!({ "original": null, "installed": { "command": "p" }, "serverName": "phantab" });
        record(
            tmp.path(),
            &json!({
                "native-host": { "original": null, "installed": "x", "location": "y" },
                "binary": { "path": "p", "sha256": "s", "version": "0.7.0" },
                "note": "a string",
                (claude.to_string_lossy()): entry,
                (codex.to_string_lossy()): entry,
                (gone.to_string_lossy()): entry,
                (removed.to_string_lossy()): entry,
            }),
        );
        let installs = install_flags(tmp.path()).unwrap();
        let [flags] = installs.as_slice() else { panic!("one install for one server name: {installs:?}") };
        let s = |p: &Path| p.to_string_lossy().into_owned();
        assert_eq!(
            flags[..4],
            ["--runtime".to_owned(), s(tmp.path()), "--server-name".into(), "phantab".into()]
        );
        let pairs: Vec<_> = flags[4..].chunks(2).map(|c| (c[0].clone(), c[1].clone())).collect();
        assert_eq!(pairs.len(), 2, "{flags:?}");
        assert!(pairs.contains(&("--claude-config".into(), s(&claude))), "{flags:?}");
        assert!(pairs.contains(&("--codex-config".into(), s(&codex))), "{flags:?}");
    }

    #[test]
    fn no_client_left_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        record(tmp.path(), &json!({ "binary": { "path": "p", "sha256": "s" } }));
        assert!(install_flags(tmp.path()).is_err());
    }

    #[test]
    fn the_installed_version_is_the_recorded_one() {
        let tmp = tempfile::tempdir().unwrap();
        record(tmp.path(), &json!({ "binary": { "path": "p", "sha256": "s", "version": "0.7.1" } }));
        assert_eq!(installed_version(tmp.path()).unwrap(), "0.7.1");
        record(tmp.path(), &json!({ "binary": { "path": "p", "sha256": "not this binary" } }));
        assert!(installed_version(tmp.path()).is_err());
    }
}
