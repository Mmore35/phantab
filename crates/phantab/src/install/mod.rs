//! `phantab install` / `phantab uninstall`: register phantab in the selected MCP clients, and undo it.
//!
//! Changes only the client config files named on the command line, and in them only the one MCP entry;
//! refuses when anything else in a file would change meaning, or when a file changed while it ran. Every
//! check runs before the first write. What it replaced goes in the runtime's recovery record
//! (`registration-v2.json`), and uninstall puts exactly that back, refusing when the entry changed since.
//!
//! The runtime gets a copy of this binary, which the entries and the native host run; `--server-name`
//! names the entry; the quiet-debugging edit goes through phantab-window; Windows and macOS.

mod args;
mod claude;
mod codex;
pub(crate) mod discover;
mod drift;
pub(crate) mod fsops;
mod host;
mod quiet;

use std::io::{BufRead, IsTerminal as _, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use serde_json::{Map, Value, json};
use sha2::Digest as _;

use crate::extension_files::{self, Verdict};
use crate::paths;
use crate::runtime::StaleService;
use crate::signin::source;
pub use drift::drift;

/// The MCP entry's name when `--server-name` gives none.
pub const DEFAULT_SERVER_NAME: &str = "phantab";
/// The extension ID Chrome derives from the bridge's manifest key; used for the default unpacked installation.
pub const EXTENSION_ID: &str = include_str!("../../../../extension/extension-id.txt").trim_ascii();

const RECORD: &str = "registration-v2.json";
const HOST_RECORD: &str = "native-host";
/// The installed binary's path and SHA-256, for `doctor` (SR-53), and its version. Removed by uninstall.
const BINARY_RECORD: &str = "binary";
/// This build's version: what an install installs, recorded beside the binary for `phantab update`.
const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const CONFIG: &str = "config.json";
/// Written atomically with a new profile so only a saved change needs a retry after an interruption.
const PROFILE_PENDING: &str = "profileRestartPending";
pub(crate) const QUIET_MARKER: &str = "quiet-debugging.on";
/// The owner answered no to the quiet-debugging question, so later installs neither ask nor change it.
pub(crate) const QUIET_OFF_MARKER: &str = "quiet-debugging.off";
const UTF8_BOM: &[u8] = b"\xef\xbb\xbf";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Codex,
    Claude,
}

#[derive(Debug, Clone)]
pub(crate) struct Target {
    /// Resolved, as the recovery record keys it.
    pub path: PathBuf,
    pub kind: Kind,
}

impl Target {
    fn key(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

/// `phantab install …` (`uninstall` for `phantab uninstall …`). Returns the exit code.
///
/// At a terminal, an install that has no answer about quiet debugging yet asks it.
pub fn run(words: &[String], uninstall: bool) -> Result<i32> {
    let exe = std::env::current_exe().context("Could not locate the running phantab binary")?;
    let stdin = std::io::stdin();
    let mut lock = stdin.lock();
    let terminal: Option<&mut dyn BufRead> =
        if stdin.is_terminal() && std::io::stdout().is_terminal() { Some(&mut lock) } else { None };
    run_as(words, uninstall, &exe, &mut std::io::stdout().lock(), true, terminal)
}

/// [`run`] with the binary to install and the output named, for tests. It installs `exe` whatever it
/// was built with: the test-build refusal (SR-73) is about the running binary, which [`run`] installs.
/// No terminal: nothing is asked.
pub fn run_with(words: &[String], uninstall: bool, exe: &Path, out: &mut dyn Write) -> Result<i32> {
    run_as(words, uninstall, exe, out, false, None)
}

/// [`run_with`] at a terminal that types `terminal`, for tests of the quiet-debugging question.
pub fn run_at_terminal(
    words: &[String],
    uninstall: bool,
    exe: &Path,
    out: &mut dyn Write,
    terminal: &mut dyn BufRead,
) -> Result<i32> {
    run_as(words, uninstall, exe, out, false, Some(terminal))
}

fn run_as(
    words: &[String],
    uninstall: bool,
    exe: &Path,
    out: &mut dyn Write,
    running: bool,
    terminal: Option<&mut dyn BufRead>,
) -> Result<i32> {
    let mut args = match args::parse(words) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("phantab: {message}\n\n{}", args::USAGE);
            return Ok(2);
        }
    };
    if args.help {
        out.write_all(args::USAGE.as_bytes())?;
        return Ok(0);
    }
    args.uninstall |= uninstall;
    if running {
        refuse_a_test_build(&args)?;
    }
    execute(&args, exe, out, terminal)?;
    Ok(0)
}

/// SR-73: a binary built with the `test-seams` feature (every `cargo test` build of this crate, through
/// the self dev-dependency, so also `target/debug/phantab` after a test run) never installs itself. Its
/// sign-in timings, loopback sign-in and `PHANTAB_TEST_*` pass-through are test overrides. Uninstall still
/// runs. The text is compiled into test builds only: `scripts/release.sh` refuses a binary holding it.
#[cfg(feature = "test-seams")]
fn refuse_a_test_build(args: &args::Args) -> Result<()> {
    if args.uninstall {
        return Ok(());
    }
    bail!(
        "This phantab binary was built with the test-seams feature (a cargo test build), whose test \
         overrides must never run as the installed phantab. Install a release build, or one from cargo \
         build without --features test-seams."
    )
}

#[cfg(not(feature = "test-seams"))]
#[allow(clippy::unnecessary_wraps, reason = "the test-seams build's version refuses")]
fn refuse_a_test_build(_args: &args::Args) -> Result<()> {
    Ok(())
}

/// What an install writes besides the client configs, all decided before the first write.
#[allow(clippy::struct_excessive_bools, reason = "what the install changed, one field each")]
struct Prepared {
    bridge_id: &'static str,
    /// The running binary, read once: these bytes are hashed for the record and copied to `bin`, so the
    /// recorded SHA-256 is the installed file's even if the source changes during the install (SR-53).
    binary: Vec<u8>,
    /// Another install may have changed the profile since we validated this configuration.
    previous_config: Option<Map<String, Value>>,
    /// `config.json` as install first writes it: an [`extension_files::MARKER`] it already had is kept,
    /// none is added.
    config_bytes: Vec<u8>,
    /// `config.json` with the marker, written last, once the record is written and the folder checked
    /// against it, so a failed install never leaves the marker without a record (SR-74).
    recorded_config_bytes: Vec<u8>,
    user_data_dir: PathBuf,
    extension: PathBuf,
    /// SR-74: the source's files, their bytes and hashes, read before the first write. Install writes
    /// exactly these bytes and records exactly these hashes.
    files: extension_files::Files,
    /// SR-76: `otherProfiles` after this install, each of which gets its own copy of the bridge.
    other_profiles: Vec<Other>,
    /// Profiles this install stopped allowing, whose copies it removes.
    removed_profiles: Vec<Other>,
    /// Whether an install that was there changed between the Store and the unpacked bridge. A running
    /// service serves only the one it started with.
    bridge_switched: bool,
    /// The usual profile is the folder and its parent. The service reads both only at startup.
    binding_changed: bool,
    /// An interrupted install can leave a restart pending for one specific service.
    profile_restart: Option<ServiceId>,
    /// A new service must read the new settings once the old service has been identified.
    publication: Option<std::fs::File>,
    /// Whether `otherProfiles` changed. A running service read the list at its start (SR-76).
    profiles_changed: bool,
    /// Whether `--dev-tools` turned `devTools` on. A running service read it at its start (SR-90).
    dev_tools_turned_on: bool,
    /// Whether every profile is allowed but those left out (`--all-profiles on`, the default), or only
    /// those named with `--add-profile`.
    all_profiles: bool,
    /// `excludeProfiles`: the profiles left out under `--all-profiles on`.
    left_out: Vec<Other>,
}

/// [`other_profiles`]'s answer: what [`Prepared`] keeps of it.
struct Profiles {
    allowed: Vec<Other>,
    removed: Vec<Other>,
    left_out: Vec<Other>,
    all: bool,
    changed: bool,
}

/// One of `otherProfiles`: its folder, and Chrome's name for it when it has one.
#[derive(Debug, Clone)]
struct Other {
    folder: String,
    name: Option<String>,
}

impl Other {
    fn label(&self) -> String {
        match &self.name {
            Some(name) => format!("{name} ({})", self.folder),
            None => self.folder.clone(),
        }
    }
}

/// One client config's planned write.
struct Change {
    path: PathBuf,
    original: Vec<u8>,
    rendered: Vec<u8>,
}

fn execute(
    args: &args::Args,
    exe: &Path,
    out: &mut dyn Write,
    terminal: Option<&mut dyn BufRead>,
) -> Result<()> {
    if !cfg!(any(windows, target_os = "macos")) {
        bail!("phantab install supports Windows and macOS only.");
    }
    let runtime = fsops::resolve(&args.runtime.clone().unwrap_or_else(paths::runtime_dir));
    let places = args.quiet_places();
    // With no client named, `--quiet-debugging` changes only that, on the installed runtime.
    if let Some(on) = args.quiet_debugging
        && !args.uninstall
        && args.codex_configs.is_empty()
        && args.claude_configs.is_empty()
    {
        return quiet::set(&runtime, on, &places, out);
    }
    let record_path = runtime.join(RECORD);
    let mut record = load_object(&record_path)?.unwrap_or_default();
    let targets = targets(args, &record)?;
    let name = server_name(args, &record, &targets)?;
    let binary = runtime.join("bin").join(format!("phantab{}", std::env::consts::EXE_SUFFIX));
    let binary_text = binary.to_string_lossy().into_owned();
    let mut prepared = if args.uninstall { None } else { Some(prepare(args, exe, &runtime, &binary_text)?) };
    // Chrome on Windows starts the host through `cmd.exe /d /c "<path>" …`, where these break the quoting.
    if cfg!(windows) && prepared.is_some() && binary_text.contains(['%', '"', '\r', '\n']) {
        bail!("Path cannot be written safely for Chrome's native-host launch: {binary_text}");
    }

    let manifest_path = runtime.join("native-host.json");
    let manifest = host_manifest(&binary_text, prepared.as_ref().map_or(EXTENSION_ID, |p| p.bridge_id))?;
    let host_saved = record.get(HOST_RECORD).cloned();
    // An uninstall with nothing recorded for the host leaves the host alone and never looks at it.
    let site = if args.uninstall && host_saved.is_none() {
        None
    } else {
        Some(host_site(args, host_saved.as_ref(), prepared.as_ref())?)
    };
    let registered = site.as_ref().map(host::Site::read).transpose()?.flatten();
    let switched = prepared.as_ref().is_some_and(|p| switches_bridge(p, registered.as_deref()));
    let host_value = site.as_ref().map(|s| s.value(&manifest_path, &manifest)).unwrap_or_default();
    if args.uninstall {
        if let Some(saved) = &host_saved
            && registered.clone().map_or(Value::Null, Value::String) != saved["installed"]
        {
            bail!("Native host registration changed since install; preserving it.");
        }
        record.remove(BINARY_RECORD);
    } else {
        let location = site.as_ref().map(host::Site::location);
        let entry = record
            .entry(HOST_RECORD)
            .or_insert_with(|| json!({ "original": registered, "location": location }));
        let entry = entry.as_object_mut().with_context(|| damaged(&record_path))?;
        entry.insert("installed".to_owned(), Value::String(host_value.clone()));
        // Not an uninstall, so `prepared` is there: the hash and version of what `write_runtime` copies.
        if let Some(prepared) = &prepared {
            let sha256 = crate::util::hex(&sha2::Sha256::digest(&prepared.binary));
            let binary = json!({ "path": binary_text, "sha256": sha256, "version": VERSION });
            record.insert(BINARY_RECORD.to_owned(), binary);
        }
    }

    let mcp_args = mcp_args(&name);
    let mut changes = Vec::new();
    for target in &targets {
        changes.push(
            plan(target, &name, args.uninstall, &mut record, &binary_text, &mcp_args)
                .with_context(|| format!("{}", target.path.display()))?,
        );
    }
    // Uninstall takes the flag off again, before any other write: a failed off then leaves everything,
    // the answer included, as it was, so the next uninstall tries again. The answer goes only once it is off.
    let quiet_off = if args.uninstall && quiet::answered(&runtime) == Some(true) {
        let browser = quiet::browser_of(&runtime)?;
        Some(quiet::apply(false, browser, &places).context(
            "Quiet debugging could not be turned off, so nothing was uninstalled; run phantab uninstall again",
        )?)
    } else {
        None
    };

    // Everything is checked; write. The recovery record first, so a failure later can still be undone.
    // R15: lock_down creates a missing runtime owner-only in the create call, never open first.
    fsops::lock_down(&runtime)?;
    if let Some(prepared) = &mut prepared {
        track_profile_restart(prepared, &runtime)?;
    }
    fsops::atomic(&record_path, &pretty(&Value::Object(record))?, None)?;
    if let Some(prepared) = &prepared {
        write_runtime(prepared, &runtime, exe, &binary)?;
    }
    for change in &changes {
        fsops::atomic(&change.path, &change.rendered, Some(&change.original))?;
    }
    if args.uninstall {
        if let (Some(saved), Some(site)) = (&host_saved, &site) {
            site.write(saved["original"].as_str())?;
        }
        let quiet_browser = quiet_off.is_some().then(|| quiet::browser_of(&runtime)).transpose()?;
        quiet::remove_markers(&runtime)?;
        if let (Some(state), Some(browser)) = (&quiet_off, quiet_browser) {
            // Again, now that no connect turns it on: one since the first off has put the flags back, and
            // nothing would be left to keep a link command in step with Chrome's.
            let _ = quiet::apply(false, browser, &places);
            quiet::report(false, state, out)?;
        }
    } else {
        write_host(site.as_ref(), registered.as_deref(), &host_value, &manifest_path, &manifest)?;
    }
    if let Some(prepared) = &mut prepared {
        drop(prepared.publication.take());
    }
    report(out, &name, targets.len(), &runtime, prepared.as_ref())?;
    if let Some(prepared) = &prepared {
        // Handle the service before the quiet step, which can fail independently.
        restart_stale(&runtime, switched, prepared, out)?;
        install_quiet(args, &runtime, &places, out, terminal)?;
    }
    Ok(())
}

type ServiceId = (u32, u16);

fn endpoint_at(runtime: &Path) -> Option<crate::runtime::Endpoint> {
    serde_json::from_slice(&std::fs::read(runtime.join("endpoint.json")).ok()?).ok()
}

/// An existing service may have read the config without publishing its endpoint yet. Hold off
/// new starts, including a replacement for that service, until the new config is visible.
fn profile_owner(runtime: &Path) -> Result<(std::fs::File, Option<ServiceId>)> {
    let publication = crate::runtime::profile_publication(runtime)?;
    let file = phantab_window::secure_dir::open_lock_file(&runtime.join("service.lock"))?;
    let deadline = std::time::Instant::now() + crate::runtime::START_WITHIN;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok((publication, None)),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        if let Some(endpoint) = endpoint_at(runtime) {
            let id = (endpoint.pid, endpoint.port);
            let live = std::thread::scope(|scope| {
                scope
                    .spawn(move || -> Result<bool> {
                        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                        Ok(rt
                            .block_on(crate::runtime::prove(endpoint, std::time::Duration::from_secs(1)))
                            .is_some())
                    })
                    .join()
                    .map_err(|_| anyhow!("the check of the starting service stopped unexpectedly"))?
            })?;
            if live {
                return Ok((publication, Some(id)));
            }
        }
        if std::time::Instant::now() >= deadline {
            bail!("The browser service is still starting. Run phantab install again once it answers.");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// A retry belongs to the process that read the old config. A replacement already read the new one.
fn track_profile_restart(prepared: &mut Prepared, runtime: &Path) -> Result<()> {
    let pending = prepared.profile_restart;
    // Even an unchanged install rewrites config twice. It must not put back the profile it read
    // before a competing change, or interleave its last write with that change's first one.
    let (publication, owner) = if prepared.binding_changed || pending.is_some() {
        profile_owner(runtime)?
    } else {
        (crate::runtime::profile_publication(runtime)?, None)
    };
    if load_object(&runtime.join(CONFIG))? != prepared.previous_config {
        bail!("Configuration changed concurrently. Run phantab install again.");
    }
    prepared.publication = Some(publication);
    let target = owner.filter(|id| prepared.binding_changed || pending == Some(*id));
    if target == pending {
        return Ok(());
    }
    prepared.profile_restart = target;
    for bytes in [&mut prepared.config_bytes, &mut prepared.recorded_config_bytes] {
        let mut config: Map<String, Value> = serde_json::from_slice(bytes)?;
        if let Some(id) = target {
            config.insert(PROFILE_PENDING.to_owned(), json!(id));
        } else {
            config.remove(PROFILE_PENDING);
        }
        *bytes = pretty(&Value::Object(config))?;
    }
    Ok(())
}

/// Only clear the pending restart for the exact config we checked.
fn clear_profile_restart(runtime: &Path, written: &[u8]) -> Result<()> {
    let _publication = crate::runtime::profile_publication(runtime)?;
    let mut config: Map<String, Value> = serde_json::from_slice(written)?;
    config.remove(PROFILE_PENDING);
    fsops::atomic(&runtime.join(CONFIG), &pretty(&Value::Object(config))?, Some(written))
}

/// After an install: a service that runs another build is stopped, so its next start runs the one just
/// installed (`runtime::stop_stale_service` says why the swap alone is not enough). So is one of the same
/// build when the bridge or the usual Chrome profile changed. One that still has pages stays, and the
/// owner is told when to stop it.
fn restart_stale(runtime: &Path, switched: bool, prepared: &Prepared, out: &mut dyn Write) -> Result<()> {
    let restart = prepared.profile_restart;
    let ours = env!("CARGO_PKG_VERSION");
    let endpoint = runtime.join("endpoint.json");
    let retry =
        "Could not confirm the profile restart. Please run phantab install again to check the service.";
    let target = if let Some(id) = restart {
        let current = endpoint_at(runtime).context(retry)?;
        ((current.pid, current.port) == id).then_some(current)
    } else {
        None
    };
    let binding_changed = target.is_some();
    // On a runtime of its own thread, as `quiet::apply`, so it works from any caller.
    let found = std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<_> {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                if let Some(target) = target {
                    return rt
                        .block_on(crate::runtime::stop_profile_service(target))
                        .map(Some)
                        .context(retry);
                }
                let bridge_stale = switched && restart.is_none();
                Ok(rt.block_on(crate::runtime::stop_stale_service(&endpoint, ours, bridge_stale)))
            })
            .join()
            .map_err(|_| anyhow!("the check of the running service stopped unexpectedly"))?
    })?;
    if let Some(found) = found {
        let line = if binding_changed && !switched {
            profile_change_line(&found)
        } else {
            stale_line(&found, ours, switched)
        };
        writeln!(out, "{line}")?;
    }
    if restart.is_some() {
        clear_profile_restart(runtime, &prepared.recorded_config_bytes)?;
    }
    Ok(())
}

fn profile_change_line(found: &StaleService) -> String {
    match found {
        StaleService::Stopped { .. } => {
            "The Chrome profile changed; the browser service was stopped, so its next start uses the new one."
                .to_owned()
        }
        StaleService::Kept { why, .. } => format!(
            "The Chrome profile changed, but the browser service still uses the old one ({why}): run phantab \
             shutdown once its pages are drained; never close Chrome."
        ),
    }
}

/// What the install says of a service it had to stop: stopped, or kept with its reason.
fn stale_line(found: &StaleService, ours: &str, switched: bool) -> String {
    match found {
        StaleService::Stopped { .. } if switched => {
            "The bridge changed; the browser service was stopped, so its next start uses the new one."
                .to_owned()
        }
        StaleService::Kept { why, .. } if switched => format!(
            "The bridge changed, but the browser service still runs with the old one ({why}) and refuses the \
             new one: run phantab shutdown once its pages are drained; never close Chrome."
        ),
        StaleService::Stopped { was } => format!(
            "The browser service ran {}; it was stopped, so its next start runs {ours}.",
            was.as_deref().unwrap_or("an older build")
        ),
        StaleService::Kept { was, why } => format!(
            "The browser service still runs {} ({why}): run phantab shutdown once its pages are drained, so \
             it starts as {ours}; never close Chrome.",
            was.as_deref().unwrap_or("an older build")
        ),
    }
}

/// After an install: `--quiet-debugging`, else the owner's earlier answer (on is applied again, as the
/// install may have changed the browser), else the question at a terminal, else how to turn it on.
fn install_quiet(
    args: &args::Args,
    runtime: &Path,
    places: &quiet::Places,
    out: &mut dyn Write,
    terminal: Option<&mut dyn BufRead>,
) -> Result<()> {
    let on = match (args.quiet_debugging, quiet::answered(runtime), terminal) {
        (Some(on), _, _) | (None, Some(on @ true), _) => on,
        (None, Some(false), _) => return Ok(()),
        (None, None, Some(terminal)) => quiet::ask(terminal, out)?,
        (None, None, None) => {
            writeln!(
                out,
                "Chrome's debugging bar shows on agent pages. To hide it, run phantab install \
                 --quiet-debugging on; every extension that uses Chrome's debugger then attaches silently."
            )?;
            return Ok(());
        }
    };
    quiet::set(runtime, on, places, out)
}

fn report(
    out: &mut dyn Write,
    name: &str,
    count: usize,
    runtime: &Path,
    prepared: Option<&Prepared>,
) -> Result<()> {
    let verb = if prepared.is_none() { "Removed" } else { "Registered" };
    writeln!(out, "{verb} {name} in {count} selected clients; browser not restarted.")?;
    let Some(prepared) = prepared else { return Ok(()) };
    if prepared.bridge_id == crate::store::id(true) {
        writeln!(
            out,
            "Owner step, once: in the usual Chrome profile open {} and click Add to Chrome (skip it if it is \
             already added). The Store bridge serves this one profile; for more, install with \
             --bridge-source unpacked.",
            crate::store::page()
        )?;
        return report_dev_tools(out, prepared);
    }
    writeln!(
        out,
        "Owner step, once per update: in the usual Chrome profile open chrome://extensions, turn on Developer \
         mode and Load unpacked {}; if it is already loaded, click its reload button.",
        runtime.join("extension").display()
    )?;
    let labels = |list: &[&Other]| list.iter().map(|o| o.label()).collect::<Vec<_>>().join(", ");
    let allowed: Vec<&Other> = prepared.other_profiles.iter().collect();
    let left_out: Vec<&Other> = prepared.left_out.iter().collect();
    if prepared.all_profiles && !(allowed.is_empty() && left_out.is_empty()) {
        let left_out =
            if left_out.is_empty() { String::new() } else { format!("; left out: {}", labels(&left_out)) };
        writeln!(
            out,
            "Other Chrome profiles agents may use: {} (every profile but the usual one{left_out}; a new one \
             joins at the next phantab install).",
            if allowed.is_empty() { "none".to_owned() } else { labels(&allowed) }
        )?;
    } else if !prepared.all_profiles {
        writeln!(
            out,
            "Other Chrome profiles agents may use: {} (only those named with --add-profile).",
            if allowed.is_empty() { "none".to_owned() } else { labels(&allowed) }
        )?;
    }
    // A profile that lists the bridge loaded it already and needs only a reload; one that does not is
    // told how to load its copy, once.
    let (loaded, unloaded): (Vec<&Other>, Vec<&Other>) = allowed.iter().partition(|o| {
        crate::bridge::lists_extension(&prepared.user_data_dir, &o.folder, &crate::bridge::EXTENSION_ID)
    });
    if !loaded.is_empty() {
        writeln!(
            out,
            "Owner step, once per update: in Chrome profile {} click the phantab bridge's reload button at \
             chrome://extensions.",
            labels(&loaded)
        )?;
    }
    for other in unloaded {
        writeln!(
            out,
            "Owner step, once, for each profile agents should use: in Chrome profile {} open chrome://extensions, \
             turn on Developer mode and Load unpacked {} (its own copy of the bridge, not the usual one). \
             Until then phantab does not start that profile.",
            other.label(),
            paths::profile_extension_dir_in(runtime, &other.folder).display()
        )?;
    }
    // A profile phantab stops allowing matters only where the bridge is loaded: there its copy makes the
    // bridge refused in every profile (SR-76) until the owner removes it.
    for other in prepared.removed_profiles.iter().filter(|o| {
        crate::bridge::lists_extension(&prepared.user_data_dir, &o.folder, &crate::bridge::EXTENSION_ID)
    }) {
        writeln!(
            out,
            "Owner step: in Chrome profile {} remove the phantab bridge at chrome://extensions. Until then the \
             bridge is refused in every profile, as a copy in a profile phantab does not allow is.",
            other.label()
        )?;
    }
    if prepared.profiles_changed && prepared.profile_restart.is_none() {
        writeln!(
            out,
            "The allowed Chrome profiles changed: restart only the phantab service, once its pages are drained, \
             so it reads them; never close Chrome. Until then it allows the profiles it started with."
        )?;
    }
    report_dev_tools(out, prepared)
}

fn report_dev_tools(out: &mut dyn Write, prepared: &Prepared) -> Result<()> {
    if prepared.dev_tools_turned_on && prepared.profile_restart.is_some() {
        writeln!(out, "Developer tools turned on for the next service start.")?;
    } else if prepared.dev_tools_turned_on {
        writeln!(
            out,
            "Developer tools turned on: restart only the phantab service, once its pages are drained, so it \
             reads devTools; never close Chrome. Until then a service already running refuses the developer tools."
        )?;
    }
    Ok(())
}

/// A client's entry in the install record: its server name and kind. `None` for the native host, the
/// binary and any note, which never have both a name and an installed entry.
pub(crate) fn recorded_client<'a>(key: &str, entry: &'a Value) -> Option<(&'a str, Kind)> {
    let name = entry.get("serverName").and_then(Value::as_str)?;
    entry.get("installed")?;
    let codex = match entry.get("kind").and_then(Value::as_str) {
        Some(kind) => kind == "codex",
        None => Path::new(key).extension().is_some_and(|e| e.eq_ignore_ascii_case("toml")),
    };
    Some((name, if codex { Kind::Codex } else { Kind::Claude }))
}

/// Whether the client file at `path` still runs the recorded `entry`'s binary under `name`. The record
/// keeps a client after it is uninstalled, so the file itself says whether it is registered.
fn still_registered(path: &Path, kind: Kind, name: &str, entry: &Value) -> Result<bool> {
    let now = entry_now(path, kind, name)?;
    Ok(now.is_some_and(|now| now.get("command").is_some_and(|c| *c == entry["installed"]["command"])))
}

/// What the client file at `path` has under `name` now, whoever wrote it.
pub(crate) fn entry_now(path: &Path, kind: Kind, name: &str) -> Result<Option<Value>> {
    let bytes = std::fs::read(path).context("Could not read it")?;
    let text = std::str::from_utf8(bytes.strip_prefix(UTF8_BOM).unwrap_or(&bytes)).context("not UTF-8")?;
    Ok(match kind {
        Kind::Codex => codex::entry(&codex::parse(text)?, name)?.as_ref().map(codex::to_json),
        Kind::Claude => claude::entry(&claude::parse(text)?, name)?,
    })
}

/// The client files named with the flags. An install that names none changes a setting of an install
/// already there (`phantab install --bridge-source unpacked`), so it keeps the clients of the record that
/// are still registered, under `--server-name` when that is given. An uninstall always names its clients.
fn targets(args: &args::Args, record: &Map<String, Value>) -> Result<Vec<Target>> {
    let refusal = || anyhow!("Select distinct existing client config files explicitly.");
    let mut targets: Vec<Target> = (args.codex_configs.iter().map(|p| (p, Kind::Codex)))
        .chain(args.claude_configs.iter().map(|p| (p, Kind::Claude)))
        .map(|(path, kind)| Target { path: fsops::resolve(path), kind })
        .collect();
    if targets.is_empty() && !args.uninstall {
        for (key, entry) in record {
            let Some((name, kind)) = recorded_client(key, entry) else { continue };
            let path = PathBuf::from(key);
            if args.server_name.as_deref().is_none_or(|n| n == name)
                && path.is_file()
                && still_registered(&path, kind, name, entry).with_context(|| key.clone())?
            {
                targets.push(Target { path, kind });
            }
        }
    }
    if targets.is_empty() || targets.iter().any(|t| !t.path.is_file()) {
        return Err(refusal());
    }
    for (i, a) in targets.iter().enumerate() {
        if targets[i + 1..].iter().any(|b| fsops::same_path(&a.path, &b.path)) {
            return Err(refusal());
        }
    }
    Ok(targets)
}

/// `--server-name`; else the name this runtime registered in these files before; else `phantab`.
fn server_name(args: &args::Args, record: &Map<String, Value>, targets: &[Target]) -> Result<String> {
    let recorded =
        |t: &Target| record.get(&t.key()).and_then(|e| e.get("serverName")).and_then(Value::as_str);
    let name = if let Some(name) = &args.server_name {
        name.clone()
    } else {
        let mut names: Vec<&str> = targets.iter().filter_map(recorded).collect();
        names.sort_unstable();
        names.dedup();
        match names.as_slice() {
            [] => DEFAULT_SERVER_NAME.to_owned(),
            [one] => (*one).to_owned(),
            many => bail!(
                "The selected clients were registered under different names ({}); pass --server-name.",
                many.join(", ")
            ),
        }
    };
    let valid = name.len() <= 64
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        bail!("--server-name takes 1 to 64 letters, digits, '-' or '_', starting with a letter or digit.");
    }
    for target in targets {
        if let Some(old) = recorded(target)
            && old != name
        {
            bail!(
                "{} has {old} registered from this runtime; uninstall that first, or pass --server-name {old}.",
                target.path.display()
            );
        }
    }
    Ok(name)
}

/// The arguments the client entries run the binary with.
fn mcp_args(name: &str) -> Vec<String> {
    let mut args = vec!["mcp".to_owned()];
    if name != DEFAULT_SERVER_NAME {
        args.extend(["--server-name".to_owned(), name.to_owned()]);
    }
    args
}

/// `--sign-in-provider <JSON array>`: sets the config's provider command, or removes it for `[]`.
fn set_sign_in_provider(config: &mut Map<String, Value>, raw: &str) -> Result<()> {
    let command = serde_json::from_str::<Vec<String>>(raw)
        .ok()
        .filter(|parts| parts.iter().all(|p| !p.is_empty()))
        .context("--sign-in-provider takes a JSON array of command parts.")?;
    if let Some(program) = command.first()
        && !crate::signin::program_is_absolute(program)
    {
        // sec-creds-8: the service refuses a bare name, so a config with one would never sign in.
        bail!("--sign-in-provider: the program ({program}) must be an absolute path, never a name on PATH.");
    }
    // With a list, the flag is the list's `default` entry, as the legacy value is read (docs/VAULTS.md).
    if let Some(Value::Array(list)) = config.get_mut(source::LIST) {
        let at = list.iter().position(|e| e["name"] == source::DEFAULT_NAME);
        let entry = json!({ "name": source::DEFAULT_NAME, "command": command });
        match (at, command.is_empty()) {
            (Some(i), true) => drop(list.remove(i)),
            (Some(i), false) => list[i] = entry,
            (None, true) => {}
            (None, false) => list.insert(0, entry),
        }
        return Ok(());
    }
    if command.is_empty() {
        config.retain(|key, _| key != "signInProvider");
    } else {
        config.insert("signInProvider".to_owned(), json!({ "command": command }));
    }
    Ok(())
}

/// `--dev-tools` (THREAT-MODEL SR-90): `devTools` on, every other setting kept. An install without it
/// leaves `devTools` as it is, so the developer tools stay on across updates; turning them off is an
/// edit of config.json. Whether it turned them on: they were not already the JSON boolean `true`.
fn set_dev_tools(config: &mut Map<String, Value>, dev_tools: bool) -> bool {
    dev_tools && config.insert("devTools".to_owned(), Value::Bool(true)) != Some(Value::Bool(true))
}

/// The sign-in provider flags, in this order: `--sign-in-provider`, each `--remove-sign-in-provider`,
/// each `--add-sign-in-provider`, `--sign-in-save-to`. What they leave is checked as the service reads
/// it, so a config the service would refuse is never written.
fn set_sign_in_providers(config: &mut Map<String, Value>, args: &args::Args) -> Result<()> {
    if let Some(raw) = &args.sign_in_provider {
        set_sign_in_provider(config, raw)?;
    }
    for name in &args.remove_sign_in_providers {
        let list = provider_list(config);
        let before = list.len();
        list.retain(|e| e["name"] != name.as_str());
        if list.len() == before {
            bail!("--remove-sign-in-provider: no sign-in provider is named {name:?}.");
        }
        if config.get(source::SAVE_TO).and_then(Value::as_str) == Some(name) {
            config.remove(source::SAVE_TO);
        }
    }
    for raw in &args.add_sign_in_providers {
        let entry: Value = serde_json::from_str(raw)
            .context("--add-sign-in-provider takes a JSON object (docs/VAULTS.md).")?;
        let name = source::entry(&entry).map_err(|why| anyhow!("--add-sign-in-provider: {why}."))?.name;
        let list = provider_list(config);
        match list.iter().position(|e| e["name"] == name.as_str()) {
            Some(i) => list[i] = entry,
            None => list.push(entry),
        }
    }
    match args.sign_in_save_to.as_deref() {
        None => {}
        Some("") => drop(config.remove(source::SAVE_TO)),
        Some(name) => drop(config.insert(source::SAVE_TO.to_owned(), Value::String(name.to_owned()))),
    }
    if config.get(source::LIST).and_then(Value::as_array).is_some_and(Vec::is_empty) {
        config.remove(source::LIST);
    }
    if config.contains_key(source::LIST) || config.contains_key(source::SAVE_TO) {
        let read = json!({
            source::LIST: config.get(source::LIST).cloned().unwrap_or(Value::Null),
            source::SAVE_TO: config.get(source::SAVE_TO).cloned().unwrap_or(Value::Null),
            source::LEGACY: config.get(source::LEGACY).cloned().unwrap_or(Value::Null),
        });
        source::entries(&read).map_err(|why| anyhow!("Sign-in providers: {why}."))?;
    }
    Ok(())
}

/// The config's `signInProviders` list, made from the legacy `signInProvider` (as the entry `default`,
/// its known keys only) the first time a flag edits the list. A list that is not an array is replaced.
fn provider_list(config: &mut Map<String, Value>) -> &mut Vec<Value> {
    if !matches!(config.get(source::LIST), Some(Value::Array(_))) {
        let mut list = Vec::new();
        if let Some(Value::Object(legacy)) = config.remove(source::LEGACY) {
            let mut entry: Map<String, Value> = legacy
                .into_iter()
                .filter(|(k, _)| ["source", "command", "bitwarden"].contains(&k.as_str()))
                .collect();
            if !entry.is_empty() {
                entry.insert("name".to_owned(), json!(source::DEFAULT_NAME));
                list.push(Value::Object(entry));
            }
        }
        config.insert(source::LIST.to_owned(), Value::Array(list));
    }
    match config.get_mut(source::LIST) {
        Some(Value::Array(list)) => list,
        _ => unreachable!("an array was just put there"),
    }
}

/// Install only: the runtime's config and the extension to copy.
fn prepare(args: &args::Args, exe: &Path, runtime: &Path, binary: &str) -> Result<Prepared> {
    let existing = load_object(&runtime.join(CONFIG))?;
    let recorded = existing
        .as_ref()
        .is_some_and(|config| config.get(extension_files::MARKER) == Some(&Value::Bool(true)));
    // Only a first install picks a bridge by itself. One with a config keeps what it has, an absent
    // `storeBridge` included (unpacked), so an update never moves anyone. The Store bridge serves one
    // profile and Google's build, so naming another profile or an own build asks for the unpacked one.
    let first_choice = existing.is_none().then_some(
        args.extension_dir.is_none() && args.add_profiles.is_empty() && args.all_profiles != Some(true),
    );
    let binding =
        |config: &Map<String, Value>| ["profileDirectory", "userDataDir"].map(|key| config.get(key).cloned());
    let old_binding = existing.as_ref().map(binding);
    let mut config = existing.clone().unwrap_or_default();
    let on_store = |config: &Map<String, Value>| config.get("storeBridge") == Some(&Value::Bool(true));
    let used_store = on_store(&config);
    if let Some(store) = args.store_bridge.or(first_choice) {
        config.insert("storeBridge".to_owned(), Value::Bool(store));
    }
    let store_bridge = on_store(&config);
    let bridge_switched = first_choice.is_none() && store_bridge != used_store;
    let path_text = |p: &PathBuf| Value::String(fsops::resolve(p).to_string_lossy().into_owned());
    if let Some(profile) = &args.profile {
        config.insert("profileDirectory".to_owned(), Value::String(profile.clone()));
    }
    if let Some(dir) = &args.user_data_dir {
        config.insert("userDataDir".to_owned(), path_text(dir));
    }
    if let Some(chrome) = &args.chrome {
        config.insert("chromeExecutable".to_owned(), path_text(chrome));
    }
    if text(&config, "chromeExecutable").is_none()
        && let Some(found) = discover::chrome()
    {
        config.insert("chromeExecutable".to_owned(), path_text(&found));
    }
    if text(&config, "userDataDir").is_none()
        && let Some(found) = discover::user_data_dir()
    {
        config.insert("userDataDir".to_owned(), path_text(&found));
    }
    let (user_data_dir, profile) = check_binding(&config)?;
    config.insert("profileDirectory".to_owned(), Value::String(profile));
    let binding_changed = old_binding.is_some_and(|old| old != binding(&config));
    let profile_restart = config.get(PROFILE_PENDING).and_then(|v| serde_json::from_value(v.clone()).ok());
    let profiles = other_profiles(args, &mut config, &user_data_dir)?;
    config.insert("installedSource".to_owned(), Value::String(binary.to_owned()));
    set_sign_in_providers(&mut config, args)?;
    let dev_tools_turned_on = set_dev_tools(&mut config, args.dev_tools);
    let binary = std::fs::read(exe).with_context(|| format!("Could not read {}", exe.display()))?;
    let extension = extension_source(args.extension_dir.as_deref(), exe)?;
    // SR-74: the installed binary reinstalling from the installed folder itself (no --extension-dir) copies
    // nothing and records what is there, so a swapped file there must not be recorded as installed, nor
    // one whose record was deleted after an install wrote it (the marker says so).
    if fsops::same_path(&extension, &fsops::resolve(&runtime.join("extension"))) {
        match extension_files::check(&extension) {
            Verdict::Unrecorded if recorded => bail!(
                "The record of the installed extension's files ({}) is missing. Install from the release's \
                 extension instead: pass --extension-dir <its extension folder>.",
                extension_files::record_path(&extension).display()
            ),
            Verdict::Unrecorded | Verdict::Intact => {}
            Verdict::Changed(files) => bail!(
                "The installed extension's files changed since install ({}). Install from the release's \
                 extension instead: pass --extension-dir <its extension folder>.",
                extension_files::listed(&files)
            ),
            Verdict::Refused(found) => bail!(
                "The installed extension's files are not the plain files install wrote ({}). Install from \
                 the release's extension instead: pass --extension-dir <its extension folder>.",
                extension_files::explained(&found)
            ),
            Verdict::Damaged => bail!(
                "The record of the installed extension's files ({}) cannot be read. Install from the \
                 release's extension instead: pass --extension-dir <its extension folder>.",
                extension_files::record_path(&extension).display()
            ),
            Verdict::Unverifiable(why) => bail!("The installed extension's files cannot be checked: {why}."),
        }
    }
    // SR-74: read and hashed from the source before the first write, so a file install cannot record (a
    // link, a name, a size) refuses the install with nothing changed. These bytes are what install writes.
    let files = extension_files::read(&extension)
        .with_context(|| format!("Could not record the extension's files in {}", extension.display()))?;
    refuse_profile_copy(&extension, &files)?;
    let config_bytes = pretty(&Value::Object(config.clone()))?;
    config.insert(extension_files::MARKER.to_owned(), Value::Bool(true));
    let recorded_config_bytes = pretty(&Value::Object(config))?;
    Ok(Prepared {
        bridge_id: crate::store::id(store_bridge),
        binary,
        previous_config: existing,
        config_bytes,
        recorded_config_bytes,
        user_data_dir,
        extension,
        files,
        other_profiles: profiles.allowed,
        removed_profiles: profiles.removed,
        bridge_switched,
        binding_changed,
        profile_restart,
        publication: None,
        profiles_changed: profiles.changed,
        dev_tools_turned_on,
        all_profiles: profiles.all,
        left_out: profiles.left_out,
    })
}

/// SR-76: a `profile.json` is what makes a copy another profile's, so the usual bridge never has one.
fn refuse_profile_copy(extension: &Path, files: &extension_files::Files) -> Result<()> {
    if files.contents.contains_key(PROFILE_FILE) {
        bail!(
            "{} has a {PROFILE_FILE}, so it is a profile's copy of the bridge, not the built bridge. Install \
             from the release's extension: pass --extension-dir <its extension folder>.",
            extension.display()
        );
    }
    Ok(())
}

/// Keeps the first of each entry.
fn unique(list: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    list.retain(|f| seen.insert(f.clone()));
}

/// The file in a profile's copy of the bridge that names its profile (`{"profile": "<folder>"}`); the
/// extension reads it and says so in its hello (SR-76).
const PROFILE_FILE: &str = "profile.json";

/// `config.json`'s `otherProfiles` after this install (SR-76): profile folders in `user_data_dir`, never
/// the usual one. The service reads only that list; this turns the owner's choice into it.
///
/// - `--all-profiles on` (the default, and an install with no `allProfiles` key): every profile folder
///   there is ([`discover::profiles`], valid names only, so no Guest or System profile), but the usual one
///   and `excludeProfiles`. `--remove-profile` leaves one out (adds it to `excludeProfiles`),
///   `--add-profile` takes it back off. A profile made since the last install joins at the next one.
///   Neither key is written: absent is on.
/// - `--all-profiles off` (`allProfiles: false`): the list as it stands, changed only by `--add-profile`
///   and `--remove-profile`.
///
/// An entry that is now the usual profile (`--profile` moved there) is dropped in both.
fn other_profiles(
    args: &args::Args,
    config: &mut Map<String, Value>,
    user_data_dir: &Path,
) -> Result<Profiles> {
    let usual = text(config, "profileDirectory").unwrap_or_default().to_owned();
    let before = config.get("otherProfiles").cloned();
    let mut list = folders(config, "otherProfiles");
    let mut exclude = folders(config, "excludeProfiles");
    let mut removed: Vec<String> = Vec::new();
    list.retain(|f| {
        let keep = *f != usual && paths::valid_profile_dir(f);
        if *f == usual && paths::valid_profile_dir(f) {
            removed.push(f.clone());
        }
        keep
    });
    unique(&mut list);
    exclude.retain(|f| *f != usual && paths::valid_profile_dir(f));
    let names = crate::bridge::profile_names(user_data_dir);
    let found = discover::profiles(user_data_dir);
    let mut candidates: Vec<&str> =
        found.iter().map(String::as_str).filter(|f| paths::valid_profile_dir(f)).collect();
    // The usual one too, so naming it says it is the usual one rather than unknown.
    if !candidates.contains(&usual.as_str()) {
        candidates.push(&usual);
    }
    let resolve = |flag: &str, arg: &str| -> Result<String> {
        let folder =
            crate::bridge::resolve_profile(&names, &candidates, arg).map_err(|e| anyhow!("{flag}: {e}"))?;
        if folder == usual {
            bail!("{flag}: {arg} is the usual Chrome profile ({usual}), which agents reach already.");
        }
        Ok(folder)
    };
    let all = args
        .all_profiles
        .unwrap_or_else(|| config.get("allProfiles").and_then(Value::as_bool) != Some(false));
    if all {
        for arg in &args.remove_profiles {
            let folder = resolve("--remove-profile", arg)?;
            if !exclude.contains(&folder) {
                exclude.push(folder);
            }
        }
        for arg in &args.add_profiles {
            let folder = resolve("--add-profile", arg)?;
            exclude.retain(|f| *f != folder);
        }
        unique(&mut exclude);
        exclude.sort();
        let now: Vec<String> = candidates
            .iter()
            .filter(|f| **f != usual && !exclude.iter().any(|x| x == **f))
            .map(|f| (*f).to_owned())
            .collect();
        removed.extend(list.iter().filter(|f| !now.contains(f)).cloned());
        list = now;
        config.remove("allProfiles");
    } else {
        for arg in &args.remove_profiles {
            let allowed: Vec<&str> = list.iter().map(String::as_str).collect();
            let folder = crate::bridge::resolve_profile(&names, &allowed, arg)
                .map_err(|e| anyhow!("--remove-profile: {e}"))?;
            list.retain(|f| *f != folder);
            removed.push(folder);
        }
        for arg in &args.add_profiles {
            let folder = resolve("--add-profile", arg)?;
            if !list.contains(&folder) {
                list.push(folder.clone());
            }
            removed.retain(|f| *f != folder);
        }
        exclude.clear();
        config.insert("allProfiles".to_owned(), json!(false));
    }
    unique(&mut removed);
    set_folders(config, "excludeProfiles", &exclude);
    set_folders(config, "otherProfiles", &list);
    let changed = config.get("otherProfiles") != before.as_ref();
    let other = |folder: String| {
        let name = names.iter().find(|(f, _)| *f == folder).map(|(_, n)| n.clone());
        Other { folder, name }
    };
    Ok(Profiles {
        allowed: list.into_iter().map(other).collect(),
        removed: removed.into_iter().map(other).collect(),
        left_out: exclude.into_iter().map(other).collect(),
        all,
        changed,
    })
}

/// The strings in `config[key]`'s array.
fn folders(config: &Map<String, Value>, key: &str) -> Vec<String> {
    config
        .get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

/// `config[key] = list`, or no key when the list is empty.
fn set_folders(config: &mut Map<String, Value>, key: &str, list: &[String]) {
    if list.is_empty() {
        config.remove(key);
    } else {
        config.insert(key.to_owned(), json!(list));
    }
}

fn text<'a>(config: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    config.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The browser binding's checks; returns the user-data dir and the profile's folder, spelled as on disk.
fn check_binding(config: &Map<String, Value>) -> Result<(PathBuf, String)> {
    let (Some(profile), Some(user_data_dir), Some(chrome)) =
        (text(config, "profileDirectory"), text(config, "userDataDir"), text(config, "chromeExecutable"))
    else {
        let mut message =
            "First install needs --profile, --user-data-dir and --chrome; later installs keep the values they find."
                .to_owned();
        if let Some(dir) = text(config, "userDataDir") {
            let found = discover::profiles(Path::new(dir));
            if !found.is_empty() {
                message = format!("{message} Profiles in {dir}: {}.", found.join(", "));
            }
        }
        bail!(message);
    };
    let own = "Chrome's Guest and System profiles take no extension: select another profile with --profile.";
    if paths::chromes_own_profile(profile) {
        bail!(own);
    }
    let user_data_dir = PathBuf::from(user_data_dir);
    let profile_dir = user_data_dir.join(profile);
    let inside = fsops::resolve(&profile_dir)
        .parent()
        .is_some_and(|parent| fsops::same_path(parent, &fsops::resolve(&user_data_dir)));
    if !paths::usual_profile_dir(profile) || !inside || !profile_dir.join("Preferences").is_file() {
        bail!("Select an existing profile directly inside the user-data directory.");
    }
    let Some(profile) = discover::on_disk(&user_data_dir, profile) else {
        bail!("Select an existing profile directly inside the user-data directory.");
    };
    // Windows opens `Guest Profile.` too.
    if paths::chromes_own_profile(&profile) {
        bail!(own);
    }
    if !Path::new(chrome).is_file() {
        bail!("Chrome executable does not exist.");
    }
    Ok((user_data_dir, profile))
}

/// The built extension: `--extension-dir`; else `extension/` beside the binary (a release), or beside its
/// `bin` (the installed copy, which then copies nothing); else, in a debug build only, the source tree's
/// `extension/dist`. It must be the bridge whose key gives [`EXTENSION_ID`], or Chrome would give it an ID
/// the host refuses.
fn extension_source(explicit: Option<&Path>, exe: &Path) -> Result<PathBuf> {
    let candidates: Vec<PathBuf> = if let Some(dir) = explicit {
        vec![dir.to_path_buf()]
    } else {
        let mut found = Vec::new();
        if let Some(dir) = exe.parent() {
            found.push(dir.join("extension"));
            if dir.file_name().is_some_and(|n| n == "bin")
                && let Some(up) = dir.parent()
            {
                found.push(up.join("extension"));
            }
        }
        // Debug builds only: `env!` bakes the checkout's absolute path into the binary, and
        // --remap-path-prefix does not reach it, so a release would fail scripts/release.sh's path gate.
        #[cfg(debug_assertions)]
        found
            .push(Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("extension").join("dist"));
        found
    };
    let Some(dir) = candidates.iter().find(|d| d.join("manifest.json").is_file()) else {
        let looked: Vec<String> = candidates.iter().map(|d| d.display().to_string()).collect();
        bail!(
            "The built extension was not found (looked in {}). Build it first (npm run build in extension/), \
             or pass --extension-dir.",
            looked.join(", ")
        );
    };
    let dir = fsops::resolve(dir);
    let id = extension_id(&dir.join("manifest.json"))?;
    if id != EXTENSION_ID {
        bail!(
            "{} is not the phantab bridge: its key gives extension ID {id}, not {EXTENSION_ID}.",
            dir.display()
        );
    }
    Ok(dir)
}

/// Chrome's ID for an unpacked extension with a manifest `key`: the SHA-256 of the decoded key, first 32
/// hex digits written with `a`-`p` for 0-f.
fn extension_id(manifest: &Path) -> Result<String> {
    let text = std::fs::read_to_string(manifest)
        .with_context(|| format!("Could not read {}", manifest.display()))?;
    let data: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .with_context(|| format!("Could not read {}", manifest.display()))?;
    let key = data["key"].as_str().with_context(|| format!("{} has no key", manifest.display()))?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(key)
        .with_context(|| format!("{} has a key that is not base64", manifest.display()))?;
    let digest = sha2::Sha256::digest(&der);
    Ok(digest.iter().take(16).flat_map(|b| [b >> 4, b & 0xf]).map(|n| char::from(b'a' + n)).collect())
}

fn host_manifest(binary: &str, id: &str) -> Result<String> {
    let manifest = json!({
        "name": paths::HOST_NAME,
        "description": "phantab bridge native host",
        "path": binary,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{id}/")],
    });
    Ok(serde_json::to_string_pretty(&manifest)? + "\n")
}

/// Registers phantab's native host, unless `registered` says it already is.
fn write_host(
    site: Option<&host::Site>,
    registered: Option<&str>,
    value: &str,
    manifest_path: &Path,
    manifest: &str,
) -> Result<()> {
    if cfg!(windows) {
        fsops::atomic(manifest_path, manifest.as_bytes(), None)?;
    }
    match site {
        Some(site) if registered != Some(value) => site.write(Some(value)),
        _ => Ok(()),
    }
}

/// Whether the service may still serve the bridge used before this install. An install that stopped halfway
/// wrote the config and not the host, or not what comes after it: the host then still names the other bridge.
fn switches_bridge(prepared: &Prepared, registered: Option<&str>) -> bool {
    prepared.bridge_switched || names_other_bridge(registered, prepared.bridge_id)
}

/// Whether the `registered` native host (on Windows the path of its manifest, on macOS the manifest itself)
/// admits phantab's other bridge than `id`.
fn names_other_bridge(registered: Option<&str>, id: &str) -> bool {
    let manifest = if cfg!(windows) {
        registered.and_then(|path| std::fs::read_to_string(path).ok())
    } else {
        registered.map(str::to_owned)
    };
    let other = [true, false].map(crate::store::id).into_iter().find(|other| *other != id);
    let origins = other.map(|other| json!([format!("chrome-extension://{other}/")]));
    manifest
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .is_some_and(|m| m.get("allowed_origins") == origins.as_ref())
}

/// Uninstall goes back to where install registered; an install must register where the record says.
fn host_site(args: &args::Args, saved: Option<&Value>, prepared: Option<&Prepared>) -> Result<host::Site> {
    let saved_location = saved.and_then(|s| s["location"].as_str());
    if args.uninstall
        && let Some(location) = saved_location
    {
        return host::Site::from_location(location);
    }
    let site = host::chosen(args.native_host_key.as_deref(), prepared.map(|p| p.user_data_dir.as_path()))?;
    if let Some(location) = saved_location
        && !host::Site::same(location, &site.location())
    {
        bail!(
            "This runtime registered its native host at {location}; uninstall first to register it at {}.",
            site.location()
        );
    }
    Ok(site)
}

/// One client config: the edit, its recovery record, and the checks before it.
fn plan(
    target: &Target,
    name: &str,
    uninstall: bool,
    record: &mut Map<String, Value>,
    command: &str,
    args: &[String],
) -> Result<Change> {
    let original = std::fs::read(&target.path).context("Could not read it")?;
    let (bom, body) = match original.strip_prefix(UTF8_BOM) {
        Some(rest) => (UTF8_BOM, rest),
        None => (&[][..], original.as_slice()),
    };
    let text = std::str::from_utf8(body).context("not UTF-8")?;
    let key = target.key();
    let saved = if uninstall {
        let saved = record.get(&key).filter(|v| v.is_object());
        Some(
            saved
                .ok_or_else(|| anyhow!("No registration recovery record: {}", target.path.display()))?
                .clone(),
        )
    } else {
        None
    };
    let changed = |previous: Option<Value>, installed: &Value| {
        if previous.unwrap_or(Value::Null) != *installed {
            bail!("Registration changed since install; preserving it: {}", target.path.display());
        }
        Ok(())
    };
    let updated = match target.kind {
        Kind::Codex => {
            let before = codex::parse(text)?;
            let previous = codex::entry(&before, name)?;
            let block = if let Some(saved) = &saved {
                changed(previous.as_ref().map(codex::to_json), &saved["installed"])?;
                saved["original"].as_str().unwrap_or_default().to_owned()
            } else {
                let old = codex::original(text, name);
                remember(
                    record,
                    &key,
                    Kind::Codex,
                    old.map_or(Value::Null, Value::String),
                    codex::desired(command, args),
                    name,
                )?;
                codex::block(name, command, args)
            };
            let updated = codex::edit(text, name, &block);
            let after = codex::parse(&updated).context("the edit would not be valid TOML")?;
            if codex::without_entry(before, name)? != codex::without_entry(after.clone(), name)? {
                bail!("Unrelated configuration would change.");
            }
            (codex::entry(&after, name)? != previous).then_some(updated)
        }
        Kind::Claude => {
            let before = claude::parse(text)?;
            let previous = claude::entry(&before, name)?;
            let replacement = if let Some(saved) = &saved {
                changed(previous.clone(), &saved["installed"])?;
                Some(saved["original"].clone()).filter(|v| !v.is_null())
            } else {
                let desired = claude::desired(command, args);
                remember(
                    record,
                    &key,
                    Kind::Claude,
                    previous.clone().unwrap_or(Value::Null),
                    desired.clone(),
                    name,
                )?;
                Some(desired)
            };
            let updated = claude::edit(text, &before, name, replacement.as_ref())?;
            let after = claude::parse(&updated)?;
            if claude::without_entry(before, name)? != claude::without_entry(after.clone(), name)? {
                bail!("Unrelated configuration would change.");
            }
            (claude::entry(&after, name)? != previous).then_some(updated)
        }
    };
    // The original bytes when the entry already holds what it should.
    let rendered = updated.map_or_else(|| original.clone(), |text| [bom, text.as_bytes()].concat());
    Ok(Change { path: target.path.clone(), original, rendered })
}

/// Records `desired` as the entry's `installed` value; the first install's
/// `original` is kept for good, so reinstalling never forgets what was there before phantab. `kind` is
/// which client the file is, so `phantab update` can name it with the right flag when it reinstalls.
fn remember(
    record: &mut Map<String, Value>,
    key: &str,
    kind: Kind,
    old: Value,
    desired: Value,
    name: &str,
) -> Result<()> {
    let entry = record
        .entry(key.to_owned())
        .or_insert_with(|| Value::Object(Map::from_iter([("original".to_owned(), old)])));
    let entry = entry.as_object_mut().context("its recovery record entry is damaged")?;
    entry.insert("installed".to_owned(), desired);
    entry.insert("serverName".to_owned(), Value::String(name.to_owned()));
    let kind = match kind {
        Kind::Codex => "codex",
        Kind::Claude => "claude",
    };
    entry.insert("kind".to_owned(), Value::String(kind.to_owned()));
    Ok(())
}

/// The runtime's own files, in order: config, then what the entries and Chrome start.
fn write_runtime(prepared: &Prepared, runtime: &Path, exe: &Path, binary: &Path) -> Result<()> {
    fsops::atomic(&runtime.join(CONFIG), &prepared.config_bytes, None)?;
    // SR-48: the binary's own folder is locked and checked like the runtime, as at service start. Before
    // the copy, so a new `bin` is created owner-only (R15) and the binary lands in a locked folder.
    if let Some(bin) = binary.parent() {
        fsops::lock_down(bin)?;
    }
    fsops::install_binary(exe, &prepared.binary, binary)?;
    let extension = runtime.join("extension");
    if !fsops::same_path(&prepared.extension, &fsops::resolve(&extension)) {
        // SR-74: only the files prepare read, from the bytes it hashed, so the installed folder holds
        // nothing the record does not name (Chrome serves any file there as an extension page). They are
        // staged, then swapped in whole by replace_tree, which copies the stage and nothing else. Both
        // write each file's bytes themselves (fsops::atomic), never with fs::copy or CopyFileEx, which
        // carry a file's named NTFS streams along: a source's Zone.Identifier, or a planted page, never
        // reaches the installed folder, where the check refuses any stream.
        let stage = runtime.join(STAGE);
        if let Err(e) = stage_files(&stage, &prepared.files) {
            let _ = remove_stage(&stage);
            return Err(e);
        }
        let replaced = fsops::replace_tree(&stage, &extension);
        let cleaned = remove_stage(&stage);
        replaced?;
        cleaned?;
    }
    record_and_verify(&extension, &prepared.files.sha256)?;
    // SR-76: each other profile's copy is the same files and its own profile.json, staged, swapped in and
    // recorded the same way (SR-74).
    for other in &prepared.other_profiles {
        let copy = paths::profile_extension_dir_in(runtime, &other.folder);
        let files = profile_copy(&prepared.files, &other.folder)?;
        let stage = copy.parent().unwrap_or(runtime).join(STAGE);
        if let Err(e) = stage_files(&stage, &files) {
            let _ = remove_stage(&stage);
            return Err(e);
        }
        let replaced = fsops::replace_tree(&stage, &copy);
        let cleaned = remove_stage(&stage);
        replaced?;
        cleaned?;
        record_and_verify(&copy, &files.sha256)?;
    }
    // A removed profile's copy goes with its record, so nothing of it is left to look installed.
    for other in &prepared.removed_profiles {
        let copy = paths::profile_extension_dir_in(runtime, &other.folder);
        remove_stage(copy.parent().unwrap_or(&copy))?;
    }
    // The marker last: a failed install leaves no marker without a record, which would refuse the bridge.
    fsops::atomic(&runtime.join(CONFIG), &prepared.recorded_config_bytes, Some(&prepared.config_bytes))
}

/// `files` with the [`PROFILE_FILE`] that makes them `folder`'s copy.
fn profile_copy(files: &extension_files::Files, folder: &str) -> Result<extension_files::Files> {
    let mut files = files.clone();
    let bytes = (serde_json::to_string(&json!({ "profile": folder }))? + "\n").into_bytes();
    files.sha256.insert(PROFILE_FILE.to_owned(), crate::util::hex(&sha2::Sha256::digest(&bytes)));
    files.contents.insert(PROFILE_FILE.to_owned(), bytes);
    Ok(files)
}

/// The folder install stages the extension's files in before it swaps them in (`<runtime>/<STAGE>`).
const STAGE: &str = "extension.phantab-stage";

/// Writes `files` into a fresh `stage`, each `/`-separated path as folders. A stage a failed install left
/// is removed first, never written into.
fn stage_files(stage: &Path, files: &extension_files::Files) -> Result<()> {
    remove_stage(stage)?;
    std::fs::create_dir_all(stage).with_context(|| format!("Could not create {}", stage.display()))?;
    for (rel, bytes) in &files.contents {
        let path = rel.split('/').fold(stage.to_path_buf(), |path, part| path.join(part));
        fsops::atomic(&path, bytes, None)?;
    }
    Ok(())
}

/// Removes a stage without following a link at its path (a Windows junction or folder link goes with
/// `remove_dir`, a file link with `remove_file`).
fn remove_stage(stage: &Path) -> Result<()> {
    let removed = match std::fs::symlink_metadata(stage) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::remove_file(stage).or_else(|_| std::fs::remove_dir(stage))
        }
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(stage),
        Ok(_) => std::fs::remove_file(stage),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    };
    removed.with_context(|| format!("Could not remove {}", stage.display()))
}

/// SR-74: writes the record of the hashes prepare took before any write, for the profile check and
/// doctor, then checks the installed folder against it. A source that changed while install read it, or
/// a folder that gained a file, is not left looking installed: the record names what should be there, so
/// the bridge refuses until a reinstall.
fn record_and_verify(extension: &Path, sha256: &std::collections::BTreeMap<String, String>) -> Result<()> {
    let record = extension_files::record_path(extension);
    fsops::atomic(&record, &extension_files::render(sha256), None)?;
    match extension_files::check(extension) {
        Verdict::Intact => Ok(()),
        Verdict::Changed(files) => bail!(
            "The extension's files changed while install copied them ({}). Run phantab install again.",
            extension_files::listed(&files)
        ),
        Verdict::Refused(found) => bail!(
            "The extension's files are not the plain files install wrote ({}): something links, syncs, \
             mounts over or virtualizes the runtime folder. Run phantab install again once nothing does.",
            extension_files::explained(&found)
        ),
        Verdict::Unrecorded | Verdict::Damaged => {
            bail!("The record of the extension's files ({}) did not read back.", record.display())
        }
        // Review r8 R8-1: a runtime folder on a FUSE, FSKit or network file system is refused here, so
        // an install there never looks done.
        Verdict::Unverifiable(why) => bail!("The extension's files cannot be checked: {why}."),
    }
}

/// A JSON object file, `None` when it does not exist.
fn load_object(path: &Path) -> Result<Option<Map<String, Value>>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("Could not read {}", path.display())),
    };
    match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(Value::Object(map)) => Ok(Some(map)),
        Ok(_) => bail!("{} is not a JSON object", path.display()),
        Err(e) => Err(e).with_context(|| format!("Could not read {}", path.display())),
    }
}

fn damaged(path: &Path) -> String {
    format!("{} is damaged", path.display())
}

fn pretty(value: &Value) -> Result<Vec<u8>> {
    Ok((serde_json::to_string_pretty(value)? + "\n").into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_change_cannot_be_undone_by_an_overlapping_install() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().join("runtime");
        let browser = dir.path().join("browser");
        let extension = dir.path().join("extension");
        for folder in [&runtime, &extension, &browser.join("Default"), &browser.join("Profile 1")] {
            std::fs::create_dir_all(folder).unwrap();
        }
        for profile in ["Default", "Profile 1"] {
            std::fs::write(browser.join(profile).join("Preferences"), "{}").unwrap();
        }
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/manifest.json");
        std::fs::copy(manifest, extension.join("manifest.json")).unwrap();
        let exe = dir.path().join("phantab");
        std::fs::write(&exe, b"fixture").unwrap();
        let original = json!({
            "profileDirectory": "Default", "userDataDir": browser, "chromeExecutable": exe,
            "storeBridge": true
        });
        std::fs::write(runtime.join(CONFIG), original.to_string()).unwrap();
        let plan = |profile: &str, bridge: &str| {
            let words = [
                "--profile",
                profile,
                "--bridge-source",
                bridge,
                "--extension-dir",
                extension.to_str().unwrap(),
            ]
            .map(str::to_owned);
            prepare(&args::parse(&words).unwrap(), &exe, &runtime, "phantab").unwrap()
        };
        let mut earlier = plan("Default", "store");
        let mut change = plan("Profile 1", "unpacked");
        track_profile_restart(&mut change, &runtime).unwrap();
        write_runtime(&change, &runtime, &exe, &runtime.join("bin/phantab")).unwrap();
        let other = phantab_window::secure_dir::open_lock_file(&runtime.join("profile.lock")).unwrap();
        assert!(
            matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            "both config writes must finish before handing off the profile lock"
        );
        drop(change);
        let error = track_profile_restart(&mut earlier, &runtime).unwrap_err();
        assert!(error.to_string().contains("Configuration changed concurrently"));
        assert_eq!(load_object(&runtime.join(CONFIG)).unwrap().unwrap()["profileDirectory"], "Profile 1");
    }

    #[test]
    fn a_profile_change_does_not_impersonate_a_running_service() {
        let dir = tempfile::tempdir().unwrap();
        let (publication, owner) = profile_owner(dir.path()).unwrap();
        assert!(owner.is_none());
        let lock = phantab_window::secure_dir::open_lock_file(&dir.path().join("service.lock")).unwrap();
        lock.try_lock().expect("a starting service must not mistake install for another service");
        let start = phantab_window::secure_dir::open_lock_file(&dir.path().join("profile.lock")).unwrap();
        assert!(matches!(start.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(publication);
        start.try_lock().expect("a start can read the new config after publication");
    }

    #[test]
    fn a_profile_change_explains_why_the_service_stayed() {
        let kept =
            StaleService::Kept { was: Some(VERSION.to_owned()), why: "2 agent pages are open".to_owned() };
        assert_eq!(
            profile_change_line(&kept),
            "The Chrome profile changed, but the browser service still uses the old one (2 agent pages are \
             open): run phantab shutdown once its pages are drained; never close Chrome."
        );
    }

    /// Each line about a service of another build is one sentence, without a gap.
    #[test]
    fn a_stale_service_is_named_in_one_sentence() {
        let stopped = StaleService::Stopped { was: Some("0.5.0".to_owned()) };
        assert_eq!(
            stale_line(&stopped, "0.6.2", false),
            "The browser service ran 0.5.0; it was stopped, so its next start runs 0.6.2."
        );
        let kept = StaleService::Kept { was: None, why: "2 agent pages are open".to_owned() };
        assert_eq!(
            stale_line(&kept, "0.6.2", false),
            "The browser service still runs an older build (2 agent pages are open): run phantab shutdown \
             once its pages are drained, so it starts as 0.6.2; never close Chrome."
        );
        assert!(
            stale_line(&stopped, "0.6.2", true).starts_with("The bridge changed; the browser service was")
        );
        assert!(stale_line(&kept, "0.6.2", true).contains("run phantab shutdown once its pages are drained"));
    }

    /// Only an install that changes the bridge of an installation already there stops its service.
    #[test]
    fn only_a_changed_bridge_counts_as_a_switch() {
        let dir = tempfile::tempdir().unwrap();
        let (runtime, browser) = (dir.path().join("state"), dir.path().join("browser"));
        let extension = dir.path().join("extension");
        for folder in [&runtime, &browser.join("Default"), &extension] {
            std::fs::create_dir_all(folder).unwrap();
        }
        std::fs::write(browser.join("Default").join("Preferences"), "{}").unwrap();
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/manifest.json");
        std::fs::copy(manifest, extension.join("manifest.json")).unwrap();
        let exe = dir.path().join("phantab");
        std::fs::write(&exe, b"fixture").unwrap();
        let switched = |config: Option<Value>, source: Option<&str>| {
            let _ = std::fs::remove_file(runtime.join(CONFIG));
            if let Some(config) = config {
                std::fs::write(runtime.join(CONFIG), config.to_string()).unwrap();
            }
            let text = |p: &Path| p.display().to_string();
            let mut words = vec!["--profile".to_owned(), "Default".to_owned()];
            words.extend(["--user-data-dir".to_owned(), text(&browser), "--chrome".to_owned(), text(&exe)]);
            words.extend(["--extension-dir".to_owned(), text(&extension)]);
            words.extend(source.into_iter().flat_map(|s| ["--bridge-source".to_owned(), s.to_owned()]));
            prepare(&args::parse(&words).unwrap(), &exe, &runtime, "phantab").unwrap().bridge_switched
        };
        let has = |store: bool| Some(json!({ "storeBridge": store }));
        assert!(!switched(None, Some("store")), "a first install has nothing to switch from");
        assert!(!switched(Some(json!({})), None) && !switched(Some(json!({})), Some("unpacked")));
        assert!(switched(Some(json!({})), Some("store")), "no key is the unpacked bridge");
        assert!(switched(has(true), Some("unpacked")) && switched(has(false), Some("store")));
        assert!(!switched(has(true), None) && !switched(has(true), Some("store")));
    }

    /// A switch that stopped before the host was written is still a switch when the install is run again.
    #[test]
    fn a_host_that_names_the_other_bridge_counts_as_a_switch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("native-host.json");
        let registered = |id: &str| {
            let manifest = host_manifest("phantab", id).unwrap();
            std::fs::write(&path, &manifest).unwrap();
            if cfg!(windows) { path.display().to_string() } else { manifest }
        };
        let (store, unpacked) = (crate::store::id(true), crate::store::id(false));
        assert!(names_other_bridge(Some(&registered(unpacked)), store));
        assert!(names_other_bridge(Some(&registered(store)), unpacked));
        assert!(!names_other_bridge(Some(&registered(store)), store));
        assert!(!names_other_bridge(Some(&registered("another-extension")), store));
        assert!(!names_other_bridge(Some("gone"), store) && !names_other_bridge(None, store));
    }

    #[test]
    fn extension_id_matches_the_checked_in_manifest() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/manifest.json");
        assert_eq!(extension_id(&manifest).unwrap(), EXTENSION_ID);
        assert_eq!(EXTENSION_ID.len(), 32);
    }

    /// SR-74 (review r2 R2-6), L1: the check after the copy refuses a folder that is not what prepare
    /// read, a changed file or an added one, and passes the one it read.
    #[test]
    fn the_check_after_the_copy_refuses_a_folder_that_is_not_what_prepare_read() {
        let dir = tempfile::tempdir().unwrap();
        let ext = dir.path().join("extension");
        std::fs::create_dir(&ext).unwrap();
        std::fs::write(ext.join("manifest.json"), b"{}").unwrap();
        std::fs::write(ext.join("background.js"), b"code").unwrap();
        let read = extension_files::read(&ext).unwrap();
        record_and_verify(&ext, &read.sha256).unwrap();
        std::fs::write(ext.join("background.js"), b"code, changed while copied").unwrap();
        let error = record_and_verify(&ext, &read.sha256).unwrap_err().to_string();
        assert!(error.contains(r#"changed while install copied them ("background.js")"#), "{error}");
        std::fs::write(ext.join("background.js"), b"code").unwrap();
        std::fs::write(ext.join("x.html"), b"page").unwrap();
        let error = record_and_verify(&ext, &read.sha256).unwrap_err().to_string();
        assert!(error.contains(r#"("x.html")"#), "{error}");
        std::fs::remove_file(ext.join("x.html")).unwrap();
        // Review r4 R4-6, r5 R5-7: a planted name is shown escaped, a newline, a tag character, U+2028 and
        // U+180E alike (Windows takes a newline in a stream name only).
        let planted = if cfg!(windows) {
            "background.js:x\n\u{e0049}\u{2028}\u{180e}ok.html"
        } else {
            "x\n\u{e0049}\u{2028}\u{180e}ok.html"
        };
        std::fs::write(ext.join(planted), b"page").unwrap();
        let error = record_and_verify(&ext, &read.sha256).unwrap_err().to_string();
        let shown = format!("(\"{}\")", planted.replace('\n', "\\n"))
            .replace("\u{e0049}\u{2028}\u{180e}", r"\u{e0049}\u{2028}\u{180e}");
        assert!(
            error.contains(&shown) && !error.contains(['\n', '\u{e0049}', '\u{2028}', '\u{180e}']),
            "{error}"
        );
    }

    /// SR-74 (review r2 R2-1), L1: the stage holds exactly the files prepare read, and a stage a failed
    /// install left, even a file at its path, is replaced rather than written into.
    #[test]
    fn the_stage_holds_only_what_prepare_read() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("icons")).unwrap();
        std::fs::write(src.join("manifest.json"), b"{}").unwrap();
        std::fs::write(src.join("icons").join("a.png"), b"png").unwrap();
        std::fs::write(src.join("Thumbs.db"), b"os").unwrap();
        let read = extension_files::read(&src).unwrap();
        let stage = dir.path().join(STAGE);
        std::fs::write(&stage, b"left over").unwrap();
        stage_files(&stage, &read).unwrap();
        assert_eq!(extension_files::read(&stage).unwrap(), read);
        assert!(!stage.join("Thumbs.db").exists());
        std::fs::write(stage.join("x.html"), b"left over").unwrap();
        stage_files(&stage, &read).unwrap();
        assert!(!stage.join("x.html").exists());
        remove_stage(&stage).unwrap();
        assert!(!stage.exists());
        remove_stage(&stage).unwrap();
    }

    /// SR-74 (review r2 R2-1b, r3 R3-7), L1: an install that fails before its record is written and
    /// checked leaves `config.json` without the marker, so the bridge never demands a record that is not
    /// there; the same install, unblocked, sets it last.
    #[test]
    fn a_failed_install_leaves_no_marker() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("manifest.json"), b"{}").unwrap();
        let runtime = dir.path().join("runtime");
        std::fs::create_dir(&runtime).unwrap();
        let exe = dir.path().join("phantab-built");
        // The file on disk changes after prepare read it: the install must use the bytes prepare read.
        std::fs::write(&exe, b"swapped after prepare").unwrap();
        let config = Map::from_iter([("browser".to_owned(), json!("chrome"))]);
        let mut recorded = config.clone();
        recorded.insert(extension_files::MARKER.to_owned(), Value::Bool(true));
        let prepared = Prepared {
            bridge_id: EXTENSION_ID,
            binary: b"read by prepare".to_vec(),
            previous_config: None,
            config_bytes: pretty(&Value::Object(config)).unwrap(),
            recorded_config_bytes: pretty(&Value::Object(recorded)).unwrap(),
            user_data_dir: dir.path().join("user-data"),
            extension: src.clone(),
            files: extension_files::read(&src).unwrap(),
            other_profiles: Vec::new(),
            removed_profiles: Vec::new(),
            bridge_switched: false,
            binding_changed: false,
            profile_restart: None,
            publication: None,
            profiles_changed: false,
            dev_tools_turned_on: false,
            all_profiles: true,
            left_out: Vec::new(),
        };
        let binary = runtime.join("bin").join("phantab");
        // A folder where fsops::atomic writes the record's temp file (its `.phantab.tmp`), so the
        // record write fails after the config, the binary and the extension are written.
        let blocker = runtime.join(format!("{}.phantab.tmp", extension_files::RECORD));
        std::fs::create_dir(&blocker).unwrap();
        assert!(write_runtime(&prepared, &runtime, &exe, &binary).is_err());
        let written: Value = serde_json::from_slice(&std::fs::read(runtime.join(CONFIG)).unwrap()).unwrap();
        assert_eq!(written["browser"], "chrome", "the config was written");
        assert!(runtime.join("extension").join("manifest.json").exists(), "so was the extension");
        assert_eq!(std::fs::read(&binary).unwrap(), b"read by prepare", "SR-53: the bytes prepare read");
        assert_eq!(written.get(extension_files::MARKER), None, "but not the marker");
        std::fs::remove_dir(&blocker).unwrap();
        write_runtime(&prepared, &runtime, &exe, &binary).unwrap();
        let written: Value = serde_json::from_slice(&std::fs::read(runtime.join(CONFIG)).unwrap()).unwrap();
        assert_eq!(written[extension_files::MARKER], true);
        assert_eq!(extension_files::check(&runtime.join("extension")), Verdict::Intact);
    }

    #[test]
    fn mcp_args_name_only_a_non_default_server() {
        assert_eq!(mcp_args("phantab"), ["mcp"]);
        assert_eq!(mcp_args("my-browser"), ["mcp", "--server-name", "my-browser"]);
    }

    #[test]
    fn host_manifest_admits_only_the_bridge() {
        let store: Value =
            serde_json::from_str(&host_manifest("test", crate::store::id(true)).unwrap()).unwrap();
        assert_eq!(
            store["allowed_origins"],
            json!([format!("chrome-extension://{}/", crate::store::id(true))])
        );
        let manifest: Value =
            serde_json::from_str(&host_manifest(r"C:\rt\bin\phantab.exe", EXTENSION_ID).unwrap()).unwrap();
        assert_eq!(manifest["name"], "dev.phantab.bridge");
        assert_eq!(manifest["path"], r"C:\rt\bin\phantab.exe");
        assert_eq!(manifest["type"], "stdio");
        assert_eq!(manifest["allowed_origins"], json!([format!("chrome-extension://{EXTENSION_ID}/")]));
    }
}
