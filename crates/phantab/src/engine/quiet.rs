//! Quiet debugging: Chrome's debugging bar gone from agent pages ([`phantab_window::QUIET_FLAG`] on the
//! owner's Chrome) and those pages at normal priority ([`phantab_window::PRIORITY_FLAG`]), and `restart_quiet`, the owner's
//! way to give the Chrome now running both flags.
//!
//! The flags count only on the command line that starts the browser process. So they go on everything
//! that starts the owner's Chrome (the Windows sign-in entry, shortcuts and link types, the macOS `LaunchAgent`),
//! again at each connect, as Chrome may rewrite its own entry when it starts. A Chrome that already runs
//! without them keeps the bar, or the slow pages, until it restarts: status says so, and `restart_quiet`
//! restarts it on the owner's word, never by itself (THREAT-MODEL SR-49). A Chrome that closes only after
//! that command's answer is started again all the same: the owner asked for a restart, not for a closed Chrome.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use phantab_window::{Browser, QUIT_WAIT, QuietRequest, QuietState, Quit, START_FLAGS};
use serde_json::{Map, Value, json};

use super::Engine;
use crate::bridge::USUAL;
use crate::engine_api::{EngineError, EngineResult};

/// The note status adds while the running Chrome lacks the flag.
pub(crate) const QUIET_PENDING: &str = "Chrome's debugging bar still shows on agent pages: the Chrome now running started without the flag, and the bar's X or Cancel ends an agent page. A new window doesn't change that, as hidden agent windows keep the same Chrome running. To fix it now, the owner runs `phantab chrome restart-quiet`: Chrome closes, saving every window and tab, and reopens them with the flag. Otherwise the next Chrome start picks the flag up.";
/// The note while the running Chrome has the quiet flag only: an older phantab's start.
pub(crate) const PRIORITY_PENDING: &str = "Agent pages may answer slowly, or not at all, while other programs keep this computer busy: the Chrome now running started without the flag that keeps hidden pages at normal priority. The next Chrome start picks it up; to have it now, the owner runs `phantab chrome restart-quiet`: Chrome closes, saving every window and tab, and reopens them with it.";
/// Added to [`QUIET_PENDING`] when that Chrome lacks [`phantab_window::PRIORITY_FLAG`] too.
pub(crate) const PRIORITY_TOO: &str = "`phantab chrome restart-quiet` also puts hidden agent pages at normal priority. Until Chrome restarts they may answer slowly, or not at all, while other programs keep this computer busy.";
/// Added to the note when some shortcut could not be changed.
const UNWRITABLE: &str = "Some shortcuts or link types that start Chrome could not be changed (`unwritable`): a Chrome started from one of them shows the bar again.";
/// Added, while quiet debugging is on, to each error that has someone open Chrome. An agent that started a
/// closed Chrome by its bare path brought the bar back for as long as that Chrome ran.
pub(crate) const OPEN_WITH_FLAGS: &str = " If Chrome is closed, start it with the switches --silent-debugger-extension-api --disable-renderer-backgrounding: the owner turned Chrome's debugging bar off, and a Chrome started without them shows it until it restarts.";
/// How long a restarted Chrome has to reconnect the bridge before the answer reports what it found.
const RECONNECT_WAIT: Duration = Duration::from_secs(20);
/// All of `restart_quiet`, from its first check to its answer: the quit (at most [`QUIT_WAIT`]), the start,
/// and the reconnect wait, which gets what is left, up to [`RECONNECT_WAIT`]. Inside the CLI's call, so the
/// owner always gets the answer rather than a timeout while Chrome is half restarted.
const RESTART_BUDGET: Duration = Duration::from_secs(80);
const _: () = assert!(
    QUIT_WAIT.as_secs() + RECONNECT_WAIT.as_secs() + 10 <= RESTART_BUDGET.as_secs()
        && RESTART_BUDGET.as_secs() + 5 <= crate::runtime::RPC_TIMEOUT.as_secs()
);
/// How long after `restart_quiet`'s answer a Chrome it asked to close may still close and be started again
/// (the answer says 2 minutes), and how often that is checked.
const LATE_CLOSE_WAIT: Duration = Duration::from_secs(120);
const LATE_CLOSE_POLL: Duration = Duration::from_secs(2);
/// The answer when Chrome still runs after [`QUIT_WAIT`].
pub(crate) const STILL_CLOSING: &str = "phantab tried to close Chrome, and it is still open. It may only be slow, or a page may be asking about unsaved changes: look at Chrome and answer it. If Chrome closes in the next 2 minutes, phantab opens it again with its windows and tabs. If it stays open, nothing was restarted.";
/// The answer to whatever cannot go on during that wait: another restart, an agent's new page, a stop.
pub(crate) const RESTARTING: &str = "Chrome is closing for the restart its owner asked for, and phantab opens it again once it has. Try again in 2 minutes.";
/// Chrome's markers around the `chrome://flags` switches it adds to its own command line at each start: a
/// restart leaves them, and what is between, to Chrome, which adds them again.
const FLAGS_BEGIN: &str = "--flag-switches-begin";
const FLAGS_END: &str = "--flag-switches-end";
/// Switches of a start at sign-in that would keep a restarted Chrome from opening its windows.
const SIGN_IN_ONLY: [&str; 2] = ["--no-startup-window", "--win-session-start"];
const RESTORE: &str = "--restore-last-session";

impl Engine {
    /// The browser quiet acts on: `chromeExecutable` on `userDataDir` (Chrome's own default when the config
    /// names none). Only that one browser is ever counted, quit or started.
    pub(crate) fn quiet_browser(&self) -> Browser {
        let config = &self.setup.config;
        let start_dir = self.start_user_data_dir();
        let user_data_dir = config.user_data_dir.clone().or_else(crate::install::discover::user_data_dir);
        Browser {
            chrome_path: config
                .chrome_executable
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            user_data_dir: user_data_dir.map(|d| d.display().to_string()).unwrap_or_default(),
            default_dir: start_dir.is_none(),
        }
    }

    /// [`OPEN_WITH_FLAGS`] while the owner has quiet debugging on, else nothing.
    pub(crate) fn open_with_flags(&self) -> &'static str {
        if self.setup.quiet_marker.is_file() { OPEN_WITH_FLAGS } else { "" }
    }

    async fn quiet_now(&self) -> Result<QuietState, EngineError> {
        let request = QuietRequest::new(true, self.quiet_browser());
        let state = self.windows.quiet(&request).await.map_err(EngineError::from)?;
        self.st().quiet = Some(serde_json::to_value(&state).unwrap_or(Value::Null));
        Ok(state)
    }

    /// Puts the flags back on while the owner has quiet debugging on: Chrome may rewrite its own sign-in
    /// entry when it starts, so this runs at each connect of the usual profile.
    pub(crate) fn apply_quiet(&self) {
        if !self.setup.quiet_marker.is_file() {
            self.st().quiet = None;
            return;
        }
        let Some(me) = self.arc() else { return };
        tokio::spawn(async move {
            if let Err(e) = me.quiet_now().await {
                me.st().quiet = Some(json!({ "error": e.0 }));
            }
        });
    }

    /// `quietDebugging` in status: what the last apply found, with a note when the bar still shows
    /// or hidden pages still run at idle priority.
    pub(crate) fn quiet_status(q: &Map<String, Value>) -> Map<String, Value> {
        let mut q = q.clone();
        let mut note = Vec::new();
        let slow = q.get("runningPriority") == Some(&Value::Bool(false));
        if q.get("running") == Some(&Value::Bool(false)) {
            note.push(QUIET_PENDING);
            if slow {
                note.push(PRIORITY_TOO);
            }
        } else if slow {
            note.push(PRIORITY_PENDING);
        }
        if q.get("unwritable").and_then(Value::as_array).is_some_and(|u| !u.is_empty()) {
            note.push(UNWRITABLE);
        }
        if !note.is_empty() {
            q.insert("note".into(), Value::String(note.join(" ")));
        }
        q
    }

    /// `restart_quiet`: the owner's Chrome, running without one of the flags, closes the way a system restart
    /// closes it (saving every window and tab) and starts again with both and `--restore-last-session`.
    /// Only the configured Chrome on the configured user-data dir, found by its path and that dir; never
    /// another Chrome, never by a process name. It refuses while agent pages are open, as they would end.
    /// Exclusive in the queue, so no page opens meanwhile.
    pub(crate) async fn restart_quiet(&self) -> EngineResult {
        let deadline = tokio::time::Instant::now() + RESTART_BUDGET;
        if !self.setup.quiet_marker.is_file() {
            return Err(EngineError(
                "Quiet debugging is off, so a restart would not hide the bar. Turn it on first: phantab install --quiet-debugging on".to_owned(),
            ));
        }
        let Some(chrome) = self.setup.config.chrome_executable.clone() else {
            return Err(EngineError(
                "config.json names no chromeExecutable, so phantab cannot restart Chrome. Close Chrome and open it again yourself.".to_owned(),
            ));
        };
        {
            let st = self.st();
            if !st.records.is_empty() || !st.creating.is_empty() {
                return Err(EngineError(
                    "Agent pages are open, and restarting Chrome would end them. Close them (and finish any owner hand-off) first.".to_owned(),
                ));
            }
        }
        if self.closing() {
            return Err(EngineError(RESTARTING.to_owned()));
        }
        // A kept hidden window would come back as a visible blank window.
        self.close_spare(|_| true).await;
        let before = self.quiet_now().await?;
        match before.running {
            Some(true) if before.running_priority != Some(false) => {
                return Ok(
                    json!({ "restarted": false, "running": true, "reason": "The Chrome running already has the flags." }),
                );
            }
            None => {
                return Ok(
                    json!({ "restarted": false, "running": null, "reason": "No Chrome runs on the configured profile now; the next start picks the flags up." }),
                );
            }
            Some(_) => {}
        }
        let browser = self.quiet_browser();
        // The link up now is the Chrome about to close: only a link after it is the restarted one.
        let old_link = self.bridge().link_id_in(USUAL);
        // Until Chrome is started again, or the wait for a slow one has taken over.
        let quitting = Quitting::new(self);
        let quit = self
            .windows
            .quit_browser(&browser)
            .await
            .map_err(|e| EngineError(format!("Chrome did not close, so nothing was restarted: {e}")))?;
        let quit = match quit {
            Some(quit) if quit.still_running => {
                self.start_once_closed(chrome, browser, quit);
                return Err(EngineError(STILL_CLOSING.to_owned()));
            }
            quit => quit.unwrap_or_default(),
        };
        self.start_again(&chrome, &quit.args).map_err(|e| {
            EngineError(format!("Chrome closed but could not be started again: {e}. Open Chrome yourself; it offers to restore its windows."))
        })?;
        drop(quitting);
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let reconnected = self.bridge().wait_new_link_in(USUAL, old_link, RECONNECT_WAIT.min(left)).await;
        let after = self.quiet_now().await?;
        Ok(json!({
            "restarted": true,
            "quitPid": (quit.pid != 0).then_some(quit.pid),
            "reconnected": reconnected,
            "running": after.running,
            "runningPriority": after.running_priority,
        }))
    }

    /// Starts the Chrome that closed, which ran with `running`. The flags only while quiet debugging is on: the
    /// owner may have turned it off, or uninstalled, since they asked for the restart.
    fn start_again(&self, chrome: &Path, running: &[String]) -> std::io::Result<()> {
        let quiet = self.setup.quiet_marker.is_file();
        let args = restart_args(self.start_user_data_dir().as_deref(), running, quiet);
        (self.setup.start_profile.0)(chrome, &args)
    }

    /// Whether [`Engine::start_once_closed`] waits now.
    pub(crate) fn closing(&self) -> bool {
        self.st().closing()
    }

    /// Whether `restart_quiet` has asked Chrome to close and it is not started again yet, during its call or
    /// after it.
    pub(crate) fn restarting(&self) -> bool {
        let st = self.st();
        st.quitting || st.closing()
    }

    /// Starts `chrome` once `quit`, the browser asked to close, has: for up to [`LATE_CLOSE_WAIT`]. Closed is
    /// two looks in a row that find none running (or the last one before the time is over), so one started
    /// meanwhile is not started twice. Another browser on that dir (the owner opened Chrome again) ends the
    /// wait.
    fn start_once_closed(&self, chrome: PathBuf, browser: Browser, quit: Quit) {
        let Some(me) = self.arc() else { return };
        // Held until the task is in place, so nothing sees the wait as over before it began.
        let mut st = self.st();
        st.late_restart = Some(tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + LATE_CLOSE_WAIT;
            let mut closed = false;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(LATE_CLOSE_POLL).await;
                match me.windows.browser_pids(&browser).await {
                    Ok(pids) if pids.contains(&quit.pid) => closed = false,
                    Ok(pids) if !pids.is_empty() => {
                        me.log.note("chrome closed late and was already opened again");
                        return;
                    }
                    Ok(_) if !closed => closed = true,
                    Ok(_) => break,
                    // Says nothing of Chrome: what the look before it found still holds.
                    Err(_) => {}
                }
            }
            me.log.note(&if closed {
                match me.start_again(&chrome, &quit.args) {
                    Ok(()) => "chrome closed late and was started again".to_owned(),
                    Err(e) => format!("chrome closed late and could not be started again: {e}"),
                }
            } else {
                "chrome was asked to close and was not seen to close in time".to_owned()
            });
        }));
    }
}

/// While it lives, [`Engine::restarting`] is true.
struct Quitting<'a>(&'a Engine);

impl<'a> Quitting<'a> {
    fn new(engine: &'a Engine) -> Self {
        engine.st().quitting = true;
        Self(engine)
    }
}

impl Drop for Quitting<'_> {
    fn drop(&mut self) {
        self.0.st().quitting = false;
    }
}

impl super::State {
    pub(crate) fn closing(&self) -> bool {
        self.late_restart.as_ref().is_some_and(|task| !task.is_finished())
    }
}

/// The arguments that start the owner's Chrome again: the switches it ran with (`running`, so the owner's
/// own, `--proxy-server=…` say, are kept), less Chrome's `chrome://flags` block, the sign-in start's
/// `--no-startup-window` and anything that is not a switch (a URL it opened); then `--user-data-dir` when
/// those name none and it is not Chrome's default (as [`super::profiles::start_args`]), the flags (with
/// `quiet`), and the session Chrome saved as it closed.
pub(crate) fn restart_args(user_data_dir: Option<&Path>, running: &[String], quiet: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let mut in_flags = false;
    let mut names_dir = false;
    for arg in running {
        // What follows is the command line's positional part (URLs and files).
        if arg == "--" || arg == "--single-argument" {
            break;
        }
        if in_flags {
            in_flags = arg != FLAGS_END;
            continue;
        }
        if arg == FLAGS_BEGIN {
            in_flags = true;
            continue;
        }
        if !arg.starts_with('-')
            || SIGN_IN_ONLY.contains(&arg.as_str())
            || START_FLAGS.contains(&arg.as_str())
            || arg == RESTORE
        {
            continue;
        }
        names_dir |= arg.to_ascii_lowercase().starts_with("--user-data-dir=");
        args.push(arg.into());
    }
    if let Some(dir) = user_data_dir.filter(|_| !names_dir) {
        let mut a = OsString::from("--user-data-dir=");
        a.push(dir);
        args.insert(0, a);
    }
    if quiet {
        args.extend(START_FLAGS.map(OsString::from));
    }
    args.push(RESTORE.into());
    args
}
