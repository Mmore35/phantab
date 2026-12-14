//! A bridge whose code Chrome has not reloaded (`staleBridge`) is reloaded by phantab, so an update is in
//! use without the owner. Chrome can keep running an old worker under new files, across its own restarts
//! too (Chrome 158 ran the worker of 0.6.2 under the files of 0.6.8, and passkeys were refused), and only a
//! reload makes it read them. The engine opens the bridge's own `reload.html` in a hidden window: a page of
//! the files on disk, so any bridge version can be sent to it with the `createWindow` op every bridge has,
//! and its script calls `chrome.runtime.reload()`. Only when:
//! - Developer mode is on at `chrome://extensions` in that profile ([`bridge::developer_mode`]): with it
//!   off, Chrome 158 turns an unpacked extension off when it reloads, and only the owner turns it back on;
//! - the bridge's files are this version's and hold the page, so the reload brings this version in;
//! - nothing in the profile would be lost: no agent page, none being opened or attached, no kept window,
//!   no handover;
//! - the link has been up a moment ([`SETTLE`]) and the last reload did not just fail.
//!
//! The last look that the profile holds nothing and the reservation are one step under the state lock: from
//! then until the bridge connects again ([`Reload::Reloading`]), `open` and `attach` in that profile wait
//! ([`Engine::use_profile`]), a call's browser check waits ([`Engine::wait_reload`]) and a handover is
//! refused. Other profiles are not held. The reservation ends on a link from a new worker: current code is
//! the reload done; old code is [`Failure::StillOld`]. A link from the same worker is the old one coming
//! back before the reload ran, and is waited past. With no new worker by its deadline the reload ends as
//! [`Failure::TimedOut`], or [`Failure::NotReloaded`] when the old worker is still there, and a window
//! Chrome did not open is [`Failure::Launch`]. Each is kept across the link's drop and said in status
//! (`bridgeUpdate`), which `phantab update --health` reads.
//!
//! The page closes its own window after asking for the reload. When the reload runs first, Chrome 158
//! does not close the page's tab but shows the New Tab page in it, and shows its window (lane 4's
//! `an_old_bridge_worker_is_reloaded_to_this_version_with_no_click`). So the engine keeps the window
//! hidden from its making to the reload's end, then closes it through the new bridge if it is still there
//! ([`ReloadWindow`]).

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::{Engine, State, log_profile};
use crate::bridge::{self, DevMode, EXTENSION_ID, Profile, USUAL};
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{iso_now, uuid_v4};
use phantab_window::{HideStrategy, NativeHandle, TOKEN_PREFIX, WindowSpec};

/// The page in the bridge's files that reloads it (extension/reload.html).
pub(crate) const PAGE: &str = "reload.html";
/// How long a stale link is left first.
pub(crate) const SETTLE: Duration = Duration::from_secs(20);
/// How often stale bridges are looked at.
pub(crate) const TICK: Duration = Duration::from_secs(15);
/// How long a reload has for the bridge to connect again: the page waits a second, and Chrome starts the
/// new worker, which connects at once.
pub(crate) const RECONNECT: Duration = Duration::from_secs(60);
/// How long after the service starts a profile with no bridge is said as `connecting`, not `closed`: a
/// bridge reconnects within seconds of a start or a handover, so a health check just after one does not
/// take a profile whose bridge is on its way back for a closed Chrome.
pub(crate) const CONNECTING: Duration = Duration::from_secs(30);
/// The least time before a reload whose window Chrome did not open, or that ran no reload, is tried again.
const LAUNCH_RETRY: Duration = Duration::from_secs(60);
/// The least time before a reload that Chrome did not take, or after which the bridge did not come back,
/// is tried again.
const RETRY: Duration = Duration::from_secs(3600);

/// How a reload ended without this version running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failure {
    /// Chrome did not open the reload page; why.
    Launch(String),
    /// The old worker was still connected at the deadline: the page ran no reload.
    NotReloaded,
    /// No worker connected again by the deadline. `worker` is the one before the reload.
    TimedOut { worker: Option<String> },
    /// A new worker connected and runs this code (what its hello said, or `None` when it named none).
    StillOld(Option<String>),
}

/// A profile's bridge reload, kept across its link's drop.
#[derive(Debug, Clone, Default)]
pub(crate) enum Reload {
    #[default]
    Idle,
    /// Reserved at `at` for a reload of the bridge run by `worker`, until a new worker connects or
    /// `deadline` passes.
    Reloading { at: String, worker: Option<String>, deadline: Instant },
    /// The last reload, from `at`, ended so; none again before `retry`.
    Failed { failure: Failure, at: String, retry: Instant },
}

impl Reload {
    /// The deadline of a reload in progress.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        match self {
            Reload::Reloading { deadline, .. } => Some(*deadline),
            _ => None,
        }
    }
}

/// What becomes of a stale bridge, as status tells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    StoreUpdate,
    /// phantab reloads it once the profile holds nothing.
    Reload,
    /// phantab is reloading it, since this time.
    Reloading(String),
    /// The files at this folder are not this version's: a reload would not bring it in.
    OldFiles(PathBuf),
    /// A reload would turn the bridge off.
    DevModeOff,
    /// Whether a reload would turn the bridge off is not known; why.
    DevModeUnknown(String),
    /// The last reload, at this time, ended so.
    Failed(Failure, String),
}

/// The words `staleBridge` ends with when phantab is about to reload the bridge.
pub(crate) const RELOADS: &str =
    "phantab reloads the bridge itself once no agent page is open in this Chrome profile.";

const BY_HAND: &str = "reload \"phantab bridge\" once at chrome://extensions in this Chrome profile.";

impl Plan {
    /// Its name in `bridgeUpdate.state`.
    pub(crate) fn state(&self) -> &'static str {
        match self {
            Plan::StoreUpdate => "storeUpdate",
            Plan::Reload => "due",
            Plan::Reloading(_) => "reloading",
            Plan::OldFiles(_) => "oldFiles",
            Plan::DevModeOff => "devModeOff",
            Plan::DevModeUnknown(_) => "devModeUnknown",
            Plan::Failed(Failure::Launch(_) | Failure::NotReloaded, _) => "launchFailed",
            Plan::Failed(Failure::TimedOut { .. }, _) => "timedOut",
            Plan::Failed(Failure::StillOld(_), _) => "stillOld",
        }
    }

    /// The words `staleBridge` ends with, and `bridgeUpdate.reason`.
    pub(crate) fn advice(&self) -> String {
        match self {
            Plan::StoreUpdate => "Check for updates to the Phantab extension in the Chrome Web Store.".to_owned(),
            Plan::Reload => RELOADS.to_owned(),
            Plan::Reloading(at) => format!(
                "phantab began reloading the bridge at {at}; it connects again by itself in a moment."
            ),
            Plan::OldFiles(dir) => format!(
                "The bridge's files at {} are not this version's: `phantab update` installs them, and phantab then reloads the bridge itself.",
                dir.display()
            ),
            Plan::DevModeOff => "Developer mode is off at chrome://extensions in this Chrome profile, and with it off a reload turns the bridge off: turn Developer mode on there once, and phantab reloads the bridge itself.".to_owned(),
            Plan::DevModeUnknown(why) => format!(
                "phantab cannot tell whether Developer mode is on at chrome://extensions in this Chrome profile ({why}), and with it off a reload turns the bridge off, so phantab does not reload it: {BY_HAND}"
            ),
            Plan::Failed(Failure::Launch(why), at) => format!(
                "phantab could not open the bridge's reload page at {at} ({why}); it tries again in a minute. If this stays, {BY_HAND}"
            ),
            Plan::Failed(Failure::NotReloaded, at) => format!(
                "phantab opened the bridge's reload page at {at} and the bridge did not reload; it tries again in a minute. If this stays, {BY_HAND}"
            ),
            Plan::Failed(Failure::TimedOut { .. }, at) => format!(
                "phantab reloaded the bridge at {at} and it has not connected again: check at chrome://extensions in this Chrome profile that \"phantab bridge\" is on, with no error."
            ),
            Plan::Failed(Failure::StillOld(code), at) => format!(
                "phantab reloaded the bridge at {at} and Chrome still runs code of {}: {BY_HAND}",
                code.as_deref().unwrap_or("a version too old to name")
            ),
        }
    }
}

/// The window a reload page was opened in: its OS handle, kept hidden until the reload ends, and its tab,
/// closed then if the page did not close it.
#[derive(Debug, Default)]
pub(crate) struct ReloadWindow {
    handle: Option<NativeHandle>,
    tab: Option<Value>,
}

/// Whether the bridge files in `dir` are this version's and hold [`PAGE`].
fn files_current(dir: &std::path::Path) -> bool {
    let version = std::fs::read(dir.join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|m| m.get("version").and_then(Value::as_str).map(str::to_owned));
    version.as_deref() == Some(env!("CARGO_PKG_VERSION")) && dir.join(PAGE).is_file()
}

/// Whether a reload of `profile`'s bridge would lose anything: an agent page, one being opened or
/// attached, a kept window, a handover's pages, or a handover out of this service (`handed`).
fn busy(st: &State, profile: &Profile, handed: bool) -> bool {
    handed
        || st.handing
        || st.records.iter().any(|r| r.profile == *profile)
        || st.creating.keys().any(|(p, _)| p == profile)
        || st.using.get(profile).is_some_and(|n| *n > 0)
        || st.spare.is_some()
        || st.pending.waiting()
}

/// An `open` or `attach` in a profile ([`Engine::use_profile`]): no reload starts there while it lives.
pub(crate) struct InUse<'a> {
    engine: &'a Engine,
    profile: Profile,
}

impl Drop for InUse<'_> {
    fn drop(&mut self) {
        let mut st = self.engine.st();
        if let Some(n) = st.using.get_mut(&self.profile) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.using.remove(&self.profile);
            }
        }
    }
}

impl Engine {
    /// The bridge files `profile` loads: the usual profile's install, or another profile's copy.
    fn extension_dir(&self, profile: &str) -> PathBuf {
        if profile == USUAL {
            self.setup.extension_path.clone()
        } else {
            crate::paths::profile_extension_dir_in(&self.setup.runtime, profile)
        }
    }

    /// What becomes of `profile`'s stale bridge, given its `reload`. Reads files: the bridge's manifest and
    /// the profile's (Secure) Preferences. Takes no lock.
    pub(crate) fn reload_plan(&self, profile: &str, reload: &Reload) -> Plan {
        if let Reload::Reloading { at, .. } = reload {
            return Plan::Reloading(at.clone());
        }
        if self.setup.config.store_bridge() {
            return Plan::StoreUpdate;
        }
        let dir = self.extension_dir(profile);
        if !files_current(&dir) {
            return Plan::OldFiles(dir);
        }
        let mode = match self.setup.config.user_data_dir.as_deref() {
            Some(udd) => bridge::developer_mode(udd, self.folder(profile)),
            None => DevMode::Unreadable("config.json names no userDataDir".to_owned()),
        };
        match mode {
            DevMode::On => {}
            DevMode::Off => return Plan::DevModeOff,
            DevMode::NotSet => {
                return Plan::DevModeUnknown(
                    "its preferences have no Developer mode setting, which Chrome reads as off".to_owned(),
                );
            }
            DevMode::Unreadable(why) => return Plan::DevModeUnknown(why),
        }
        match reload {
            Reload::Failed { failure, at, retry } if Instant::now() < *retry => {
                Plan::Failed(failure.clone(), at.clone())
            }
            _ => Plan::Reload,
        }
    }

    /// `bridgeUpdate` in status for `profile`: whether the bridge Chrome runs is this version's, and if not
    /// what becomes of it. `state` is `current`; `closed` (no link and no reload in progress: it is looked
    /// at when it next connects); a [`Plan::state`]. A reload in progress or ended is said with the link
    /// down too.
    pub(crate) fn bridge_update(
        &self,
        profile: &str,
        connected: bool,
        check: Option<&super::Check>,
    ) -> Value {
        let idle = Reload::Idle;
        let reload = check.map_or(&idle, |c| &c.reload);
        let stale = check.and_then(|c| c.stale_bridge.as_ref()).filter(|_| connected);
        let code = check.filter(|_| connected).and_then(|c| c.code.clone());
        let plan = match (reload, connected, stale) {
            (Reload::Reloading { .. }, _, _) | (_, true, Some(_)) => self.reload_plan(profile, reload),
            (Reload::Failed { failure, at, .. }, false, _) => Plan::Failed(failure.clone(), at.clone()),
            (_, true, None) => {
                return json!({ "state": "current", "code": env!("CARGO_PKG_VERSION") });
            }
            (Reload::Idle, false, _) if self.started.elapsed() < CONNECTING => {
                let reason = "phantab started moments ago, and a bridge connects within seconds of a start.";
                return json!({ "state": "connecting", "reason": reason });
            }
            (Reload::Idle, false, _) => return json!({ "state": "closed" }),
        };
        let mut m = Map::new();
        m.insert("state".into(), json!(plan.state()));
        m.insert("code".into(), code.map_or(Value::Null, Value::String));
        match &plan {
            Plan::Reloading(at) | Plan::Failed(_, at) => {
                m.insert("at".into(), json!(at));
            }
            _ => {}
        }
        m.insert("reason".into(), json!(plan.advice()));
        Value::Object(m)
    }

    /// Reloads each stale bridge that is due: stale for `settle`, its [`Plan`] [`Plan::Reload`], and the
    /// profile holding nothing; the bridge has `reconnect` to come back. The engine runs this every [`TICK`]
    /// with [`SETTLE`] and [`RECONNECT`].
    pub(crate) async fn reload_stale(&self, settle: Duration, reconnect: Duration) {
        let due: Vec<(Profile, Reload)> = self
            .st()
            .checks
            .iter()
            .filter(|(_, c)| c.stale_bridge.is_some() && c.stale_since.is_some_and(|t| t.elapsed() >= settle))
            .map(|(p, c)| (p.clone(), c.reload.clone()))
            .collect();
        for (profile, reload) in due {
            if !self.bridge().connected_in(&profile) || self.reload_plan(&profile, &reload) != Plan::Reload {
                continue;
            }
            let Some(at) = self.reserve_reload(&profile, reconnect) else { continue };
            self.log.note(&format!(
                "reloading the bridge{}: Chrome runs code of another version under this version's files",
                log_profile(&profile)
            ));
            match self.open_reload_page(&profile).await {
                Ok(window) => {
                    if let Some(engine) = self.arc() {
                        let (profile, at) = (profile.clone(), at.clone());
                        tokio::spawn(async move {
                            engine.watch_reload(&profile, &at, reconnect).await;
                            engine.close_reload_window(&profile, window).await;
                        });
                    }
                }
                Err(e) => self.end_reload(&profile, &at, Failure::Launch(e.0)),
            }
        }
    }

    /// The last look that `profile` holds nothing, and its reservation, under one lock: the time it is
    /// reserved at, or `None` when it is busy or already reloading.
    fn reserve_reload(&self, profile: &Profile, reconnect: Duration) -> Option<String> {
        let handed = self.handed.load(std::sync::atomic::Ordering::SeqCst);
        let mut st = self.st();
        if busy(&st, profile, handed) {
            return None;
        }
        let check = Engine::check_mut(&mut st, profile);
        if matches!(check.reload, Reload::Reloading { .. }) {
            return None;
        }
        let at = iso_now();
        check.reload = Reload::Reloading {
            at: at.clone(),
            worker: check.worker.clone(),
            deadline: Instant::now() + reconnect,
        };
        Some(at)
    }

    /// Ends the reload of `profile` reserved at `at`, if it is still the one in progress, as `failure`.
    fn end_reload(&self, profile: &Profile, at: &str, failure: Failure) {
        let ended = {
            let mut st = self.st();
            let check = Engine::check_mut(&mut st, profile);
            match &check.reload {
                Reload::Reloading { at: a, .. } if a == at => {
                    let wait = match failure {
                        Failure::Launch(_) | Failure::NotReloaded => LAUNCH_RETRY,
                        Failure::TimedOut { .. } | Failure::StillOld(_) => RETRY,
                    };
                    let plan = Plan::Failed(failure.clone(), at.to_owned());
                    check.reload =
                        Reload::Failed { failure, at: at.to_owned(), retry: Instant::now() + wait };
                    Some(plan)
                }
                _ => None,
            }
        };
        if let Some(plan) = ended {
            self.log.note(&format!("bridge reload{} failed: {}", log_profile(profile), plan.advice()));
            self.reloads.send_modify(|n| *n += 1);
        }
    }

    /// Returns when the reload of `profile` reserved at `at` ends: on a new worker's handshake, or at
    /// `reconnect`, when [`Engine::reload_expired`] ends it.
    async fn watch_reload(&self, profile: &Profile, at: &str, reconnect: Duration) {
        let mut changes = self.reloads.subscribe();
        let end = Instant::now() + reconnect;
        loop {
            let reloading = matches!(
                self.st().checks.get(profile).map(|c| &c.reload),
                Some(Reload::Reloading { at: a, .. }) if a == at
            );
            if !reloading {
                return;
            }
            match tokio::time::timeout_at(end, changes.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => tokio::time::sleep_until(end).await,
                Err(_) => {
                    self.reload_expired(profile, at);
                    return;
                }
            }
        }
    }

    /// Closes the reload page's window if it is still open, its page now Chrome's New Tab page, through the
    /// bridge that connected after the reload, and stops keeping it hidden. Only a tab that still shows the
    /// reload page or the New Tab page is closed.
    async fn close_reload_window(&self, profile: &Profile, window: ReloadWindow) {
        if let Some(tab) = window.tab.filter(|_| self.bridge().connected_in(profile)) {
            let shows = self.bridge().op_in(profile, "tab", json!({ "tabId": tab })).await.ok();
            let url = shows.as_ref().and_then(|t| t["url"].as_str()).unwrap_or("");
            let ours = url.starts_with("chrome://newtab") || url.contains(&format!("/{PAGE}#{TOKEN_PREFIX}"));
            if ours && let Err(e) = self.bridge().op_in(profile, "closeTab", json!({ "tabId": tab })).await {
                tracing::debug!(error = %e, "closing the bridge's reload window");
            }
        }
        if let Some(handle) = window.handle {
            let _ = self.windows.keep_hidden(handle, false).await;
        }
    }

    /// The deadline of the reload of `profile` reserved at `at`: with no new worker by now it failed.
    pub(crate) fn reload_expired(&self, profile: &Profile, at: &str) {
        let (connected, worker) = {
            let st = self.st();
            let worker = match st.checks.get(profile).map(|c| &c.reload) {
                Some(Reload::Reloading { at: a, worker, .. }) if a == at => worker.clone(),
                _ => return,
            };
            (self.bridge().connected_in(profile), worker)
        };
        let failure = if connected { Failure::NotReloaded } else { Failure::TimedOut { worker } };
        self.end_reload(profile, at, failure);
    }

    /// A link from `instance`, running `code` (`stale` when it is not this version's), and what it does to
    /// `check`'s reload: the reload's end, for the log, or `None`. Under the state lock.
    pub(crate) fn reload_on_connect(
        profile: &str,
        check: &mut super::Check,
        instance: &str,
        code: Option<&str>,
        stale: bool,
    ) -> Option<String> {
        let (worker, at) = match &check.reload {
            Reload::Reloading { worker, at, .. } => (worker.clone(), at.clone()),
            Reload::Failed { failure: Failure::TimedOut { worker }, at, .. } if stale => {
                (worker.clone(), at.clone())
            }
            Reload::Failed { .. } if !stale => {
                check.reload = Reload::Idle;
                return None;
            }
            Reload::Failed { .. } | Reload::Idle => return None,
        };
        let new_worker = worker.as_deref() != Some(instance);
        if !stale {
            check.reload = Reload::Idle;
            return Some(format!(
                "bridge reloaded{}: Chrome runs this version's code (reload from {at})",
                log_profile(profile)
            ));
        }
        if !new_worker {
            // The old worker's link back, before the reload ran: still reloading until its deadline. One
            // whose reload timed out came back without it.
            if let Reload::Failed { .. } = check.reload {
                check.reload = Reload::Failed {
                    failure: Failure::NotReloaded,
                    at,
                    retry: Instant::now() + LAUNCH_RETRY,
                };
            }
            return None;
        }
        let failure = Failure::StillOld(code.map(str::to_owned));
        let said = Plan::Failed(failure.clone(), at.clone()).advice();
        check.reload = Reload::Failed { failure, at, retry: Instant::now() + RETRY };
        Some(format!("bridge reload{} failed: {said}", log_profile(profile)))
    }

    /// Waits while `profile`'s bridge is reloading, up to the reload's deadline and a moment: a call made
    /// meanwhile then runs on the new link. Fails if it is still reloading after that.
    pub(crate) async fn wait_reload(&self, profile: &Profile) -> EngineResult<()> {
        let mut changes = self.reloads.subscribe();
        loop {
            let Some(deadline) = self.st().checks.get(profile).and_then(|c| c.reload.deadline()) else {
                return Ok(());
            };
            let end = deadline + Duration::from_secs(2);
            if tokio::time::timeout_at(end, changes.changed()).await.is_err() && Instant::now() >= end {
                return Err(EngineError(format!(
                    "The phantab bridge{} is reloading to run this version and has not connected again yet; try again in a minute.",
                    log_profile(profile)
                )));
            }
        }
    }

    /// Holds `profile` for an `open` or `attach` once no reload is in progress there: none starts until the
    /// returned guard drops.
    pub(crate) async fn use_profile(&self, profile: &Profile) -> EngineResult<InUse<'_>> {
        loop {
            self.wait_reload(profile).await?;
            let mut st = self.st();
            if st.checks.get(profile).and_then(|c| c.reload.deadline()).is_none() {
                *st.using.entry(profile.clone()).or_default() += 1;
                return Ok(InUse { engine: self, profile: profile.clone() });
            }
        }
    }

    /// Opens [`PAGE`] in a hidden window of `profile`, kept hidden; the page reloads the bridge and closes
    /// its window.
    async fn open_reload_page(&self, profile: &Profile) -> EngineResult<ReloadWindow> {
        let token = format!("{TOKEN_PREFIX}{}", uuid_v4().map_err(|e| EngineError(e.to_string()))?);
        let spec = WindowSpec::workspace(token.clone());
        let strategy = self.strategy();
        let mut guard = match strategy {
            HideStrategy::OsHook => Some(self.windows.arm_hide(&spec).await?),
            HideStrategy::ExtensionMinimize | HideStrategy::None => None,
        };
        let url = format!("chrome-extension://{}/{PAGE}#{token}", EXTENSION_ID.as_str());
        let args = match strategy {
            HideStrategy::ExtensionMinimize => json!({ "url": url, "state": "minimized" }),
            HideStrategy::OsHook | HideStrategy::None => json!({
                "url": url, "left": spec.left, "top": spec.top, "width": spec.width, "height": spec.height,
            }),
        };
        let made = self.bridge().op_in(profile, "createWindow", args).await;
        let mut window = ReloadWindow::default();
        if let Some(g) = guard.as_mut() {
            window.handle = g.settle().await;
        }
        if let Some(handle) = window.handle
            && let Err(e) = self.windows.keep_hidden(handle, true).await
        {
            tracing::debug!(error = %e, "keeping the bridge's reload window hidden");
        }
        // The page may reload the bridge before its answer comes: a dropped link is the reload, and the
        // reconnect or the deadline tells how it went.
        match made {
            Ok(made) => {
                window.tab = made.get("tabId").cloned().filter(|t| !t.is_null());
                Ok(window)
            }
            Err(e) if !self.bridge().connected_in(profile) => {
                tracing::debug!(error = %e, "the bridge dropped while opening its reload page");
                Ok(window)
            }
            Err(e) => {
                if let Some(handle) = window.handle {
                    let _ = self.windows.keep_hidden(handle, false).await;
                }
                Err(e.into())
            }
        }
    }
}
