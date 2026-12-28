//! The page engine.
//!
//! Every agent page is a record. A shared page (`shared-hidden`, `visible`, `existing-tab`) is a
//! [`phantab_cdp::Page`] over the bridge's CDP relay ([`relay`]); `isolated-headless` launches its own
//! headless Chrome. Records keep their owner (the client id), the site leases (`lock`), the handoff
//! state (`paused`, `handback`, the viewer token) and the detach state that [`recover`] re-attaches
//! from. Window work goes through [`phantab_window::WindowControl`]; how it differs per platform is in
//! [`window`]. Sign-in runs in `crate::signin`, which reaches the engine through its `Host` and `SignInRecord`
//! traits ([`signin_host`]).
//!
//! Error texts are part of the interface agents read: change them only on purpose.

mod cast;
mod combobox;
mod dashboard;
mod devtools;
mod echo;
mod files;
mod follow;
mod guardrails;
mod handoff_wake;
mod handover;
mod marks;
mod mask;
mod measure;
mod observe;
mod ops;
mod profiles;
mod quiet;
mod read;
mod record;
mod recover;
mod relay;
mod reload;
mod signin_host;
mod site_turn;
mod steps;
mod verify;
mod window;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use phantab_cdp::CdpError;
use phantab_window::{HideStrategy, WindowControl, WindowError};
use serde_json::{Map, Value, json};
use tokio::sync::broadcast::error::RecvError;

use crate::bridge::{self, Bridge, BridgeEvent, ForeignPage, Profile, ProfileCheck, TabId, USUAL};
use crate::engine_api::{
    CONNECTION_POLICY, EngineError, EngineMethod, EngineResult, EngineSetup, PageService,
};
use crate::util::{iso_now, lock};

pub(crate) use profiles::start_chrome;
pub use read::{READ_TIMEOUT_FRAME, until};

use record::Rec;
use relay::Route;

pub(crate) const RELOAD: &str =
    "Reload the phantab bridge at chrome://extensions so it reports why Chrome detached it.";
/// SR-32: page-controlled text in an error is cut to this many characters.
pub(crate) const PAGE_TEXT_LIMIT: usize = 300;

/// A page being created, so a detach during creation can end it (`this.creating`).
#[derive(Debug, Default)]
struct Creating {
    detached: Option<String>,
    /// The tab ended without a detach to report (closed, or the owner pressed Cancel on Chrome's
    /// debugging bar): nothing more is coming for an open waiting on a detach report.
    gone: bool,
    /// The relay route of its page once attached (`c.transport`).
    route: Option<u64>,
}

/// A profile's last check (`profileVerified`, `lastError` in status).
#[derive(Debug, Default)]
pub(crate) struct Check {
    verified: bool,
    last_error: Option<String>,
    /// When and why the profile's link dropped, while it is down: a call then fails at once with it (#62).
    link_down: Option<(String, String)>,
    /// The extension worker of the profile's last link (its hello's `instance`): a link from another
    /// one is a restarted worker.
    worker: Option<String>,
    /// `staleBridge` in status: the last link's bridge runs code of another version ([`stale_bridge`]).
    stale_bridge: Option<String>,
    /// Since when, while it is so ([`reload`]).
    stale_since: Option<tokio::time::Instant>,
    /// The code version the last link's bridge named (its hello's `code`).
    code: Option<String>,
    /// phantab's reload of the bridge, in progress or how the last one ended; kept across links
    /// ([`reload`]).
    reload: reload::Reload,
}

impl Check {
    fn record(&mut self, check: ProfileCheck) -> ProfileCheck {
        self.verified = check == ProfileCheck::Ok;
        self.last_error = match &check {
            ProfileCheck::Ok => None,
            ProfileCheck::Failed { error, .. } => Some(error.clone()),
        };
        check
    }
}

/// `staleBridge`'s first words: what Chrome runs, when the bridge code is not the expected version, or
/// None when it is. Chrome can keep running an older worker under newer files, across its restarts too
/// (Chrome 158 ran the worker of 0.6.2 under files of 0.6.5 and then 0.6.7, so passkeys were refused): the
/// manifest's version is then newer than the code, and only the code's own (`code`, from bridge 0.6.8)
/// tells. Status ends the line with what becomes of it ([`reload::Plan`]).
fn stale_bridge(store: bool, manifest: Option<&str>, code: Option<&str>) -> Option<String> {
    let (expected, source) = if store {
        let Some(version) = crate::store::expected_version(manifest) else {
            return Some("Phantab could not read the pinned Chrome Web Store version.".to_owned());
        };
        (version, "the expected Chrome Web Store version is")
    } else {
        (env!("CARGO_PKG_VERSION"), "this phantab is")
    };
    match (code, manifest) {
        (Some(code), _) if code == expected => None,
        (Some(code), _) => Some(format!("Chrome runs phantab bridge code of {code}; {source} {expected}.")),
        (None, Some(manifest)) if manifest == expected => Some(format!(
            "Chrome runs phantab bridge code older than its manifest ({manifest}), too old to name its version; {source} {expected}."
        )),
        (None, manifest) => Some(format!(
            "Chrome runs phantab bridge code too old to name its version (its manifest says {}); {source} {expected}.",
            manifest.unwrap_or("no version")
        )),
    }
}

#[derive(Debug, Default)]
pub(crate) struct State {
    /// In creation order.
    records: Vec<Arc<Rec>>,
    creating: HashMap<(Profile, TabId), Creating>,
    /// Site leases: (profile, origin) → the records holding it, in the order they took it.
    origins: Vec<((Profile, String), Vec<String>)>,
    dashboard: dashboard::Access,
    /// Live view tokens.
    viewers: Vec<Viewer>,
    /// Wake tokens of verification hand-offs and of hand-offs' watches (`check_wait`), kept a while past
    /// their end so a waiter that looks just after it still learns how it ended.
    watches: Vec<Watch>,
    /// Verification pop-ups per site in the last hour (`verify`'s rate limit).
    verify_sites: Vec<(String, std::collections::VecDeque<tokio::time::Instant>)>,
    /// Checks the owner did not answer, for the pages that waited for them ([`site_turn`]).
    unanswered: Vec<site_turn::Unanswered>,
    /// Pages closed with their unanswered check ([`site_turn`]).
    closed_checks: std::collections::VecDeque<site_turn::ClosedCheck>,
    /// Per profile; a refused link's reason goes to the usual profile's.
    checks: HashMap<Profile, Check>,
    last_disconnect: Option<Value>,
    quiet: Option<Value>,
    /// `restart_quiet` asks Chrome to close now, until it has started it again or given that up: no other
    /// profile's start may come in between ([`Engine::restarting`]).
    quitting: bool,
    /// `restart_quiet` asked Chrome to close, it had not by the answer, and this starts it once it has. While
    /// it runs, no page opens in it and the service does not stop ([`Engine::closing`]).
    late_restart: Option<tokio::task::JoinHandle<()>>,
    /// A closed page's hidden window, kept for its client's next open (`window::Spare`).
    spare: Option<window::Spare>,
    /// What sign-ins saw sites show back, redacted from everything the agent receives ([`echo`]).
    echoes: Vec<Arc<crate::signin::Echo>>,
    /// The tabs whose screenshots are refused for it.
    echo_marks: Vec<marks::TabMark>,
    /// The tabs a script ran on, which no sign-in or sign-up fills ([`marks`]).
    script_marks: Vec<marks::TabMark>,
    /// The documents a password was filled into, by tab, which no script runs on ([`marks`]).
    fill_marks: Vec<(marks::TabMark, u64)>,
    /// The one trace `browser_trace` runs (THREAT-MODEL SR-91).
    trace: Option<measure::Tracing>,
    /// A handover's pages not yet taken back ([`handover`]).
    pending: handover::Pending,
    /// The `open` and `attach` calls running per profile: no bridge reload starts there meanwhile
    /// ([`reload`]).
    using: HashMap<Profile, usize>,
    /// True while a handover out of this service runs: no bridge reload starts ([`reload`]).
    handing: bool,
}

/// A live view token and the page it shows. A local token opens the viewer on this machine and never
/// leaves the service; a remote one is the verification link the agent posts, accepted only by the
/// remote listener (THREAT-MODEL SR-8). Neither listener takes the other's.
pub(crate) struct Viewer {
    pub token: String,
    pub page: String,
    pub remote: bool,
    pub note: Option<ops::HandoffNote>,
}

impl std::fmt::Debug for Viewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither the bearer key nor the agent's task belongs in diagnostics.
        f.debug_struct("Viewer")
            .field("page", &self.page)
            .field("remote", &self.remote)
            .finish_non_exhaustive()
    }
}

/// A wake token: read-only, it tells `check_wait` its hand-off's state and page id and opens nothing. A
/// verification hand-off's (THREAT-MODEL SR-72) or a hand-off's watch (`browser_show {wakeOn}`, SR-94).
#[derive(Debug)]
pub(crate) struct Watch {
    pub token: String,
    pub page: String,
    pub made: tokio::time::Instant,
    pub state: Watched,
}

/// What a wake token watches.
#[derive(Debug, Clone)]
pub(crate) enum Watched {
    Check(tokio::sync::watch::Receiver<record::CheckState>),
    Handoff(tokio::sync::watch::Receiver<handoff_wake::WakeState>),
}

impl Watch {
    /// Still answering: made less than [`verify::WATCH_KEEP`] ago.
    pub(crate) fn kept(&self) -> bool {
        self.made.elapsed() < verify::WATCH_KEEP
    }
}

/// The page engine. Built by [`Engine::new`]; the service holds it as a [`PageService`].
pub struct Engine {
    me: Weak<Engine>,
    setup: EngineSetup,
    windows: Arc<dyn WindowControl>,
    /// The sign-in call's options.
    options: crate::signin::Options,
    state: Mutex<State>,
    /// Relay pages by profile and tab: where the dispatcher sends each tab's CDP events. Tab IDs are a
    /// Chrome profile's own, so two profiles can both have tab 7.
    routes: Mutex<HashMap<(Profile, TabId), Route>>,
    /// The live views' screencasts by tab (SR-101, [`cast`]).
    casts: cast::Casts,
    /// True while a handover's pages are being taken back ([`handover`]): calls wait for it.
    restoring: tokio::sync::watch::Sender<bool>,
    /// Set once this service has handed its pages over: no call runs on them after.
    handed: std::sync::atomic::AtomicBool,
    /// Counts the ends of bridge reloads: what waits on one watches it ([`reload`]).
    reloads: tokio::sync::watch::Sender<u64>,
    /// When this service started: a bridge connects within seconds of a start ([`reload::CONNECTING`]).
    started: tokio::time::Instant,
    /// `phantab.log` in the runtime folder: the link's ups and downs and the calls that ran out of time.
    log: crate::event_log::EventLog,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("strategy", &self.windows.strategy())
            .field("pages", &self.active_pages())
            .finish_non_exhaustive()
    }
}

/// What a command that timed out most often means, after its "... timed out.". Chrome runs the renderer
/// of a hidden window at idle priority (`relay::ATTACH_TIMEOUT` says more), and with every core busy an
/// agent saw one Amazon page answer nothing for minutes, reloaded it to no effect, and could not tell
/// why (owner report 2026-12-08).
pub(crate) const STARVED: &str = "Chrome runs a tab in a hidden window at low priority, so a machine with every core busy can hold up its answers that long. Wait a moment and try again; a reload does not change the tab's priority.";

/// Where to look when that keeps happening, after [`STARVED`] and an attach that timed out. Status has no
/// `quietDebugging` where the owner has it off, and then no start of Chrome gets the flag, and none until
/// Chrome next connects after the owner turns it on. It has only an `error` where the flags could not be put on.
pub(crate) const STARVED_REMEDY: &str = "If it keeps happening, look at quietDebugging in browser_status: its note says when Chrome runs without the flag that keeps hidden pages at normal priority, and how the owner puts it on; an error there says why phantab could not put it on. With no quietDebugging there, it is off, or was turned on after Chrome last connected: the owner turns it on with `phantab install --quiet-debugging on`, and it shows once Chrome connects again.";

impl From<CdpError> for EngineError {
    /// The error's text, with a page's own words (a thrown error) cut to [`PAGE_TEXT_LIMIT`] (SR-32), and
    /// a command that timed out followed by [`STARVED`] and [`STARVED_REMEDY`] (the text still reads "timed
    /// out", which callers match).
    fn from(e: CdpError) -> Self {
        match e {
            CdpError::Evaluation { message, .. } => EngineError(cut_thrown(&message)),
            e @ CdpError::Timeout { .. } => EngineError(format!("{e} {STARVED} {STARVED_REMEDY}")),
            other => EngineError(other.to_string()),
        }
    }
}

impl From<WindowError> for EngineError {
    fn from(e: WindowError) -> Self {
        EngineError(e.to_string())
    }
}

/// How a log line names `profile`: nothing for the usual one, " in <folder>" for another (SR-76).
fn log_profile(profile: &str) -> String {
    if profile == USUAL { String::new() } else { format!(" in {profile}") }
}

/// A `lastDisconnect` `d`, naming `profile` when it is not the usual one (SR-76).
fn in_profile(mut d: Value, profile: &Profile) -> Value {
    if **profile != *USUAL {
        d["profile"] = Value::String(profile.to_string());
    }
    d
}

/// The first `n` characters of `s`.
pub(crate) fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// How Chrome's refusal of a selector it cannot parse goes on after the selector it echoes:
/// `Failed to execute 'querySelector' on 'Document': '<selector>' is not a valid selector.`
pub(crate) const NOT_A_SELECTOR: &str = "' is not a valid selector";

/// A thrown error's `message` cut to [`PAGE_TEXT_LIMIT`] (SR-32). When it is Chrome's refusal of a
/// selector, the echoed selector is what gets shorter, ending in `…`, so the words after it stay whole:
/// cut at the end, a long selector lost them, and with them the hint the agent's client adds on reading
/// them (`mcp::with_selector_hint`).
pub(crate) fn cut_thrown(message: &str) -> String {
    let long = message.chars().count() > PAGE_TEXT_LIMIT;
    let shortened = long.then(|| {
        let tail_at = message.rfind(NOT_A_SELECTOR)?;
        let head_end = message[..tail_at].find(": '")? + ": '".len();
        let (head, tail) = (&message[..head_end], &message[tail_at..]);
        let room = PAGE_TEXT_LIMIT.checked_sub(head.chars().count() + tail.chars().count() + 1)?;
        let kept: String = message[head_end..tail_at].chars().take(room).collect();
        Some(format!("{head}{kept}…{tail}"))
    });
    shortened.flatten().unwrap_or_else(|| cut(message, PAGE_TEXT_LIMIT))
}

/// What a message calls an extension it cannot name.
pub(crate) const OTHER_EXTENSION: &str = "The other extension";

/// Whether `id` has the form of a Chrome extension ID: 32 letters, each `a` to `p`.
pub(crate) fn is_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// SR-34: the most of a page's URL phantab reports, in UTF-16 units, as a snapshot cuts an href.
pub(crate) const URL_LIMIT: usize = 2048;

/// A page's URL as phantab reports it: cut to [`URL_LIMIT`], with `…` after a cut one. A page sets its
/// own URL (a same-document navigation can grow the hash to megabytes), and it goes into every result.
pub(crate) fn report_url(url: &str) -> String {
    let mut out = read::utf16_prefix(url, URL_LIMIT);
    if out.len() < url.len() {
        out.push('…');
    }
    out
}

impl Engine {
    /// Builds the engine and starts its one bridge-event dispatcher, subscribed before this returns.
    #[must_use]
    pub fn new(
        setup: EngineSetup,
        windows: Arc<dyn WindowControl>,
        options: crate::signin::Options,
    ) -> Arc<Self> {
        let mut events = setup.bridge.subscribe();
        let log = crate::event_log::EventLog::in_dir(&setup.runtime);
        let engine = Arc::new_cyclic(|me| Self {
            me: me.clone(),
            setup,
            windows,
            options,
            state: Mutex::default(),
            routes: Mutex::default(),
            casts: Mutex::default(),
            restoring: tokio::sync::watch::channel(false).0,
            handed: std::sync::atomic::AtomicBool::new(false),
            reloads: tokio::sync::watch::channel(0).0,
            started: tokio::time::Instant::now(),
            log,
        });
        let weak = Arc::downgrade(&engine);
        tokio::spawn(async move {
            loop {
                let event = match events.recv().await {
                    Ok(e) => e,
                    Err(RecvError::Lagged(n)) => {
                        // 16384 events behind: a page's frame tree may now be stale; its next detach or
                        // re-attach rebuilds it.
                        tracing::warn!(lost = n, "engine fell behind the bridge's events");
                        continue;
                    }
                    Err(RecvError::Closed) => break,
                };
                let Some(engine) = weak.upgrade() else { break };
                engine.on_event(event);
            }
        });
        let weak = Arc::downgrade(&engine);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(reload::TICK).await;
                let Some(engine) = weak.upgrade() else { break };
                engine.reload_stale(reload::SETTLE, reload::RECONNECT).await;
            }
        });
        engine
    }

    /// The engine as an Arc, for work that outlives the call (`None` only while it is being dropped).
    pub(crate) fn arc(&self) -> Option<Arc<Engine>> {
        self.me.upgrade()
    }

    pub(crate) fn bridge(&self) -> &Arc<Bridge> {
        &self.setup.bridge
    }

    pub(crate) fn strategy(&self) -> HideStrategy {
        self.windows.strategy()
    }

    pub(crate) fn st(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn on_event(&self, event: BridgeEvent) {
        match event {
            BridgeEvent::Connect { profile, version, code, instance } => {
                let stale =
                    stale_bridge(self.setup.config.store_bridge(), version.as_deref(), code.as_deref());
                let (was, reloaded) = {
                    let mut st = self.st();
                    let check = Engine::check_mut(&mut st, &profile);
                    check.link_down = None;
                    if stale.is_none() {
                        check.stale_since = None;
                    } else if check.stale_since.is_none() {
                        check.stale_since = Some(tokio::time::Instant::now());
                    }
                    check.stale_bridge.clone_from(&stale);
                    check.code.clone_from(&code);
                    let reloaded = Engine::reload_on_connect(
                        &profile,
                        check,
                        &instance,
                        code.as_deref(),
                        stale.is_some(),
                    );
                    (check.worker.replace(instance.clone()), reloaded)
                };
                let new_worker = match was {
                    Some(w) if w != instance => format!(", a new extension worker (was {w})"),
                    _ => String::new(),
                };
                let version = version.as_deref().unwrap_or("of no stated version");
                // The code's version only when it differs from the expected one (`staleBridge`).
                let code = match (&code, &stale) {
                    (_, None) => String::new(),
                    (Some(c), Some(_)) => format!(" (code {c})"),
                    (None, Some(_)) => " (code too old to name its version)".to_owned(),
                };
                self.log.note(&format!(
                    "link up{}: extension {version}{code}, worker {instance}{new_worker}",
                    log_profile(&profile)
                ));
                if let Some(said) = reloaded {
                    self.log.note(&said);
                    self.reloads.send_modify(|n| *n += 1);
                }
                self.on_link_restore(&profile);
                if let ProfileCheck::Failed { final_: false, error } = self.verify(&profile) {
                    self.retry_pending_check(profile.clone(), error);
                }
                if *profile == *USUAL {
                    self.apply_quiet();
                }
            }
            // Filed under the profile the refused copy claimed; one that named none, or none allowed, under
            // the usual profile.
            BridgeEvent::Refused { profile, reason } => {
                let profile = profile.unwrap_or_else(|| Arc::from(USUAL));
                self.log.note(&format!("link refused{}: {reason}", log_profile(&profile)));
                Engine::check_mut(&mut self.st(), &profile).last_error = Some(reason);
            }
            // Shared page IDs die with the link; the extension detaches its tabs and closes hidden agent
            // windows. Only that profile's: another profile's link and pages go on.
            BridgeEvent::Disconnect { profile, reason } => {
                self.log.note(&format!("link down{}: {reason}", log_profile(&profile)));
                let shared: Vec<Arc<Rec>> = {
                    let mut st = self.st();
                    let at = iso_now();
                    let check = Engine::check_mut(&mut st, &profile);
                    check.verified = false;
                    check.stale_bridge = None;
                    check.stale_since = None;
                    check.code = None;
                    check.link_down = Some((at.clone(), reason.clone()));
                    st.last_disconnect = Some(in_profile(json!({ "at": at, "reason": reason }), &profile));
                    st.records.clone()
                };
                self.spare_gone(&profile, None);
                for r in shared {
                    if !r.is_isolated() && r.profile == profile {
                        self.ended(&r, false);
                    }
                }
            }
            BridgeEvent::TabEnded { profile, tab_id, reason, tab_open, foreign } => {
                self.tab_ended(&profile, tab_id, reason.as_deref(), tab_open, foreign.as_ref());
            }
            BridgeEvent::Cdp(event) => self.route_event(&event),
        }
    }

    // Chrome also detaches (target_closed, tab open) when another extension's page appears in the tab;
    // that record is kept, detached, and re-attached on its next call.
    fn tab_ended(
        &self,
        profile: &Profile,
        tab: TabId,
        reason: Option<&str>,
        tab_open: Option<bool>,
        foreign: Option<&ForeignPage>,
    ) {
        if reason == Some("removed") {
            self.echo_tab_closed(profile, tab);
            self.marks_tab_closed(profile, tab);
        }
        let target_closed = reason == Some("target_closed");
        let kept = target_closed && tab_open == Some(true);
        let message = (target_closed && tab_open != Some(false))
            .then(|| self.detach_message(profile, tab, foreign, tab_open));
        let records = {
            let mut st = self.st();
            let route = match (st.creating.get_mut(&(profile.clone(), tab)), &message) {
                (Some(c), Some(m)) => {
                    c.detached = Some(m.clone());
                    c.route
                }
                (Some(c), None) => {
                    c.gone = true;
                    None
                }
                _ => None,
            };
            drop(st);
            if let Some(route) = route {
                self.close_route(profile, tab, route, false);
            }
            self.st().records.clone()
        };
        self.spare_gone(profile, Some(tab));
        for r in records.into_iter().filter(|r| r.profile == *profile) {
            let mine = {
                let mut s = r.lock();
                if s.viewer_tab == Some(tab) {
                    s.viewer_tab = None;
                }
                s.tab_id == Some(tab)
            };
            if !mine {
                continue;
            }
            if let Some(m) = &message {
                let d = json!({ "at": iso_now(), "tabId": tab.to_string(), "reason": m });
                self.st().last_disconnect = Some(in_profile(d, profile));
            }
            match (&message, kept) {
                (Some(m), true) => self.detach(&r, m, foreign),
                _ => self.ended(&r, reason != Some("removed")),
            }
        }
        if reason == Some("canceled_by_user") {
            let d = json!({
                "at": iso_now(),
                "reason": format!("The owner canceled debugging from Chrome's bar or the bridge's badge (tab {tab}); its agent page was released and is not re-attached without asking."),
            });
            self.st().last_disconnect = Some(in_profile(d, profile));
        }
    }

    fn detach_message(
        &self,
        profile: &str,
        tab: TabId,
        foreign: Option<&ForeignPage>,
        tab_open: Option<bool>,
    ) -> String {
        if tab_open.is_none() {
            return format!("Chrome detached the agent from tab {tab} and the page was released. {RELOAD}");
        }
        let Some(foreign) = foreign else {
            return format!(
                "Chrome detached the agent from tab {tab} (target_closed); the tab stayed open and no other extension's frame was seen."
            );
        };
        format!(
            "{}'s page {} appeared in tab {tab}; Chrome does not let one extension debug a tab that shows another extension's page, so it detached the agent.",
            self.extension_name(profile, &foreign.id),
            cut(&foreign.url, PAGE_TEXT_LIMIT)
        )
    }

    /// The name of extension `id` as Chrome profile `profile` has it installed, for a message an agent
    /// reads. `id` is the host of a frame's URL, and the page in the tab chooses the address it frames
    /// (SR-32): a host that is not an extension ID is not looked up and not repeated, and a name is cut
    /// like any page text.
    pub(crate) fn extension_name(&self, profile: &str, id: &str) -> String {
        if !is_extension_id(id) {
            return OTHER_EXTENSION.to_owned();
        }
        let name = match &self.setup.config.user_data_dir {
            Some(dir) => bridge::extension_name(dir, self.folder(profile), id),
            None => id.to_owned(),
        };
        cut(&name, PAGE_TEXT_LIMIT)
    }

    /// The `status()` map, keys in their documented order.
    fn status_map(&self) -> Map<String, Value> {
        let st = self.st();
        let mut m = Map::new();
        let usual = st.checks.get(USUAL);
        m.insert("connected".into(), Value::Bool(self.setup.bridge.connected_in(USUAL)));
        // Absent in the config means absent here, as JSON.stringify drops undefined.
        if let Some(p) = &self.setup.config.profile_directory {
            m.insert("profile".into(), Value::String(p.clone()));
        }
        m.insert("profileVerified".into(), Value::Bool(usual.is_some_and(|c| c.verified)));
        m.insert("agentPages".into(), json!(st.records.len()));
        m.insert(
            "lastError".into(),
            usual.and_then(|c| c.last_error.clone()).map_or(Value::Null, Value::String),
        );
        m.insert("lastDisconnect".into(), st.last_disconnect.clone().unwrap_or(Value::Null));
        // Only while it is so: Chrome running bridge code of another version.
        if let Some(c) = usual
            && let Some(stale) = &c.stale_bridge
        {
            let plan = self.reload_plan(USUAL, &c.reload);
            m.insert("staleBridge".into(), Value::String(format!("{stale} {}", plan.advice())));
        }
        m.insert(
            "bridgeUpdate".into(),
            self.bridge_update(USUAL, self.setup.bridge.connected_in(USUAL), usual),
        );
        // Keyed by folder: Chrome's names need not be unique.
        let others = self.setup.config.allowed_other_profiles();
        if !others.is_empty() {
            let names =
                self.setup.config.user_data_dir.as_deref().map(bridge::profile_names).unwrap_or_default();
            let mut o = Map::new();
            for folder in others {
                let check = st.checks.get(folder.as_str());
                let name = names.iter().find(|(f, _)| *f == folder).map(|(_, n)| n.clone());
                let connected = self.setup.bridge.connected_in(&folder);
                let mut entry = json!({
                    "name": name,
                    "connected": connected,
                    "profileVerified": check.is_some_and(|c| c.verified),
                    "lastError": check.and_then(|c| c.last_error.clone()),
                });
                if let Some(c) = check
                    && let Some(stale) = &c.stale_bridge
                {
                    let plan = self.reload_plan(&folder, &c.reload);
                    entry["staleBridge"] = Value::String(format!("{stale} {}", plan.advice()));
                }
                entry["bridgeUpdate"] = self.bridge_update(&folder, connected, check);
                o.insert(folder.clone(), entry);
            }
            m.insert("otherProfiles".into(), Value::Object(o));
        }
        m.insert("connectionPolicy".into(), Value::String(CONNECTION_POLICY.to_owned()));
        if let Some(Value::Object(q)) = &st.quiet {
            m.insert("quietDebugging".into(), Value::Object(Engine::quiet_status(q)));
        }
        m
    }

    fn verify(&self, profile: &Profile) -> ProfileCheck {
        let check = self.profile_check(profile)();
        Self::check_mut(&mut self.st(), profile).record(check)
    }

    /// `require_browser`'s check, on tokio's blocking pool. It reads every file of the installed extension
    /// (up to 64 MiB), and a virus scanner can hold each one open; on one of `serve`'s two workers
    /// (`mode::SERVICE_WORKERS`) that would stall the bridge and every other client's call.
    async fn verify_off_workers(&self, profile: &Profile) -> ProfileCheck {
        let check = tokio::task::spawn_blocking(self.profile_check(profile)).await.unwrap_or_else(|e| {
            ProfileCheck::Failed { final_: true, error: format!("Chrome profile check failed: {e}") }
        });
        Self::check_mut(&mut self.st(), profile).record(check)
    }

    /// Chrome writes a just-installed bridge's entry (Store or unpacked) after the hello. During setup
    /// the only calls may be status reads, which do not run `require_browser`'s retry loop. Back off
    /// while Chrome has yet to write the entry, keeping status itself independent of the file checks.
    fn retry_pending_check(&self, profile: Profile, mut pending: String) {
        let Some(link) = self.bridge().link_id_in(&profile) else { return };
        let weak = self.me.clone();
        tokio::spawn(async move {
            let mut delay = std::time::Duration::from_secs(1);
            loop {
                tokio::time::sleep(delay).await;
                let Some(engine) = weak.upgrade() else { return };
                if engine.bridge().link_id_in(&profile) != Some(link) {
                    return;
                }
                let Ok(check) = tokio::task::spawn_blocking(engine.profile_check(&profile)).await else {
                    return;
                };
                // A new link or a browser call may have superseded this check while it read the files.
                let mut st = engine.st();
                let c = Self::check_mut(&mut st, &profile);
                if engine.bridge().link_id_in(&profile) != Some(link)
                    || c.last_error.as_ref() != Some(&pending)
                {
                    return;
                }
                // Still pending, perhaps for another reason: listed now, but without its folder.
                let ProfileCheck::Failed { final_: false, error } = c.record(check) else { return };
                pending = error;
                delay = (delay * 2).min(std::time::Duration::from_secs(30));
            }
        });
    }

    /// The bridge connects by itself; a cold service gives Chrome a moment to relaunch the host. Another
    /// allowed profile that is closed is started ([`Engine::link_up`]).
    pub(crate) async fn require_browser(&self, profile: &Profile) -> EngineResult<()> {
        let result = async {
            if self.closing() {
                return Err(EngineError(quiet::RESTARTING.to_owned()));
            }
            // A bridge being reloaded is waited for, not reported down (`reload`).
            self.wait_reload(profile).await?;
            self.link_up(profile).await?;
            let timed = || async {
                let at = std::time::Instant::now();
                let check = self.verify_off_workers(profile).await;
                (check, at.elapsed())
            };
            let (mut check, mut took) = timed().await;
            // Chrome records a just-loaded extension in Preferences on a timer (about 10 s).
            let end = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            while let ProfileCheck::Failed { final_: false, .. } = check {
                if tokio::time::Instant::now() >= end {
                    break;
                }
                tokio::time::sleep(recheck_gap(took)).await;
                (check, took) = timed().await;
            }
            match check {
                ProfileCheck::Ok => Ok(()),
                ProfileCheck::Failed { error, .. } => Err(EngineError(error)),
            }
        }
        .await;
        // `status` keeps the error, but not one that is over with the restart.
        if let Err(e) = &result
            && e.0 != quiet::RESTARTING
        {
            Engine::check_mut(&mut self.st(), profile).last_error = Some(e.0.clone());
        }
        result
    }

    pub(crate) fn chrome_executable(&self) -> Option<PathBuf> {
        self.setup.config.chrome_executable.clone()
    }

    /// [`PageService::ready`]: the browser wait a call starts with, run before it queues, for the profile
    /// it names. `connect`, `tabs` and `attach` start with it; `open` after its url, mode and profile
    /// checks, and not for an isolated-headless page, which needs no bridge. The call runs it once more in
    /// its turn: no wait unless the link dropped in between, but the profile check reads and hashes the
    /// files again. A bad `profile` is left for the call to report.
    pub(crate) async fn ready_for(&self, method: EngineMethod, args: &Value) -> EngineResult<()> {
        let target = match method {
            EngineMethod::Connect | EngineMethod::Tabs | EngineMethod::Attach => self.target(args).ok(),
            EngineMethod::Open => Self::open_args(args)
                .ok()
                .filter(|(_, mode)| mode != "isolated-headless")
                .and_then(|(_, mode)| self.open_target(args, &mode).ok()),
            _ => None,
        };
        match target {
            Some(t) => self.require_browser(&t.profile).await,
            None => Ok(()),
        }
    }
}

/// The wait before the next profile re-check, after one that took `took`. A re-check of unchanged files
/// reuses their parse (`bridge::settings`), so it comes every 250 ms and the connect ends soon after
/// Chrome's commit. One that took longer than 15 ms (a CPU without SHA instructions hashes about as
/// slowly as it parses, or very large Preferences) waits the 1 s it did before. The threshold is absolute,
/// so the bound is too: at most 15 ms of every 265 ms, under 6% of one core and under 1 s of CPU, and only
/// while a connect waits for Chrome's commit. Relative to main it can be 4 to 6x: a CPU without SHA
/// instructions and small Preferences (a check of 8 to 12 ms, against main's 6 to 10 ms once a second)
/// takes the 250 ms gap too (perf-ops-11).
pub(crate) fn recheck_gap(took: std::time::Duration) -> std::time::Duration {
    std::time::Duration::from_millis(if took <= std::time::Duration::from_millis(15) { 250 } else { 1000 })
}

/// The engine the service runs: the platform's window control (or none, in a test build that asks for
/// it with `PHANTAB_TEST_WINDOWS=none`).
#[must_use]
pub fn from_setup(setup: EngineSetup) -> Arc<Engine> {
    #[allow(unused_mut, reason = "only test builds change the defaults")]
    let mut windows = phantab_window::platform();
    #[allow(unused_mut, reason = "only test builds change the defaults")]
    let mut options = crate::signin::Options::default();
    #[cfg(feature = "test-seams")]
    {
        if std::env::var("PHANTAB_TEST_WINDOWS").as_deref() == Ok("none") {
            windows = Arc::new(phantab_window::Noop);
        }
        if std::env::var("PHANTAB_TEST_ALLOW_LOOPBACK").as_deref() == Ok("1") {
            options = options.with_loopback(true);
        }
    }
    Engine::new(setup, windows, options)
}

#[async_trait]
impl PageService for Engine {
    /// Every answer passes [`Engine::redacted`].
    async fn call(&self, method: EngineMethod, args: Value, client: &str) -> EngineResult {
        let result = self.call_raw(method, args, client).await;
        self.note_failed(method, &result);
        self.redacted(result, matches!(method, EngineMethod::Screenshot | EngineMethod::ScreenshotMasked))
    }

    async fn ready(&self, method: EngineMethod, args: &Value) -> EngineResult<()> {
        let result = self.ready_for(method, args).await;
        self.redacted(result.map(|()| Value::Null), false).map(|_| ())
    }

    async fn open_dashboard(&self) -> EngineResult {
        self.launch_dashboard().await
    }

    fn panel_owner(&self, token: &str, owner: Option<&str>) -> bool {
        self.panel_owner(token, owner)
    }

    async fn dashboard(&self, key: &str, action: &str, request: &str) -> EngineResult {
        self.dashboard_call(key, action, request).await
    }

    async fn viewer(&self, token: &str, action: Option<&str>, args: Value, remote: bool) -> EngineResult {
        if !remote && token.starts_with("panel-") {
            let result = self.viewer_call(token, action, &args, false).await;
            if result.is_ok() && action == Some("pointer") {
                self.track_panel_press(token, &args);
            }
            return result;
        }
        self.viewer_call(token, action, &args, remote).await
    }

    fn viewer_known(&self, token: &str, remote: bool) -> bool {
        self.viewer_page(token, remote).is_some()
    }

    async fn preview(
        &self,
        key: &str,
        request: &str,
        expanded: bool,
    ) -> EngineResult<tokio::sync::mpsc::Receiver<bytes::Bytes>> {
        self.observe(key, request, expanded).await
    }

    async fn viewer_stream(
        &self,
        token: &str,
        args: Value,
        remote: bool,
    ) -> EngineResult<tokio::sync::mpsc::Receiver<bytes::Bytes>> {
        self.viewer_stream(token, &args, remote).await
    }

    async fn check_wait(&self, watch: &str, handoff: bool) -> Value {
        let result = self.wait_watch(watch, handoff).await;
        self.redacted(result, false)
    }

    async fn restart_quiet(&self) -> EngineResult {
        let result = Engine::restart_quiet(self).await;
        self.redacted(result, false)
    }

    async fn release(&self, client: &str) -> EngineResult {
        if self.handed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(EngineError(crate::engine_api::HANDING_OVER.to_owned()));
        }
        self.restored().await;
        let result = self.release_all(client).await;
        self.redacted(result, false)
    }

    async fn dispose(&self) -> EngineResult<()> {
        self.dispose_all().await
    }

    fn event_log(&self) -> Option<&crate::event_log::EventLog> {
        Some(&self.log)
    }

    fn status(&self) -> Map<String, Value> {
        self.redacted(self.status_map(), false)
    }

    fn active_pages(&self) -> usize {
        self.st().records.len()
    }

    async fn handover_out(&self, clients: Vec<(String, std::time::Duration)>) -> EngineResult {
        let result = Engine::handover_out(self, clients).await;
        self.redacted(result, false)
    }

    fn take_handover(&self) -> Vec<(String, std::time::Duration)> {
        Engine::take_handover(self)
    }

    fn stop_refusal(&self) -> Option<&'static str> {
        self.closing().then_some(quiet::RESTARTING)
    }

    fn remaining_pages(&self) -> Vec<(String, bool)> {
        // Cloned first, as `pages` does: a record is never locked while the state is.
        let records = self.st().records.clone();
        records.iter().map(|r| (r.id.clone(), r.lock().orphaned)).collect()
    }
}

impl Engine {
    /// Notes a sign-in, a sign-up or a saved key that answered `failed`, with its reason: such a call ends in
    /// an answer, not an error, so nothing else in the log tells it from one that worked. The reason is one of
    /// the label's fixed words (THREAT-MODEL SR-39), and the line says nothing else.
    fn note_failed(&self, method: EngineMethod, result: &EngineResult) {
        if !matches!(
            method,
            EngineMethod::SignIn
                | EngineMethod::SignInPasskey
                | EngineMethod::SignUp
                | EngineMethod::SaveAuthenticator
        ) {
            return;
        }
        if let Ok(answer) = result
            && answer["status"] == "failed"
        {
            let reason = answer["reason"].as_str().unwrap_or("error");
            self.log.note(&format!("call {} answered failed: {reason}", method.name()));
        }
    }

    /// [`PageService::call`] before its redaction.
    async fn call_raw(&self, method: EngineMethod, args: Value, client: &str) -> EngineResult {
        if self.handed.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(EngineError(crate::engine_api::HANDING_OVER.to_owned()));
        }
        // A handover's pages first, so a call finds the page it had.
        self.restored().await;
        if matches!(
            method,
            EngineMethod::Evaluate
                | EngineMethod::Console
                | EngineMethod::Network
                | EngineMethod::Emulate
                | EngineMethod::Trace
        ) {
            devtools::require(&self.setup.config, method)?;
        }
        match method {
            EngineMethod::Pages => Ok(self.pages(client)),
            EngineMethod::Connect => {
                let profile = self.target(&args)?.profile;
                self.require_browser(&profile).await?;
                Ok(Value::Object(self.status_map()))
            }
            EngineMethod::Open => self.open(client, &args).await,
            EngineMethod::Tabs => self.tabs(&args).await,
            EngineMethod::Attach => self.attach(client, &args).await,
            EngineMethod::Snapshot => self.snapshot(client, &args).await,
            EngineMethod::Act => self.act(client, &args, false).await,
            EngineMethod::FollowClick => self.act(client, &args, true).await,
            EngineMethod::Show => self.show(client, &args).await,
            EngineMethod::Resume => self.resume(client, &args).await,
            EngineMethod::Close => self.close(client, &args).await,
            EngineMethod::Screenshot => self.screenshot(client, &args, false).await,
            EngineMethod::ScreenshotMasked => self.screenshot(client, &args, true).await,
            EngineMethod::Wait => self.wait(client, &args).await,
            EngineMethod::SignIn => crate::signin::sign_in(self, client, &args).await,
            EngineMethod::SignInPasskey => {
                let mut args = args;
                let object =
                    args.as_object_mut().ok_or_else(|| EngineError("Expected sign-in arguments.".into()))?;
                object.insert("passkeyOnly".into(), Value::Bool(true));
                crate::signin::sign_in(self, client, &args).await
            }
            EngineMethod::SignUp => crate::signin::sign_up(self, client, &args).await,
            EngineMethod::SaveAuthenticator => crate::signin::save_authenticator(self, client, &args).await,
            EngineMethod::Evaluate => self.evaluate(client, &args).await,
            EngineMethod::Console => self.console(client, &args).await,
            EngineMethod::Network => self.network(client, &args).await,
            EngineMethod::Emulate => self.emulate(client, &args).await,
            EngineMethod::Trace => self.trace(client, &args).await,
        }
    }
}
