//! A record's life: `record`, `watch`, `forget`, `ended`, `detach`, `recover` and the `cdp` wrapper.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt as _;
use phantab_cdp::{CdpError, OFF_LIMITS, Page};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::read::Abort;
use super::record::{Detached, Fields, Place, Rec, RecState};
use super::relay::{Linked, fire};
use super::{Engine, PAGE_TEXT_LIMIT, RELOAD, cut};
use crate::bridge::{BridgeError, ForeignPage, Profile, TabId};
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{js_string, truthy, uuid_v4};

/// A password manager adds up to two frames per page load.
pub(crate) const RECOVERIES_PER_MINUTE: usize = 6;
const MINUTE: Duration = Duration::from_secs(60);

/// What a call on a page handed to its owner with no debugger attached answers.
pub(crate) const HANDED: &str = "Page is with the owner, detached so the site sees an ordinary tab. Wait for handback (browser_wait {verification: true} for a check, else the owner's word), then browser_resume.";
/// What an agent's read of a page its owner uses in Phantab Live answers.
pub(crate) const IN_LIVE: &str = "Page is with the owner in Phantab Live. Wait for handback (browser_wait {verification: true} for a check, else the owner's word), then browser_resume.";
/// The detach a hand-back re-attaches from, named in its errors.
pub(crate) const HANDED_BACK: &str = "The page was with its owner, with no debugger attached.";

/// What to do with a hidden page that stays detached. Showing it needs no debugger, so it works while another
/// extension's frame keeps phantab off the tab, and the owner gets the tab as it is: a sign-in half done
/// there goes on, where closing the page would end it.
pub(crate) const SHOW_IT: &str = "or call browser_show on this pageId: it works while the page is detached, and gives the owner this same tab as it is, to go on there or to close what is in the way. Closing the page loses what is in it.";

/// How long a failed call waits for Chrome to report a detach that may have caused it.
const DETACH_REPORT: Duration = Duration::from_millis(500);

/// The same once Chrome has refused a command for it: the report is on its way, and only a busy PC holds it up
/// this long.
const DETACH_SURE: Duration = Duration::from_secs(3);

/// How often the extension hears that a page is in use while a call waits on it (`Engine::awake`): sooner than
/// it puts an unused page to rest (`REST_AFTER` in extension/src/background.ts).
const USED_EVERY: Duration = Duration::from_secs(2);

async fn sleep_ms(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// How long a re-attach that gave the page its focus back waits for the menu that may open for it. Longer
/// than `focus::MENU_OPENS`, as the menu starts on a page that has only just been attached to.
const FOCUS_MENU_MS: u64 = 120;

/// How a call passed to [`Engine::cdp`] failed.
#[derive(Debug)]
pub(crate) enum Failed {
    /// No detach can have caused it: an argument the call refused before or without sending anything, or
    /// the page's own answer (a reply carries it, so the page was attached when it gave it).
    Settled(EngineError),
    /// Anything else, which a detach Chrome has yet to report may have caused.
    Unsure(EngineError),
}

impl From<EngineError> for Failed {
    fn from(e: EngineError) -> Self {
        Failed::Unsure(e)
    }
}

/// A page function that threw answered over an attached session; every other CDP failure may be a detach.
impl From<CdpError> for Failed {
    fn from(e: CdpError) -> Self {
        if matches!(e, CdpError::Evaluation { .. }) {
            Failed::Settled(e.into())
        } else {
            Failed::Unsure(e.into())
        }
    }
}

impl From<Failed> for EngineError {
    fn from(f: Failed) -> Self {
        match f {
            Failed::Settled(e) | Failed::Unsure(e) => e,
        }
    }
}

/// Why a re-attach found no page, and what to do: a hand-off names no other extension, a hidden page's
/// guard says what it saw, and a page the owner can see is theirs to clear. With no other extension's frame
/// seen there, a menu is only the likeliest cause, so the re-attach's own error is given too. A hidden page
/// can be shown ([`SHOW_IT`]).
fn unattached(d: &Detached, hidden: bool, error: Option<&str>, scan: Option<String>) -> String {
    let error = error.unwrap_or("undefined");
    let theirs = d.name.as_ref().map(|name| format!("{name}'s {}", d.menu));
    if d.handoff {
        let or = if hidden { SHOW_IT } else { "or close the page." };
        format!("re-attaching failed ({error}). Retry, {or}")
    } else if hidden {
        let theirs = theirs.as_deref().unwrap_or("another extension's frame");
        let scan = scan.map(|s| format!("; looking for {theirs} failed in {s}")).unwrap_or_default();
        format!("re-attaching failed ({error}){scan}. Retry, {SHOW_IT}")
    } else if let Some(theirs) = theirs {
        format!("click elsewhere in that tab to close {theirs} (or turn it off for this site), then retry.")
    } else {
        format!(
            "re-attaching failed ({error}). Another extension's menu, such as a password manager's, may be open in that tab: click elsewhere in it, then retry."
        )
    }
}

/// What keeps detaching the page, and what clearing it is called. They name another extension only where
/// one was seen: a hand-off had none behind it.
fn blamed(d: &Detached) -> (String, String) {
    let Some(name) = &d.name else {
        return ("the page keeps detaching".to_owned(), "clearing the page for the re-attach".to_owned());
    };
    let menu = d.menu;
    (format!("{name}'s {menu} keeps coming back"), format!("removing {name}'s {menu}"))
}

impl Engine {
    pub(crate) fn alive(&self, r: &Arc<Rec>) -> bool {
        self.st().records.iter().any(|x| Arc::ptr_eq(x, r))
    }

    pub(crate) fn find(&self, id: &str) -> Option<Arc<Rec>> {
        self.st().records.iter().find(|r| r.id == id).cloned()
    }

    /// `record(page, owner, fields)`.
    pub(crate) fn record(&self, page: Page, owner: &str, fields: Fields) -> EngineResult<Arc<Rec>> {
        let id = uuid_v4().map_err(|e| EngineError(e.to_string()))?;
        let watched = page.clone();
        let r = Arc::new(Rec::new(id, self.me.clone(), page, owner.to_owned(), fields));
        self.st().records.push(Arc::clone(&r));
        self.watch(&r, &watched, 0);
        Ok(r)
    }

    /// Only the record's current, attached page ends it; a page replaced by a re-attach does not.
    pub(crate) fn watch(&self, r: &Arc<Rec>, page: &Page, generation: u64) {
        let mut closed = page.closed();
        let engine = self.me.clone();
        let r = Arc::clone(r);
        tokio::spawn(async move {
            let live = closed.wait_for(Option::is_some).await.is_ok_and(|c| c.as_deref() == Some(OFF_LIMITS));
            let Some(engine) = engine.upgrade() else { return };
            let current = {
                let s = r.lock();
                s.generation == generation && s.detached.is_none()
            };
            if current && engine.alive(&r) {
                if live { engine.ended_on_live(&r) } else { engine.forget(&r.id) }
            }
        });
    }

    /// `forget(id)`: drops the record, its leases and viewer token, and ends its page and calls.
    pub(crate) fn forget(&self, id: &str) {
        let r = {
            let mut st = self.st();
            let Some(i) = st.records.iter().position(|r| r.id == id) else { return };
            let r = st.records.remove(i);
            for (_, ids) in &mut st.origins {
                ids.retain(|x| x != id);
            }
            st.origins.retain(|(_, ids)| !ids.is_empty());
            st.viewers.retain(|v| v.page != id);
            r
        };
        // A hand-off's watch ends with its page, at once (`handoff-wait` hears `closed`).
        Self::end_wake(&r, super::handoff_wake::WakeState::Closed);
        // A trace never outlives its page (THREAT-MODEL SR-91).
        self.drop_trace(id);
        if r.is_isolated() {
            self.echo_page_gone(id);
            self.marks_page_gone(id);
        }
        let (link, calls) = {
            let mut s = r.lock();
            (s.link.take(), std::mem::take(&mut s.calls))
        };
        if let Some(link) = link {
            self.close_link(&link);
        }
        for (_, call) in calls {
            let _ = call.send(true);
        }
    }

    /// `ended(r, closeHidden)`: a hidden agent window nobody can see is closed with its page (else it
    /// lingers as an unassigned tab).
    pub(crate) fn ended(&self, r: &Arc<Rec>, close_hidden: bool) {
        let (route, tab) = {
            let mut s = r.lock();
            s.closed = true;
            (s.link.clone(), s.tab_id)
        };
        if let Some(link) = route {
            self.close_route(&link.profile, link.tab, link.route, false);
        }
        if close_hidden
            && r.hidden_workspace()
            && let Some(tab) = tab
        {
            let bridge = Arc::clone(self.bridge());
            let profile = r.profile.clone();
            fire(async move {
                let _ = bridge.op_in(&profile, "closeTab", json!({ "tabId": tab })).await;
            });
        }
        self.forget(&r.id);
    }

    /// A page that reached Live ends (SR-105). Its tab is still there: one nobody can see is closed, any
    /// other stays the owner's, with no debugger.
    pub(super) fn ended_on_live(&self, r: &Arc<Rec>) {
        if r.hidden_workspace() { self.ended(r, true) } else { self.forget(&r.id) }
    }

    /// `detach(r, message, foreign)`: keeps the record, detached, for its next call to re-attach. Fails
    /// waits and navigations in flight now instead of after their timeouts.
    pub(crate) fn detach(&self, r: &Arc<Rec>, message: &str, foreign: Option<&ForeignPage>) {
        let name = foreign.map(|f| self.extension_name(&r.profile, &f.id));
        let menu = if foreign.is_some_and(|f| f.url.ends_with("/overlay/menu.html")) {
            "autofill menu"
        } else {
            "frame"
        };
        let (link, calls) = {
            let mut s = r.lock();
            s.detached = Some(Detached {
                message: message.to_owned(),
                at: Instant::now(),
                name,
                handoff: false,
                menu,
            });
            s.detaches += 1;
            // Chrome ends a debugging session's emulation with it; a recovered page starts with none.
            s.emulation.clear();
            (s.link.take(), std::mem::take(&mut s.calls))
        };
        if let Some(link) = link {
            self.close_link(&link);
        }
        for (_, call) in calls {
            let _ = call.send(true);
        }
        // Never the extension's ID or name: the page in the tab chooses the address it frames (SR-32).
        let seen = if foreign.is_some() {
            format!("another extension's {menu} was in its tab")
        } else {
            "no other extension's frame was seen in its tab".to_owned()
        };
        self.log.note(&format!(
            "page detached{} by Chrome (target_closed): {seen}; its next call re-attaches it",
            super::log_profile(&r.profile)
        ));
        // Last, so a woken call finds the old route closed and the calls in flight failed. The bridge's
        // `detach` op for that route is only fired (`close_route`), and an `attach` sent before it would
        // be detached by it. This relies on `recover_once` awaiting before it attaches (a 1 s sleep for a
        // tab the owner sees, the `clearForeignFrames` round trip for a hidden one): keep an await there.
        r.detached_event.notify_waiters();
    }

    /// Hands the page to its owner with the debugger detached, so the site sees an ordinary tab while a
    /// person uses it (THREAT-MODEL SR-69). It changes nothing a page could use to pass a check: the owner
    /// still answers every check. Until [`Self::hand_back`] re-attaches it, every read is refused
    /// ([`HANDED`]) and a check is watched through the extension's `lookQuiet`. Chrome ends the session's
    /// emulation with it, so the page comes back with none, as after any detach.
    ///
    /// Left attached: a page in Phantab's own browser (it has no ordinary tab to become), a passkey
    /// hand-off (its watcher reads Chrome's `WebAuthn` state), a page with a remote viewer, which
    /// streams it through the debugger, and a check the extension's quiet read could not see
    /// ([`super::verify::quiet_blind`]).
    pub(crate) async fn hand_to_owner(&self, r: &Arc<Rec>) {
        let skip = {
            let s = r.lock();
            s.isolated.is_some()
                || !s.paused
                || s.handed
                || s.closed
                || s.tab_id.is_none()
                || s.verification.as_ref().is_some_and(|v| v.passkey.is_some())
                || s.verification.as_ref().is_some_and(|v| v.current().live())
                    && super::verify::quiet_blind(&s.page)
        } || self.st().viewers.iter().any(|v| v.page == r.id && v.remote);
        if skip {
            return;
        }
        // A trace never outlives its session (THREAT-MODEL SR-91), and a re-attach still running would
        // attach again after this detach.
        self.stop_trace_of(&r.id).await;
        Self::settle_recovery(r).await;
        let (link, calls, tab) = {
            let mut s = r.lock();
            s.handed = true;
            s.place = Place::Unset;
            s.detached = Some(Detached {
                message: HANDED_BACK.to_owned(),
                at: Instant::now(),
                name: None,
                handoff: true,
                menu: "frame",
            });
            s.detaches += 1;
            s.emulation.clear();
            (s.link.take(), std::mem::take(&mut s.calls), s.tab_id)
        };
        // The route ends here and the detach is awaited below, so a hand-back's attach always comes after it.
        if let Some(link) = link {
            self.close_route(&link.profile, link.tab, link.route, false);
        }
        for (_, call) in calls {
            let _ = call.send(true);
        }
        r.detached_event.notify_waiters();
        let Some(tab) = tab else { return };
        // A tab Chrome already detached (another extension's page in it) is still marked handed.
        if let Err(e) =
            self.bridge().op_in(&r.profile, "detach", json!({ "tabId": tab, "handed": true })).await
        {
            tracing::info!(page = %r.id, error = %e, "hand-off detach");
        }
    }

    /// Whether the page is with its owner with no debugger attached ([`Self::hand_to_owner`]).
    pub(crate) fn handed(r: &Rec) -> bool {
        r.lock().handed
    }

    /// Waits for the report of a detach after `seen`, waking on the detach itself: up to [`DETACH_REPORT`],
    /// or [`DETACH_SURE`] where `e` is Chrome saying that it is detached.
    async fn await_detach(r: &Arc<Rec>, seen: u64, e: &EngineError) {
        let sure = e.0.contains("Debugger is not attached to the tab");
        let end = Instant::now() + if sure { DETACH_SURE } else { DETACH_REPORT };
        loop {
            let event = r.detached_event.notified();
            tokio::pin!(event);
            // Registered before the check, so a detach between the two still wakes it.
            event.as_mut().enable();
            if r.lock().detaches != seen || tokio::time::timeout_at(end, event).await.is_err() {
                return;
            }
        }
    }

    /// Viewport and focus emulation every agent workspace page needs, on open, after a re-attach and at
    /// handback.
    pub(crate) async fn prepare(page: &Page) -> EngineResult<()> {
        // Sent together: neither depends on the other, and Chrome runs a session's commands in the
        // order sent. The viewport's error is still the one reported when both fail.
        let (viewport, focus) =
            futures_util::future::join(page.set_viewport(Some((1280, 900))), page.emulate_focus(true)).await;
        viewport?;
        focus?;
        Ok(())
    }

    /// Waits for a re-attach in progress, ignoring how it ended.
    pub(crate) async fn settle_recovery(r: &Arc<Rec>) {
        let running = r.lock().recovering.clone();
        if let Some(running) = running {
            let _ = running.await;
        }
    }

    /// `recover(r)`: re-attaches a detached record, decided at call time; one re-attach at a time.
    pub(crate) async fn recover(&self, r: &Arc<Rec>) -> EngineResult<()> {
        let running = {
            let mut s = r.lock();
            if s.handed {
                return Err(EngineError(HANDED.to_owned()));
            }
            if s.detached.is_none() {
                return Ok(());
            }
            if let Some(running) = &s.recovering {
                running.clone()
            } else {
                let Some(engine) = self.arc() else {
                    return Err(EngineError("The page has since ended.".into()));
                };
                let rec = Arc::clone(r);
                let fut = async move {
                    let out = engine.recover_once(&rec).await;
                    rec.lock().recovering = None;
                    out
                }
                .boxed()
                .shared();
                s.recovering = Some(fut.clone());
                fut
            }
        };
        running.await.map_err(EngineError)
    }

    /// Prepares a re-attached hidden page, which gives it its focus back. After another extension's page
    /// (`menu`), the menu that may open for that focus cuts the page again: waited for here, so the failure is
    /// this attach's, and the next one finds it gone.
    async fn prepare_again(r: &Rec, page: &Page, menu: bool) -> EngineResult<()> {
        Self::prepare(page).await?;
        if menu {
            sleep_ms(FOCUS_MENU_MS).await;
            // Shown meanwhile: the page is the owner's to look at, and keeps its own size and focus.
            if r.hidden_workspace() {
                Self::prepare(page).await?;
            }
        }
        Ok(())
    }

    // Hidden agent windows lose the other extension's frames first; a tab the owner can see is never
    // changed.
    async fn recover_once(&self, r: &Arc<Rec>) -> Result<(), String> {
        let Some(why) = r.lock().detached.clone() else { return Ok(()) };
        let message = &why.message;
        let (again, sweep) = blamed(&why);
        let hidden = r.hidden_workspace();
        let tab = r.lock().tab_id;
        // An attach right after the detach gets in before the other extension's page has loaded and
        // leaves a half-attached page; a second later Chrome refuses it while the page is there. This
        // await, and the hidden page's `clearForeignFrames` below, also let `detach()`'s fired `detach`
        // op go first.
        if !hidden {
            tokio::time::sleep_until(why.at + Duration::from_secs(1)).await;
        }
        let stuck = |fix: &str| format!("{message} The page is still detached: {fix}");
        if hidden {
            let now = Instant::now();
            let mut s = r.lock();
            s.recoveries.retain(|t| now.duration_since(*t) < MINUTE);
            if s.recoveries.len() >= RECOVERIES_PER_MINUTE {
                return Err(stuck(&format!(
                    "{again} ({RECOVERIES_PER_MINUTE} re-attaches this minute). Retry in a minute, {SHOW_IT}"
                )));
            }
            s.recoveries.push(now);
        }
        let Some(tab) = tab else {
            return Err(stuck("re-attaching failed (no tab). Retry, or close the page."));
        };
        // A hidden page's focus comes back with prepare, and a menu opened for it detaches once more: the
        // pass outlasts that menu before the page counts as attached, and the next finds it gone.
        let mut p: Option<Linked> = None;
        let mut error: Option<String> = None;
        let mut scan: Option<String> = None;
        // The sweep got no answer: Chrome answers it only once every frame has run it, so on a busy PC one
        // slow frame holds it up. The attach is tried all the same, once, as Chrome may well allow it.
        let mut unswept = String::new();
        for i in 0..(if hidden { 3 } else { 1 }) {
            if p.is_some() || !unswept.is_empty() {
                break;
            }
            if i > 0 {
                sleep_ms(300).await;
            }
            if !self.alive(r) {
                break;
            }
            if hidden {
                match self.bridge().op_in(&r.profile, "clearForeignFrames", json!({ "tabId": tab })).await {
                    Ok(v) => {
                        scan = v
                            .get("errors")
                            .and_then(|e| e.get(0))
                            .filter(|e| truthy(e))
                            // The extension's words for a failure inside the page (SR-32).
                            .map(|e| cut(&js_string(Some(e)), PAGE_TEXT_LIMIT));
                    }
                    Err(e @ BridgeError::Timeout { .. }) => unswept = format!("{sweep} failed: {e} Then "),
                    Err(e) => {
                        let e = e.to_string();
                        return Err(stuck(&if e.contains("Unknown bridge operation") {
                            RELOAD.to_owned()
                        } else {
                            format!("{sweep} failed: {e}")
                        }));
                    }
                }
            }
            match self.page_for(&r.profile, tab, r.workspace()).await {
                Ok(linked) => p = Some(linked),
                Err(e) => error = Some(e.0),
            }
            if let Some(linked) = &p
                && hidden
            {
                // A detach ends the screencast that keeps a hidden window rendering.
                let _ = self.bridge().op_in(&r.profile, "keepRendering", json!({ "tabId": tab })).await;
                // The last pass does not look: a menu that opens on every focus would keep the page detached
                // for good, and a quick read can still get in before it.
                let ready = Self::prepare_again(r, &linked.page, why.name.is_some() && i < 2).await;
                if let Err(e) = ready {
                    error = Some(e.0);
                    self.close_link(&linked.link);
                    p = None;
                }
            }
            // It went there while no debugger watched it.
            if error.as_deref().is_some_and(|e| e.contains(OFF_LIMITS)) {
                self.ended_on_live(r);
                return Err(OFF_LIMITS.to_owned());
            }
        }
        if !self.alive(r) {
            if let Some(linked) = p {
                self.close_link(&linked.link);
            }
            return Err(format!("{message} The page has since ended."));
        }
        let Some(linked) = p else {
            return Err(stuck(&(unswept + &unattached(&why, hidden, error.as_deref(), scan))));
        };
        let generation = {
            let mut s = r.lock();
            s.page = linked.page.clone();
            s.link = Some(linked.link);
            s.detached = None;
            s.generation += 1;
            s.generation
        };
        self.watch(r, &linked.page, generation);
        Ok(())
    }

    /// Runs `work`, which waits on `tab`'s page, with the page drawing throughout. A hidden page rests while
    /// nothing is sent to it, and a page that moves on by its frames would then not get to what is waited for.
    pub(crate) async fn awake<T>(
        &self,
        profile: &Profile,
        tab: Option<TabId>,
        work: impl Future<Output = T>,
    ) -> T {
        let Some(tab) = tab else { return work.await };
        tokio::select! {
            biased;
            out = work => out,
            () = self.keep_used(profile, tab) => unreachable!("it never ends"),
        }
    }

    /// Says every [`USED_EVERY`] that `tab` is in use, until dropped.
    pub(crate) async fn keep_used(&self, profile: &Profile, tab: TabId) {
        loop {
            tokio::time::sleep(USED_EVERY).await;
            // An extension not yet reloaded refuses it, and needs none of it.
            let _ = self.bridge().op_in(profile, "used", json!({ "tabId": tab })).await;
        }
    }

    /// `cdp(r, fn, action)`: runs `f` on the record's current page, re-attaching first when detached. A
    /// detach during `f` re-attaches. A read (`action` `None`) then runs once more, so a password manager's
    /// menu costs an agent nothing; an action fails with what happened and is never replayed, since it may
    /// have landed (SR-35). Chrome fails a command a moment before it reports the detach, so an
    /// [`Failed::Unsure`] failure waits for that report, up to 500 ms, or 3 s where Chrome said
    /// the debugger is not attached; a [`Failed::Settled`] one acts only
    /// on a detach already reported.
    pub(crate) async fn cdp<T, E, F, Fut>(&self, r: &Arc<Rec>, action: Option<&str>, f: F) -> EngineResult<T>
    where
        F: Fn(Page, Abort) -> Fut,
        Fut: Future<Output = Result<T, E>>,
        E: Into<Failed>,
    {
        let was_live = r.lock().in_live();
        // The owner took the page in Live during the read, its re-attach included.
        let taken = |s: &RecState| action.is_none() && !was_live && s.in_live();
        Self::settle_recovery(r).await;
        self.recover(r).await?;
        let mut again = action.is_none();
        loop {
            let (tx, rx) = watch::channel(false);
            let (seen, key, page, tab) = {
                let mut s = r.lock();
                if taken(&s) {
                    return Err(EngineError(IN_LIVE.to_owned()));
                }
                s.next_call += 1;
                let key = s.next_call;
                s.calls.insert(key, tx);
                (s.detaches, key, s.page.clone(), s.tab_id)
            };
            let closed = page.closed();
            let result = self.awake(&r.profile, tab, Box::pin(f(page, rx))).await;
            r.lock().calls.remove(&key);
            // What it read may be Live's (SR-105).
            if closed.borrow().as_deref() == Some(OFF_LIMITS) {
                return Err(EngineError(OFF_LIMITS.to_owned()));
            }
            if taken(&r.lock()) {
                return Err(EngineError(IN_LIVE.to_owned()));
            }
            let e = match result.map_err(Into::into) {
                Ok(v) => return Ok(v),
                Err(Failed::Settled(e)) => e,
                Err(Failed::Unsure(e)) => {
                    Self::await_detach(r, seen, &e).await;
                    e
                }
            };
            let still = r.lock().detaches == seen;
            if still || !self.alive(r) {
                return Err(e);
            }
            let detached = r.lock().detached.as_ref().map(|d| d.message.clone());
            let message = detached.unwrap_or_else(|| {
                js_string(self.st().last_disconnect.as_ref().and_then(|d| d.get("reason")))
            });
            let (attached, outcome) = match self.recover(r).await {
                Ok(()) => (true, format!("{message} The page was re-attached as the same pageId.")),
                Err(f) => (false, f.0),
            };
            if again && attached {
                again = false;
                continue;
            }
            let suffix = action
                .map(|a| format!(" The {a} may or may not have taken effect: snapshot before repeating it."))
                .unwrap_or_default();
            return Err(EngineError(outcome + &suffix));
        }
    }

    /// `closeTab(r)`.
    pub(crate) async fn close_tab(&self, r: &Arc<Rec>) -> EngineResult<()> {
        let (closed, tab, page) = {
            let s = r.lock();
            (s.closed, s.tab_id, s.page.clone())
        };
        if closed {
            return Ok(());
        }
        match tab {
            None => Ok(page.close().await?),
            Some(tab) => {
                let _ = self.bridge().op_in(&r.profile, "closeTab", json!({ "tabId": tab })).await;
                Ok(())
            }
        }
    }

    /// `describe(r)`.
    pub(crate) fn describe(r: &Rec) -> serde_json::Map<String, Value> {
        let s = r.lock();
        let mut m = serde_json::Map::new();
        m.insert("pageId".into(), Value::String(r.id.clone()));
        m.insert("url".into(), Value::String(super::report_url(&s.agent_url())));
        m.insert("mode".into(), Value::String(s.mode.clone()));
        m.insert("paused".into(), Value::Bool(s.paused));
        m.insert("ownsTab".into(), Value::Bool(s.owned));
        // The folder: unique, the key of `status`'s `otherProfiles`, and accepted back as `profile`. Chrome's
        // name for it, which two profiles may share, comes beside it when Chrome gives one.
        if let Some(name) = &r.profile_name {
            m.insert("profile".into(), Value::String(r.profile.to_string()));
            if **name != *r.profile {
                m.insert("profileName".into(), Value::String(name.clone()));
            }
        }
        // A page handed with no debugger is reported as paused: its hand-back re-attaches it.
        if let Some(d) = s.detached.as_ref().filter(|_| !s.handed) {
            m.insert("detached".into(), Value::String(d.message.clone()));
        }
        if !s.emulation.is_empty() {
            m.insert("emulation".into(), Value::Object(s.emulation.clone()));
        }
        m
    }

    /// [`Self::describe`] plus the dialogs the page opened since the last report, when there are any. A
    /// hidden page's dialog is answered at once (the extension, or `answer_dialogs` when headless), so the agent
    /// learns of it here. An accepted "Leave site?" is left out: it is the navigation the agent asked for.
    pub(crate) fn describe_reporting(r: &Rec) -> serde_json::Map<String, Value> {
        let mut m = Self::describe(r);
        let dialogs: Vec<Value> = r
            .lock()
            .page
            .take_dialogs()
            .into_iter()
            .filter(|d| !(d.kind == "beforeunload" && d.accepted == Some(true)))
            .map(|d| {
                let answer = match d.accepted {
                    Some(true) => "accepted",
                    Some(false) => "dismissed",
                    None => "open",
                };
                json!({ "type": d.kind, "message": d.message, "answer": answer })
            })
            .collect();
        if !dialogs.is_empty() {
            m.insert("dialogs".into(), Value::Array(dialogs));
        }
        m
    }
}
