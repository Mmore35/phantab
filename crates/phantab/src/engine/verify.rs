//! The owner-solved verification hand-off.
//!
//! When a site puts a "are you human" check in front of a page, Phantab stops writing to it, gives the
//! check a few seconds to clear by itself, and then shows the page to the owner, here and (with
//! `remoteViewer`) through a link the agent posts in its chat. Once the check ends, a hand-off Phantab
//! started hands itself back. Only the resulting page can say whether the site accepted the check.
//!
//! A site asking for the owner's passkey takes the same hand-off, of kind `passkey`: only he
//! can give one, in Bitwarden's pop-up or the OS's, and it ends once the page has its answer or moves on.
//!
//! **Phantab never solves the check** (THREAT-MODEL SR-68). Everything here only reads: the CDP frame
//! tree, the challenge frame's box as its parent frame lays it out, and [`VERIFY_STATE`] in the main
//! frame (and a live view's read of the window's size, `engine::cast`). No input event, focus or script
//! goes to a challenge frame. One script is no read: [`QUIET_UNLOAD`] empties a rejected check's page
//! right before its reload (SR-102). Every input the page gets during a check is the owner's, through
//! the viewer or his own window.

use std::sync::Arc;
use std::time::Duration;

use phantab_cdp::{BoundingBox, Page};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::Engine;
use super::record::{CheckKind, CheckState, PasskeyFrom, Rec, Verification};
use super::site_turn::{Asker, Standing, TURN_POLL};
use crate::engine_api::{EngineError, EngineResult};
use crate::page_js::{QUIET_UNLOAD, REJECTED, VERIFY_STATE};
use crate::signin::{asks_to_sign_in, challenge_frame, challenge_shows, passkey};
use crate::util::{iso_now, random_hex, same_secret};

/// How long a check gets to clear by itself before the owner sees it. Turnstile on the owner's real,
/// signed-in browser cleared with no input in under 2 s in the plan's proofs of concept (POC 6–7), so
/// 8 s leaves room for a slow page without keeping the owner waiting long.
pub(crate) const GRACE: Duration = Duration::from_secs(8);
/// How often the watcher looks. One read of the frame tree and one small evaluate each time.
const POLL: Duration = Duration::from_millis(500);
/// A check counts as cleared once it has stayed gone this long: a wall reloads itself between steps, and
/// a single clear reading in the middle would hand the page back too early (POC 7).
const STEADY: Duration = Duration::from_millis(1500);
/// The last look before an unanswered check's page closes gives a page on its way somewhere this long.
const LAST_LOOK: Duration = Duration::from_secs(3);
/// A hand-off nobody finishes ends by itself, and its link stops working.
pub(crate) const EXPIRY: Duration = Duration::from_mins(15);
/// What the detector may add to a call's time. Past it the call reports nothing; its next call looks again.
const CALL_BUDGET: Duration = Duration::from_millis(300);
/// The watcher can wait longer: no call is held up by it.
const WATCH_BUDGET: Duration = Duration::from_secs(2);
/// Rate limits against a hostile page faking checks to make the owner's window pop up: one pop-up per
/// page per 10 minutes and three per site per hour. Checks that cleared by themselves cost the owner
/// nothing, so they do not count.
pub(super) const PAGE_WINDOW: Duration = Duration::from_secs(600);
const PAGE_LIMIT: usize = 1;
const SITE_WINDOW: Duration = Duration::from_secs(3600);
const SITE_LIMIT: usize = 3;
/// A rejected check's reload waits this long: time for the owner to press the site's own retry, which
/// Phantab never presses (SR-68, SR-102).
const RESET_WAIT: Duration = Duration::from_secs(2);
/// How often one hand-off reloads a rejected check. The next rejection ends it `rejected`: a page that
/// fakes rejections gets no more reloads than this (T109).
pub(crate) const MAX_RESETS: u8 = 3;
/// How long a reset's reload may take before the watcher looks again.
const RELOAD_LIMIT: Duration = Duration::from_secs(15);
/// After a reset's reload, a page with no check yet is not taken for a cleared one this long: a site's
/// check script draws its widget a moment after the document loads.
const RELOAD_SETTLE: Duration = Duration::from_secs(5);
/// A rejected end's link lives this long after it, so an open view can say so before it dies.
const REJECTED_NOTICE: Duration = Duration::from_millis(1500);
/// `browser_wait {verification:true}` returns after at most this long, so an agent's call never hangs.
pub(crate) const WAIT_LIMIT: Duration = Duration::from_secs(60);
/// How long a wake token answers after its pop-up: past [`EXPIRY`], so a waiter that looks just after
/// the check ended still learns how it ended, and the CLI's own cap (`cli::WAKE_LIMIT`) fits inside.
pub(super) const WATCH_KEEP: Duration = Duration::from_mins(17);

/// The most controls a page with a loose title may offer and still be a check by that title alone: a
/// check page shows its own box and a link or two, an ordinary page its navigation. A page with a field
/// to type into is not one of these however small: it is a step of the site's own ("One more step to
/// finish signing up": a code, Continue, Resend), and a check that asks for typed words shows by its
/// captcha.
const NEARLY_EMPTY: u64 = 3;

/// What one look at a page found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    Nothing,
    Check(CheckKind),
    /// The page did not answer (navigating, busy). Neither a check nor its absence.
    Unknown,
}

/// The rules over what the page reported (unit-tested apart from the browser).
fn classify(state: &Value, visible_frame: bool) -> Seen {
    let n = |k: &str| state.pointer(k).and_then(Value::as_u64).unwrap_or(0);
    let (total, empty, usable) = (n("/fields/total"), n("/fields/empty"), n("/usable"));
    let says = |k: &str| state.get(k).and_then(Value::as_bool).unwrap_or(false);
    // Filled response fields end the hand-off even if the box remains. The site may reject the response.
    if total > 0 && empty == 0 {
        return Seen::Nothing;
    }
    // A loose title ("Security check", "One more step", "Are you a robot?" inside a longer title) is on
    // ordinary pages too, such as Google's "Security Checkup" or a post about such checks: a wall only
    // with a sign of a check beside it, which is a check's frame that shows, an element named for a
    // captcha, a picture addressed as one in a form that asks for its letters or reCAPTCHA's picture
    // challenge that shows (`captchaMark`), or a page with next to nothing on it and no field to type
    // into (a page that waits, a slider, a lone button). What this gives up: a check a site draws itself
    // under such a title, with nothing named for a captcha, no provider's frame, and a field to type
    // into or more than three controls on the page, is not recognised and stays the agent's page, as
    // one under any other title always was (`docs/ARCHITECTURE.md`).
    let bare = usable <= NEARLY_EMPTY && !says("typing");
    let loose = says("looseTitle") && (visible_frame || says("captchaMark") || bare);
    if says("wallTitle") || loose {
        return Seen::Check(CheckKind::Wall);
    }
    // A site's own "I am human" box, which no provider frame or wall title gives away (Amazon's
    // `/checkpoint/continue`): `VERIFY_STATE` says which it is.
    match state.get("humanCheck").and_then(Value::as_str) {
        Some("wall") => return Seen::Check(CheckKind::Wall),
        Some("widget") => return Seen::Check(CheckKind::Widget),
        _ => {}
    }
    if visible_frame {
        // A widget with nothing else on the page to use is in front of the whole page (POC 7).
        return Seen::Check(if usable == 0 { CheckKind::Wall } else { CheckKind::Widget });
    }
    Seen::Nothing
}

/// Reads the page: the challenge frames in the CDP frame tree (Turnstile's iframe is not in the DOM a
/// page script sees, POC 6), whether any is laid out with an area, and [`VERIFY_STATE`].
pub(crate) async fn detect(page: &Page) -> Seen {
    let Ok(main) = page.main_frame() else { return Seen::Unknown };
    let mut visible = false;
    for f in page.frames() {
        if f.id == main || !challenge_frame(&f.url) {
            continue;
        }
        // The box comes from the `<iframe>` element in its parent; nothing runs inside the frame.
        // An area is not enough: a check parked offscreen or hidden asks nothing of the owner.
        if let Ok(Some(b)) = page.frame_element_box(&f.id).await
            && b.width * b.height > 0.0
            && challenge_shows(page, &f.id).await
        {
            visible = true;
            break;
        }
    }
    match page.evaluate(&main, VERIFY_STATE, Vec::new()).await {
        Ok(state) => classify(&state, visible),
        Err(_) => Seen::Unknown,
    }
}

async fn detect_within(page: &Page, budget: Duration) -> Seen {
    tokio::time::timeout(budget, detect(page)).await.unwrap_or(Seen::Unknown)
}

/// Whether the page's main document says the site rejected the check ([`REJECTED`]). Only read: no
/// challenge frame's document, no input (SR-68). A page that does not answer in time is no rejection.
async fn rejected(page: &Page, budget: Duration) -> bool {
    let Ok(main) = page.main_frame() else { return false };
    matches!(
        tokio::time::timeout(budget, page.evaluate(&main, REJECTED, Vec::new())).await,
        Ok(Ok(Value::Bool(true)))
    )
}

/// Whether a rejected check may be set up again by a reload: the page says the site rejected it, and a
/// form did not send the page, since a reload would send that form again, unasked (the same rule as
/// `guardrails::RESEND`). Chrome calls an entry `reload` once it was reloaded, a form's answer too, and
/// still sends the form with the next one, so `reload` counts only when this hand-off's own reset brought
/// the document. A press on a `#` link adds an entry of its own for the same document, form and all, so the
/// entries before this one count too, back to another address. A history that cannot be read is no leave to
/// reload.
async fn resettable(r: &Rec, page: &Page, budget: Duration) -> bool {
    if !rejected(page, budget).await {
        return false;
    }
    let Ok(Ok(h)) = tokio::time::timeout(budget, page.history()).await else { return false };
    let Some(current) = h.entries.get(h.current) else { return false };
    let shown = page.document();
    let ours = r.lock().verification.as_ref().is_some_and(|v| v.reset_to.as_ref() == Some(&shown));
    let address = without_fragment(&current.url);
    h.entries[..=h.current].iter().rev().take_while(|e| without_fragment(&e.url) == address).all(|e| match e
        .transition
        .as_str()
    {
        "form_submit" => false,
        "reload" => ours,
        _ => true,
    })
}

/// At a check's time limit: whether it was solved in its last moment, so it gets the time to hold still.
/// Ending it `expired` could close the page the owner has just passed. One the site rejected is not solved.
async fn just_solved(page: &Page, seen: Seen, passkey: bool) -> bool {
    seen == Seen::Nothing && (passkey || !rejected(page, WATCH_BUDGET).await)
}

/// Whether the form on the page is a sign-in's. One that does not answer in time is not.
async fn signs_in(page: &Page) -> bool {
    tokio::time::timeout(WATCH_BUDGET, asks_to_sign_in(page)).await.unwrap_or(false)
}

/// Whether the reload of a rejection seen at `since` is due. A page on its way somewhere, as when the owner
/// pressed something on it, is given the time to get there: a reload would cancel that.
fn reset_due(page: &Page, since: Instant) -> bool {
    since.elapsed() >= RESET_WAIT && (!page.loading() || since.elapsed() >= RESET_WAIT + RELOAD_LIMIT)
}

/// The page's address without its fragment: a hash change is not the page moving on.
fn without_fragment(url: &str) -> String {
    url.split_once('#').map_or(url, |(u, _)| u).to_owned()
}

/// The rules for a passkey hand-off (unit-tested apart from the browser): it is over once the page
/// has moved on, a request was answered, or the counts started again (a new document at the same
/// address). Otherwise the passkey is still the owner's to give, pending or not: he may cancel the
/// pop-up and ask again from the page.
fn passkey_rule(from: &PasskeyFrom, url: &str, now: Option<phantab_cdp::PasskeyAsks>) -> Seen {
    if without_fragment(url) != from.url {
        return Seen::Nothing;
    }
    match now {
        None => Seen::Unknown,
        Some(a) if a.answered > from.asks.answered || a.asked < from.asks.asked => Seen::Nothing,
        Some(_) => Seen::Check(CheckKind::Passkey),
    }
}

async fn passkey_seen(page: &Page, from: &PasskeyFrom, budget: Duration) -> Seen {
    match tokio::time::timeout(budget, passkey::read(page)).await {
        Ok(now) => passkey_rule(from, &page.url(), now),
        Err(_) => Seen::Unknown,
    }
}

/// [`detect`]'s rules over what the extension's `lookQuiet` read on a page with no debugger attached
/// (`extension/src/look-quiet.js`): `VERIFY_STATE`'s fields, and each frame element's source and whether
/// it shows. A frame is known only by its element in the main document, so a check inside another
/// site's frame is not seen there: [`quiet_blind`] keeps such a page attached.
fn quiet_seen(look: &Value) -> Seen {
    if !look.is_object() {
        return Seen::Unknown;
    }
    let visible = look.get("frames").and_then(Value::as_array).into_iter().flatten().any(|f| {
        f.get("shows").and_then(Value::as_bool) == Some(true)
            && f.get("src").and_then(Value::as_str).is_some_and(challenge_frame)
    });
    classify(look, visible)
}

/// Whether `lookQuiet` could miss a check on this page: a challenge frame nested inside another frame
/// (it reads only the main document's frame elements), or more frames than the 100 it reads. Its
/// "nothing" there would end the hand-off while the owner is still solving it, so the page stays
/// attached and the debugger watches it, as before the detached hand-off (THREAT-MODEL SR-69). It is
/// decided at the hand-off: a nested check that first appears while the owner holds the page is still
/// read quietly, and the agent's next call, attached again, finds it.
pub(super) fn quiet_blind(page: &Page) -> bool {
    let Ok(main) = page.main_frame() else { return true };
    frames_hide_a_check(&page.frames(), &main)
}

fn frames_hide_a_check(frames: &[phantab_cdp::FrameInfo], main: &phantab_cdp::FrameId) -> bool {
    let top = frames.iter().filter(|f| f.parent.as_ref() == Some(main)).count();
    top >= QUIET_FRAMES
        || frames.iter().any(|f| f.parent.as_ref().is_some_and(|p| p != main) && challenge_frame(&f.url))
}

/// The frame elements `lookQuiet` reads at most (`extension/src/look-quiet.js`).
const QUIET_FRAMES: usize = 100;

/// The visible challenge frame's box, for the viewer's zoom.
pub(crate) async fn challenge_box(page: &Page) -> Option<BoundingBox> {
    let main = page.main_frame().ok()?;
    for f in page.frames() {
        if f.id == main || !challenge_frame(&f.url) {
            continue;
        }
        // An area is not enough: a check parked offscreen or hidden asks nothing of the owner.
        if let Ok(Some(b)) = page.frame_element_box(&f.id).await
            && b.width * b.height > 0.0
            && challenge_shows(page, &f.id).await
        {
            return Some(b);
        }
    }
    None
}

fn site(origin: &str) -> String {
    url::Url::parse(origin).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default()
}

fn prune(times: &mut std::collections::VecDeque<Instant>, window: Duration) {
    let now = Instant::now();
    while times.front().is_some_and(|t| now.duration_since(*t) >= window) {
        times.pop_front();
    }
}

impl Engine {
    /// What the page shows now: through the extension's `lookQuiet` while it is with its owner with no
    /// debugger attached ([`Engine::hand_to_owner`]), else through the debugger ([`detect`]).
    async fn look_now(&self, r: &Rec, page: &Page, budget: Duration) -> Seen {
        let (handed, tab) = {
            let s = r.lock();
            (s.handed, s.tab_id)
        };
        if !handed {
            return detect_within(page, budget).await;
        }
        let Some(tab) = tab else { return Seen::Unknown };
        match tokio::time::timeout(
            budget,
            self.bridge().op_in(&r.profile, "lookQuiet", json!({ "tabId": tab })),
        )
        .await
        {
            Ok(Ok(look)) => quiet_seen(&look),
            Ok(Err(_)) | Err(_) => Seen::Unknown,
        }
    }

    fn remote_link(&self, token: &str) -> Option<String> {
        self.setup.remote_base.as_ref().map(|base| format!("{base}/view#{token}"))
    }

    /// The `verification` field of a result: a live hand-off, or one that ended since the last report
    /// (reported once, then dropped).
    pub(crate) fn verification_field(&self, r: &Rec) -> Option<Value> {
        self.verification_report(r, true)
    }

    /// [`Self::verification_field`]; `consume` false leaves an ended hand-off for the next result.
    fn verification_report(&self, r: &Rec, consume: bool) -> Option<Value> {
        let mut s = r.lock();
        let v = s.verification.as_ref()?;
        let state = v.current();
        let mut m = Map::new();
        m.insert("state".into(), Value::String(state.name().to_owned()));
        m.insert("kind".into(), Value::String(kind_name(v.kind).to_owned()));
        m.insert("since".into(), Value::String(v.since.clone()));
        if state.live()
            && let Some(link) = v.link_token.as_deref().and_then(|t| self.remote_link(t))
        {
            m.insert("link".into(), Value::String(link));
            if let Some(watch) = v.watch_token.as_deref()
                && let Some(wake) = wake_command(watch)
            {
                m.insert("wake".into(), Value::String(wake));
            }
        }
        let next = if v.queued && state == CheckState::WithOwner && v.link_token.is_none() {
            "The check is waiting in Phantab Live. Carry on with other sites while the owner reviews it."
        } else if v.kind == CheckKind::Passkey
            && state == CheckState::WithOwner
            && s.page.options().quiet_passkeys
        {
            "The site wants your passkey. This Windows tab keeps the system picker off. Use Bitwarden if offered or another sign-in option on the page. For a hardware key, use a regular owner tab."
        } else if state == CheckState::Expired && v.closed_page {
            closed_line(v.kind)
        } else if state == CheckState::Cleared
            && v.resets > 0
            && !v.still_rejected
            && v.kind == CheckKind::Widget
        {
            "The check is gone since Phantab reloaded the page, and so is anything typed on it. Take a fresh snapshot and fill the form again before continuing."
        } else {
            next_line(v.kind, state, v.link_token.is_some())
        };
        m.insert("next".into(), Value::String(next.to_owned()));
        if v.resets > 0 {
            m.insert("resets".into(), Value::from(v.resets));
        }
        if state.live()
            && let Some(front) = v.on_screen
        {
            super::ops::on_screen_fields(&mut m, front);
        }
        if consume && !state.live() {
            s.verification = None;
        }
        Some(Value::Object(m))
    }

    /// The report of a check whose page was closed with it, for a call that waited on it.
    fn closed_report(&self, r: &Rec) -> Option<Value> {
        let owner = r.lock().owner.clone();
        let kind = self.closed_kind(&r.id, &owner)?;
        Some(
            json!({ "state": CheckState::Expired.name(), "kind": kind_name(kind), "next": closed_line(kind) }),
        )
    }

    /// Adds [`Self::verification_field`] to a result.
    pub(crate) fn with_verification(&self, r: &Rec, mut out: Map<String, Value>) -> Map<String, Value> {
        if let Some(v) = self.verification_field(r) {
            out.insert("verification".into(), v);
        }
        out
    }

    /// The refusal a write gets while a check holds the page or its site; `None` when none does.
    pub(crate) fn verification_refusal(&self, r: &Rec) -> Option<EngineError> {
        let s = r.lock();
        let v = s.verification.as_ref().filter(|v| v.current().live() && !v.prior_paused)?;
        let host = site(&v.origin);
        let wait = |until: &str| {
            format!(
                "Carry on with other sites; browser_wait {{pageId: \"{}\", verification: true}} returns as soon as {until}.",
                r.id
            )
        };
        let link = v.link_token.as_deref().and_then(|t| self.remote_link(t));
        if v.kind == CheckKind::Passkey {
            let text = match link {
                Some(link) => format!(
                    "{host} is waiting for the owner's passkey, which only they can give. Tell them once, as in the sign-in's verification.next; this link lets them pick another way from anywhere: {link} {}",
                    wait("they have given it")
                ),
                None => format!(
                    "{host} is waiting for the owner's passkey, which only they can give. {}",
                    wait("they have given it")
                ),
            };
            return Some(EngineError(text));
        }
        let text = match (v.current(), link) {
            (CheckState::Checking, _) => format!(
                "A verification check on {host} is giving itself a few seconds to clear before Phantab shows it to the owner. {}",
                wait("it clears or the owner has it")
            ),
            (_, Some(link)) => format!(
                "A verification check on {host} is with the owner. Post this link in your chat once so they can solve it from anywhere: {link} {}",
                wait("it clears")
            ),
            (_, None) => format!("A verification check on {host} is with the owner. {}", wait("it clears")),
        };
        Some(EngineError(text))
    }

    /// After a call: looks for a check, and starts the hand-off for a wall. A widget is only reported:
    /// the agent asks for it with `browser_show {verification:true}` once its own form work is done.
    pub(crate) async fn look(&self, r: &Arc<Rec>) -> Option<Value> {
        self.look_reporting(r, true).await
    }

    /// [`Self::look`]; `consume` as in [`Self::verification_report`].
    async fn look_reporting(&self, r: &Arc<Rec>, consume: bool) -> Option<Value> {
        let (page, live, closed, paused) = {
            let s = r.lock();
            let live = s.verification.as_ref().is_some_and(|v| v.current().live());
            (s.page.clone(), live, s.closed, s.paused)
        };
        if !live && !closed && is_website(&page.url()) {
            match self.look_now(r, &page, CALL_BUDGET).await {
                Seen::Check(CheckKind::Wall) => {
                    // Another session's page may have this site's check already, or have just had it. A page
                    // the owner holds is before them anyway.
                    if !paused && self.take_site(r, Asker::Page) != Standing::Free {
                        return self.site_report(r);
                    }
                    self.begin(r, CheckKind::Wall, false);
                }
                Seen::Check(CheckKind::Widget) => {
                    // Asked for now, a sign-in form's check would only wait for what another session has.
                    // Another form's waits for nobody, whatever this page waited for before.
                    if let Some(waits) = self.site_report(r)
                        && signs_in(&page).await
                    {
                        return Some(waits);
                    }
                    return Some(json!({
                        "state": "widget",
                        "kind": "widget",
                        "next": "This page's form has a verification check. Finish your own form work, then call browser_show {pageId, verification: true} so the owner can solve it; the page comes back to you by itself once it clears.",
                    }));
                }
                Seen::Nothing => Self::no_check_shows(r),
                Seen::Check(CheckKind::Passkey) | Seen::Unknown => {}
            }
        }
        self.verification_report(r, consume)
    }

    /// [`Self::look`] into a result.
    pub(crate) async fn looked(&self, r: &Arc<Rec>, mut out: Map<String, Value>) -> Map<String, Value> {
        if let Some(v) = self.look(r).await {
            out.insert("verification".into(), v);
        }
        out
    }

    /// When a call failed: if the page now shows a check, the failure is the check's refusal, since a
    /// selector that never appears behind a wall says nothing useful.
    pub(crate) async fn explain(&self, r: &Arc<Rec>, e: EngineError) -> EngineError {
        // An error carries no `verification`, so an ended check stays for the next result to report.
        let _ = self.look_reporting(r, false).await;
        self.verification_refusal(r).or_else(|| self.site_refusal(r)).unwrap_or(e)
    }

    /// Starts a hand-off. `asked` is the agent's `browser_show {verification:true}`: the owner sees it at
    /// once and the rate limits do not apply, since the agent, not the page, chose to ask.
    pub(crate) fn begin(&self, r: &Arc<Rec>, kind: CheckKind, asked: bool) {
        self.begin_with(r, kind, asked, None, kind != CheckKind::Widget);
    }

    /// [`Self::begin`], with where a passkey hand-off started, and whether the site's other sessions wait
    /// for it (`holds`, `super::site_turn`).
    fn begin_with(
        &self,
        r: &Arc<Rec>,
        kind: CheckKind,
        asked: bool,
        passkey: Option<PasskeyFrom>,
        holds: bool,
    ) {
        let Ok(origin) = url::Url::parse(&r.page().url()).map(|u| u.origin().ascii_serialization()) else {
            return;
        };
        let (request, requests) = watch::channel(asked);
        let id = {
            let mut s = r.lock();
            if s.verification.as_ref().is_some_and(|v| v.current().live()) {
                return;
            }
            let prior_paused = s.paused;
            s.watch_epoch = s.watch_epoch.wrapping_add(1);
            s.paused = true;
            if !prior_paused {
                s.handback = false;
                s.viewer_controller = None;
            }
            // The calls counter is unique per record, which is all a hand-off id needs.
            s.next_call += 1;
            let id = s.next_call;
            let (state, _) = watch::channel(CheckState::Checking);
            s.verification = Some(Verification {
                id,
                kind,
                started: Instant::now(),
                since: iso_now(),
                state,
                asked: request,
                prior_paused,
                shown: prior_paused,
                queued: false,
                on_screen: None,
                origin,
                link_token: None,
                watch_token: None,
                owner_done: false,
                declined: false,
                passkey,
                resets: 0,
                rejected: false,
                still_rejected: false,
                replacing: None,
                reset_to: None,
                reset_at: None,
                holds,
                closed_page: false,
            });
            // The hand-off holds the site from here, and frees it as it ends. A sign-in's own turn goes on.
            if s.site_turn.as_ref().is_some_and(|t| !t.sign_in) {
                s.site_turn = None;
            }
            id
        };
        tracing::info!(page = %r.id, ?kind, asked, "verification check found");
        let (Some(me), r) = (self.arc(), Arc::clone(r)) else { return };
        tokio::spawn(async move { me.watch_check(r, id, requests).await });
    }

    /// The hand-off's own task, outside the service queue so the agent's other pages carry on. Window
    /// work (the pop-up, the hand-back) still goes through the queue, as every other window change does.
    async fn watch_check(self: Arc<Self>, r: Arc<Rec>, id: u64, mut requests: watch::Receiver<bool>) {
        let mut fallback_tried = false;
        let mut clear_since: Option<Instant> = None;
        // When the site's rejection was seen, while a reset waits to reload (SR-102).
        let mut rejected_at: Option<Instant> = None;
        let mut reloaded_at: Option<Instant> = None;
        // Whether a check showed since the last reset's reload: without one, a reloaded page ends the check
        // whatever its text says, so a page that merely reads "try again" is never reloaded in a loop.
        let mut check_since_reload = true;
        loop {
            let (started, state, over, page, from, viewed, resets) = {
                let s = r.lock();
                let Some(v) = s.verification.as_ref().filter(|v| v.id == id && v.current().live()) else {
                    return;
                };
                let viewed = v.link_token.is_some();
                (v.started, v.current(), Self::over(v), s.page.clone(), v.passkey.clone(), viewed, v.resets)
            };
            if !self.alive(&r) {
                return;
            }
            if let Some(outcome) = over.filter(|o| *o != CheckState::Expired) {
                self.end_as(&r, id, &page, outcome).await;
                return;
            }
            let seen = match &from {
                Some(from) => passkey_seen(&page, from, WATCH_BUDGET).await,
                None => self.look_now(&r, &page, WATCH_BUDGET).await,
            };
            let resetting = rejected_at.is_some() || reloaded_at.is_some_and(|t| t.elapsed() < RELOAD_SETTLE);
            if over.is_some() && (resetting || !just_solved(&page, seen, from.is_some()).await) {
                self.end_as(&r, id, &page, CheckState::Expired).await;
                return;
            }
            match seen {
                // A check the owner had on an open link, gone, and the page saying the site said no: set
                // it up again on the same link (SR-102), never by pressing the site's retry (SR-68).
                Seen::Nothing
                    if rejected_at.is_none()
                        && check_since_reload
                        && state == CheckState::WithOwner
                        && viewed
                        && from.is_none()
                        && resettable(&r, &page, WATCH_BUDGET).await =>
                {
                    clear_since = None;
                    if resets >= MAX_RESETS {
                        self.end_rejected(&r, id).await;
                        return;
                    }
                    if !Self::set_resetting(&r, id, true) {
                        return;
                    }
                    rejected_at = Some(Instant::now());
                    tracing::info!(page = %r.id, resets, "verification rejected by the site; resetting");
                }
                // A reset waits for its reload, and a reloaded page for its check to draw; nothing seen
                // meanwhile ends it.
                Seen::Nothing if resetting => {}
                Seen::Nothing => {
                    let since = *clear_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= STEADY {
                        self.end_as(&r, id, &page, CheckState::Cleared).await;
                        return;
                    }
                }
                Seen::Check(_) => {
                    clear_since = None;
                    reloaded_at = None;
                    check_since_reload = true;
                    // The owner pressed the site's own retry before the reload: the check is back.
                    if rejected_at.take().is_some() {
                        Self::set_resetting(&r, id, false);
                    }
                }
                Seen::Unknown => clear_since = None,
            }
            if let Some(since) = rejected_at.filter(|t| reset_due(&page, *t)) {
                rejected_at = None;
                clear_since = None;
                if Self::reset_reload(&r, id, &page, since).await {
                    reloaded_at = Some(Instant::now());
                    check_since_reload = false;
                }
                if page.dialog_open() {
                    self.end_held(&r, id).await;
                    return;
                }
            }
            let asked = *requests.borrow_and_update();
            if state == CheckState::Checking && clear_since.is_none() && (asked || started.elapsed() >= GRACE)
            {
                if !asked && !self.within_limits(&r) {
                    self.end_check(&r, id, CheckState::Suspected).await;
                    return;
                }
                self.pop_up(&r, id).await;
            } else if state == CheckState::WithOwner
                && !fallback_tried
                && r.lock().verification.as_ref().is_some_and(|v| v.queued)
                && !self.dashboard_visible()
            {
                fallback_tried = self.reveal_unwatched(&r, id).await;
            }
            // An explicit show wakes the watcher without waiting for the next poll.
            let _ = tokio::time::timeout(POLL, requests.changed()).await;
        }
    }

    /// How a hand-off ends whatever its page shows: the owner answered, or its time is up.
    fn over(v: &Verification) -> Option<CheckState> {
        if v.declined {
            Some(CheckState::Declined)
        } else if v.owner_done {
            Some(CheckState::Cleared)
        } else {
            (v.started.elapsed() >= EXPIRY).then_some(CheckState::Expired)
        }
    }

    /// Takes a pop-up from the rate limits, or says it is over them. The record and engine locks are
    /// taken one at a time: `lock_site` takes them the other way round. Only this page's own watcher
    /// spends from its history, so the gap between them races nothing.
    pub(super) fn within_limits(&self, r: &Rec) -> bool {
        let origin = {
            let mut s = r.lock();
            let Some(origin) = s.verification.as_ref().map(|v| v.origin.clone()) else { return false };
            prune(&mut s.verify_history, PAGE_WINDOW);
            if s.verify_history.len() >= PAGE_LIMIT {
                return false;
            }
            origin
        };
        let now = Instant::now();
        {
            let mut st = self.st();
            if !st.verify_sites.iter().any(|(o, _)| *o == origin) {
                st.verify_sites.push((origin.clone(), std::collections::VecDeque::new()));
            }
            let Some((_, times)) = st.verify_sites.iter_mut().find(|(o, _)| *o == origin) else {
                return false;
            };
            prune(times, SITE_WINDOW);
            if times.len() >= SITE_LIMIT {
                return false;
            }
            times.push_back(now);
        }
        r.lock().verify_history.push_back(now);
        true
    }

    /// The show step: the same window path as `browser_show`, and the remote link's token.
    pub(super) async fn pop_up(&self, r: &Arc<Rec>, id: u64) {
        // A page the owner already holds with no debugger attached gets no link: the viewer streams through
        // the debugger, and the owner has the page on their own screen.
        let link_token =
            if self.setup.remote_base.is_some() && !Self::handed(r) { random_hex(24).ok() } else { None };
        // The wake token comes with the link: an agent that posts a link ends its turn, so it needs a wake.
        let watch_token = link_token.as_ref().and_then(|_| random_hex(24).ok());
        // The link works before anyone hears of it: a `browser_wait` wakes on `WithOwner` and posts it.
        self.add_remote_viewer(r, link_token.clone());
        let (watch, workspace) = {
            let mut s = r.lock();
            let Some(v) = s.verification.as_mut().filter(|v| v.id == id) else {
                drop(s);
                if let Some(t) = link_token {
                    self.st().viewers.retain(|v| v.token != t);
                }
                return;
            };
            v.link_token.clone_from(&link_token);
            let watch = watch_token.map(|token| super::Watch {
                token,
                page: r.id.clone(),
                made: Instant::now(),
                state: super::Watched::Check(v.state.subscribe()),
            });
            v.watch_token = watch.as_ref().map(|w| w.token.clone());
            let held = v.shown;
            v.shown = true;
            v.state.send_replace(CheckState::WithOwner);
            // The owner already holding the page, only the link is new.
            (watch, (!held).then_some(s.workspace))
        };
        // The engine lock after the record's, never inside it (see `within_limits`).
        if let Some(w) = watch {
            let mut st = self.st();
            st.watches.retain(super::Watch::kept);
            st.watches.push(w);
        }
        let Some(workspace) = workspace else { return };
        // In the same slot as the reveal, so a hand-back queued behind it finds the page handed (SR-69).
        let shown = self
            .setup
            .serializer
            .owner(&r.id, async {
                if self.queue_retry(r, id) {
                    return Ok(json!({}));
                }
                let shown = self.show_inner(r, workspace).await;
                if let Ok(out) = &shown {
                    let front = out.get("onScreen").and_then(Value::as_bool);
                    if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
                        v.on_screen = front;
                    }
                    self.hand_to_owner(r).await;
                }
                shown
            })
            .await;
        if let Err(e) = shown {
            // The link still works; the agent posts it. The window may show at the owner's next look.
            tracing::warn!(page = %r.id, error = %e.0, "verification pop-up failed");
        }
    }

    /// Called in the window queue, either on selection or when Live stops refreshing.
    pub(super) async fn reveal_queued(&self, r: &Arc<Rec>, id: u64) -> bool {
        let workspace = {
            let s = r.lock();
            if !s.verification.as_ref().is_some_and(|v| {
                // A reset is still the owner's (SR-102), and its link keeps the page attached when shown.
                let owners = matches!(v.current(), CheckState::WithOwner | CheckState::Resetting);
                v.id == id && v.queued && owners && !v.owner_done && !v.declined
            }) {
                return false;
            }
            s.workspace
        };
        let Ok(out) = self.show_inner(r, workspace).await else { return false };
        if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
            v.queued = false;
            v.on_screen = out.get("onScreen").and_then(Value::as_bool);
        }
        self.hand_to_owner(r).await;
        true
    }

    /// A closed or sleeping dashboard must never strand an unshown check: its page is shown after all.
    /// Whether that was tried; a failed OS operation is not retried every poll, and the owner can still
    /// choose the row to try again after restoring Chrome.
    async fn reveal_unwatched(&self, r: &Arc<Rec>, id: u64) -> bool {
        self.setup
            .serializer
            .owner(&r.id, async {
                let unwatched = !self.dashboard_visible();
                if unwatched {
                    self.reveal_queued(r, id).await;
                }
                unwatched
            })
            .await
    }

    fn add_remote_viewer(&self, r: &Rec, token: Option<String>) {
        if let Some(t) = token {
            self.st().viewers.push(super::Viewer { token: t, page: r.id.clone(), remote: true, note: None });
        }
    }

    /// Moves a live hand-off into or out of [`CheckState::Resetting`]. Whether the hand-off is still this
    /// one and live.
    pub(super) fn set_resetting(r: &Rec, id: u64, resetting: bool) -> bool {
        let s = r.lock();
        let Some(v) = s.verification.as_ref().filter(|v| v.id == id && v.current().live()) else {
            return false;
        };
        if resetting {
            v.state.send_replace(CheckState::Resetting);
        } else if v.current() == CheckState::Resetting {
            v.state.send_replace(CheckState::WithOwner);
        }
        true
    }

    /// A reset's reload, then the check is the owner's again on the same link. A reload is a navigation the
    /// agent may make itself; it sends the page no input (SR-68, SR-102). The page is looked at once more
    /// first: one that recovered, came from a form or set off elsewhere since is left alone ([`reset_due`],
    /// for a rejection seen at `since`), and so is one the owner has answered (Done, Skip), who waits
    /// for no reload either. The reload names the document looked at, so a page that moves on meanwhile is
    /// not reloaded. Whether it reloaded.
    async fn reset_reload(r: &Rec, id: u64, page: &Page, since: Instant) -> bool {
        let answered =
            || !r.lock().verification.as_ref().is_some_and(|v| v.id == id && Self::over(v).is_none());
        let count = |resets: fn(u8) -> u8| {
            if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
                v.resets = resets(v.resets);
            }
        };
        // All that follows is for the document shown now. One that comes meanwhile is neither emptied (the
        // handle is the old one's) nor reloaded (the reload names the old one).
        let document = page.document();
        let handle = async { page.evaluate_handle(&page.main_frame()?, "() => document", Vec::new()).await };
        let judged = tokio::time::timeout(WATCH_BUDGET, handle).await;
        let mut reloads = !answered()
            && resettable(r, page, WATCH_BUDGET).await
            && page.document() == document
            && reset_due(page, since)
            && !answered();
        if reloads {
            count(|n| n.saturating_add(1));
            if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
                v.replacing = Some(document.clone());
            }
            // Empties the page, so nothing may keep the reload from following.
            if let Ok(Ok(judged)) = judged {
                let _ = tokio::time::timeout(WATCH_BUDGET, judged.evaluate(QUIET_UNLOAD, Vec::new())).await;
            }
            let reload = page.reload_document(&document, RELOAD_LIMIT);
            tokio::pin!(reload);
            loop {
                tokio::select! {
                    done = &mut reload => {
                        if let Err(e) = done {
                            tracing::warn!(page = %r.id, error = %e, "verification reset's reload failed");
                            // Chrome's words for a `document` that is gone. The events that name the new one
                            // may still be on their way here.
                            if e.to_string().contains("already navigated") {
                                count(|n| n.saturating_sub(1));
                                reloads = false;
                            }
                        } else if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
                            v.reset_to = Some(page.document());
                        }
                        break;
                    }
                    () = tokio::time::sleep(POLL) => {
                        if answered() || page.dialog_open() {
                            break;
                        }
                    }
                }
            }
            // Also when its time ran out before the new page had loaded, or the reload failed.
            if reloads && let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
                v.reset_at = Some(Instant::now());
            }
        }
        Self::set_resetting(r, id, false);
        reloads
    }

    /// Ends a hand-off whose reset a dialog holds up: Phantab answers none the owner can see (SR-60), and
    /// nobody can answer it through the link. Not reported as passed. The window stays up, since nothing
    /// could answer the dialog in a hidden one: the extension answers only as a dialog opens.
    async fn end_held(&self, r: &Arc<Rec>, id: u64) {
        let outcome = {
            let mut s = r.lock();
            let Some(v) = s.verification.as_mut().filter(|v| v.id == id) else { return };
            v.still_rejected = true;
            v.shown = false;
            Self::over(v).unwrap_or(CheckState::Cleared)
        };
        self.end_check(r, id, outcome).await;
    }

    /// Ends a hand-off by `outcome`. After a reset, a cleared page that still reads as a rejection is noted,
    /// so the report does not tell the agent to carry on (a site that blocks the page outright shows no new
    /// check, and the owner's Done is no proof either). So is a page whose reload has not arrived: Phantab
    /// emptied it, so it reads as nothing.
    async fn end_as(&self, r: &Arc<Rec>, id: u64, page: &Page, outcome: CheckState) {
        if outcome == CheckState::Cleared {
            Self::note_rejected(r, id, page).await;
        }
        self.end_check(r, id, outcome).await;
    }

    async fn note_rejected(r: &Rec, id: u64, page: &Page) {
        let replacing = {
            let s = r.lock();
            let v = s.verification.as_ref().filter(|v| v.id == id && v.resets > 0);
            v.and_then(|v| v.replacing.clone())
        };
        if let Some(old) = replacing
            && (page.document() == old || rejected(page, WATCH_BUDGET).await)
            && let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id)
        {
            v.still_rejected = true;
        }
    }

    /// The site rejected the check once more than Phantab resets it: the open view says so, then the
    /// hand-off ends `rejected` and its link dies (SR-71, SR-102).
    async fn end_rejected(&self, r: &Arc<Rec>, id: u64) {
        if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
            v.rejected = true;
        }
        tokio::time::sleep(REJECTED_NOTICE).await;
        self.end_check(r, id, CheckState::Rejected).await;
    }

    /// Ends a hand-off. A hand-off Phantab started gives the page back to the agent; one the owner already
    /// held stays with him (SR-69). Either way the link stops working.
    async fn end_check(&self, r: &Arc<Rec>, id: u64, outcome: CheckState) {
        let (prior_paused, shown, token, held_site, closes) = {
            let mut s = r.lock();
            // An isolated page's sign-ins go with it, so it stays.
            let own = s.owned && !s.orphaned && s.isolated.is_none();
            let Some(v) = s.verification.as_mut().filter(|v| v.id == id) else { return };
            // A page left on an unanswered check or sign-in asks the site again each time it reloads itself,
            // and its session can do nothing on it. A form's check stays, a sign-in form's too: a form may
            // hold typed work, and what it is for is only a guess.
            let closes = outcome == CheckState::Expired
                && v.holds
                && v.kind != CheckKind::Widget
                && !v.prior_paused
                && own;
            (v.prior_paused, v.shown, v.link_token.take(), v.holds.then(|| v.origin.clone()), closes)
        };
        if let Some(t) = token {
            self.st().viewers.retain(|v| v.token != t);
        }
        Self::release_held(r);
        let outcome = if closes {
            match self.close_unanswered(r, id, held_site.as_deref()).await {
                Some(answered) => {
                    if answered == CheckState::Cleared {
                        Self::note_rejected(r, id, &r.page()).await;
                    }
                    answered
                }
                None => return,
            }
        } else {
            outcome
        };
        if !prior_paused {
            let back = if shown {
                self.setup
                    .serializer
                    .owner(&r.id, async {
                        let back = self.hand_back(r, true).await;
                        if back.is_err() {
                            // Unpaused anyway: the check is over, and a window left showing is the owner's
                            // to close. Still in the slot, so a `show` queued behind the hand-back sees the
                            // page given back and takes the usual path, never a paused page it would show
                            // and then lose to this unpause (review r5 N1).
                            self.unpause(r);
                        }
                        back
                    })
                    .await
            } else {
                self.unpause(r);
                Ok(())
            };
            if let Err(e) = back {
                tracing::warn!(page = %r.id, error = %e.0, "verification hand-back failed");
            }
        }
        self.tell_end(r, id, held_site.as_deref(), outcome);
    }

    /// Ends a hand-off for its waiters, once the pages that wait for its site are marked.
    fn tell_end(&self, r: &Rec, id: u64, held_site: Option<&str>, outcome: CheckState) {
        if let Some(origin) = held_site {
            self.end_site_check(r, origin, outcome);
        }
        if let Some(v) = r.lock().verification.as_mut().filter(|v| v.id == id) {
            v.state.send_replace(outcome);
        }
        tracing::info!(page = %r.id, state = outcome.name(), "verification check ended");
    }

    /// Ends a hand-off nobody answered by closing its page, which the agent opened. In one slot of the
    /// window queue, so no `show` finds the page given back and about to close. The waiters hear it before
    /// the tab goes: the tab's own end would drop the check with no word of what became of it. The slot can
    /// be a while coming: an answer that came meanwhile, a check solved on the page itself, or a session that
    /// let go of the page, leaves it open, and the check's end by that is returned.
    async fn close_unanswered(&self, r: &Arc<Rec>, id: u64, held_site: Option<&str>) -> Option<CheckState> {
        let close = async {
            let solved = self.solved_late(r, id).await;
            let (viewer_tab, kind) = {
                let mut s = r.lock();
                let orphaned = s.orphaned;
                let Some(v) = s.verification.as_mut().filter(|v| v.id == id) else { return Ok(None) };
                let now = match Self::over(v).unwrap_or(CheckState::Expired) {
                    CheckState::Expired if solved => CheckState::Cleared,
                    now => now,
                };
                if orphaned || now != CheckState::Expired {
                    return Ok(Some(now));
                }
                v.closed_page = true;
                let kind = v.kind;
                (s.viewer_tab.take(), kind)
            };
            self.note_closed(r, kind);
            self.unpause(r);
            self.tell_end(r, id, held_site, CheckState::Expired);
            if let Some(t) = viewer_tab {
                let _ = self.bridge().op_in(&r.profile, "closeTab", json!({ "tabId": t })).await;
            }
            // As `close` does: a trace ends before its tab (SR-91).
            self.stop_trace_of(&r.id).await;
            let closed = self.close_tab(r).await;
            self.forget(&r.id);
            closed.map(|()| None)
        };
        self.setup.serializer.run(close).await.unwrap_or_else(|e| {
            tracing::warn!(page = %r.id, error = %e.0, "closing an unanswered check's page failed");
            None
        })
    }

    /// Whether the check an unanswered hand-off is about to close its page for is solved after all: gone for
    /// [`STEADY`], and not since Phantab emptied the page for a reset or while the reloaded one may still be
    /// drawing it.
    async fn solved_late(&self, r: &Rec, id: u64) -> bool {
        let (page, from, emptied, reloaded) = {
            let s = r.lock();
            let Some(v) = s.verification.as_ref().filter(|v| v.id == id) else { return false };
            (s.page.clone(), v.passkey.clone(), v.replacing.clone(), v.reset_at)
        };
        let began = Instant::now();
        let mut clear_since: Option<Instant> = None;
        loop {
            if emptied.as_ref().is_some_and(|d| *d == page.document()) {
                return false;
            }
            let seen = match &from {
                Some(from) => passkey_seen(&page, from, WATCH_BUDGET).await,
                None => self.look_now(r, &page, WATCH_BUDGET).await,
            };
            match seen {
                Seen::Check(_) => return false,
                Seen::Unknown if began.elapsed() >= LAST_LOOK => return false,
                Seen::Unknown => clear_since = None,
                Seen::Nothing if reloaded.is_some_and(|t| t.elapsed() < RELOAD_SETTLE) => {}
                Seen::Nothing if clear_since.get_or_insert_with(Instant::now).elapsed() >= STEADY => {
                    return just_solved(&page, seen, from.is_some()).await;
                }
                Seen::Nothing => {}
            }
            tokio::time::sleep(POLL).await;
        }
    }

    fn unpause(&self, r: &Rec) {
        let token = {
            let mut s = r.lock();
            s.give_back();
            s.viewer_token.take()
        };
        if let Some(t) = token {
            self.st().viewers.retain(|v| v.token != t);
        }
    }

    /// Ends a live hand-off at once, with no window work: the page is closing or released.
    pub(crate) fn drop_check(&self, r: &Rec) {
        let (token, held_site) = {
            let mut s = r.lock();
            let Some(v) = s.verification.take() else { return };
            let held_site = (v.holds && v.current().live()).then(|| v.origin.clone());
            if !v.prior_paused && v.current().live() {
                s.give_back();
            }
            // An ended one keeps its end for whoever asks late by its wake token.
            if v.current().live() {
                v.state.send_replace(CheckState::Declined);
            }
            (v.link_token, held_site)
        };
        // Its session left it, which says nothing about the owner: a waiting page may ask.
        if let Some(origin) = held_site {
            self.end_site_check(r, &origin, CheckState::Cleared);
        }
        if let Some(t) = token {
            self.st().viewers.retain(|v| v.token != t);
        }
        Self::release_held(r);
    }

    /// The release of a press the owner's device left down (its tab locked or closed mid-hold, or the
    /// check ended first), sent once the check is over: else every later click on the page refuses
    /// ("'left' is already pressed."). It is the owner's own press ending, never input of Phantab's own.
    pub(super) fn release_held(r: &Rec) {
        let Some((x, y)) = r.lock().pointer_held.take() else { return };
        let page = r.page();
        super::relay::fire(async move {
            let _ = page.mouse_up(x, y).await;
        });
    }

    /// `browser_show {verification:true}`: Phantab checks for itself that a check is there before it
    /// asks the owner, so an agent cannot use it to pop any page up.
    pub(crate) async fn show_check(&self, r: &Arc<Rec>) -> EngineResult {
        if Self::shown_soon(r).await {
            return Ok(Value::Object(self.with_verification(r, Self::describe(r))));
        }
        let page = r.page();
        // A passkey request waiting (the agent clicked the site's passkey button): only the owner can
        // answer it, so it is handed to him the same way, whatever else the page shows.
        let paused = r.lock().paused;
        if passkey::waiting(&page).await {
            if !paused && self.take_site(r, Asker::SignIn) != Standing::Free {
                return Ok(self.waiting_result(r));
            }
            self.lock_site(r, None).inspect_err(|_| self.end_turn_of(r, false))?;
            self.start_passkey(r).await;
            // The hand-off holds the site now, or nothing was handed over.
            self.end_turn_of(r, false);
            return Ok(Value::Object(self.with_verification(r, Self::describe(r))));
        }
        let kind = match self.look_now(r, &page, WATCH_BUDGET).await {
            Seen::Check(kind) => kind,
            Seen::Nothing => return Err(EngineError("No verification check is on this page.".to_owned())),
            Seen::Unknown => {
                return Err(EngineError(
                    "The page did not answer, so Phantab could not see a check. Retry in a few seconds."
                        .to_owned(),
                ));
            }
        };
        // An ordinary form's check is that form's alone: nobody waits for it, and it waits for nobody.
        let holds = kind != CheckKind::Widget || signs_in(&page).await;
        if holds && !paused && self.take_site(r, Asker::Agent) != Standing::Free {
            return Ok(self.waiting_result(r));
        }
        self.lock_site(r, None).inspect_err(|_| self.end_turn_of(r, false))?;
        self.begin_with(r, kind, true, None, holds);
        Self::shown_soon(r).await;
        Ok(Value::Object(self.with_verification(r, Self::describe(r))))
    }

    /// The page, with why it waits for another session's check or sign-in.
    fn waiting_result(&self, r: &Rec) -> Value {
        let mut out = Self::describe(r);
        if let Some(v) = self.site_report(r) {
            out.insert("verification".into(), v);
        }
        Value::Object(out)
    }

    /// Ask the existing watcher to show the check and give it a moment to return the link.
    async fn shown_soon(r: &Rec) -> bool {
        let mut rx = {
            let s = r.lock();
            let Some(v) = s.verification.as_ref().filter(|v| v.current().live()) else { return false };
            if v.current() != CheckState::Checking {
                return true;
            }
            v.asked.send_replace(true);
            v.state.subscribe()
        };
        let _ =
            tokio::time::timeout(Duration::from_secs(2), rx.wait_for(|s| *s != CheckState::Checking)).await;
        // If the automatic limit decision won the race, check the page afresh as for any ended check.
        *rx.borrow() != CheckState::Suspected
    }

    /// A sign-in's `wall` / `passkey`: the tab goes to the owner at once, as a hand-off of
    /// kind `passkey`, and the result's `verification` says what to tell him. `None` when nothing was
    /// handed over (the page closed, or is not a website).
    pub(crate) async fn hand_off_passkey(&self, r: &Arc<Rec>) -> Option<Value> {
        if !self.start_passkey(r).await {
            return None;
        }
        self.verification_field(r)
    }

    /// Starts a passkey hand-off, asked: the agent's own call met the request, so the owner sees it at
    /// once and the rate limits do not apply, as for `browser_show {verification:true}`. A page that
    /// forges a request only gets its tab shown (THREAT-MODEL SR-75). Whether a hand-off is live now.
    async fn start_passkey(&self, r: &Arc<Rec>) -> bool {
        let page = r.page();
        let url = page.url();
        if r.lock().closed || !is_website(&url) {
            return false;
        }
        let from = PasskeyFrom { url: without_fragment(&url), asks: passkey::asks(&page).await };
        self.begin_with(r, CheckKind::Passkey, true, Some(from), true);
        Self::shown_soon(r).await;
        r.lock().verification.as_ref().is_some()
    }

    /// `browser_wait {verification:true}`: until the check on the page reaches the owner (from `checking`)
    /// or ends, or [`WAIT_LIMIT`]. On a page that waits for another session's check or sign-in on the site
    /// (`super::site_turn`): until that one ends.
    pub(crate) async fn wait_check(&self, r: &Arc<Rec>, within: Duration) -> Value {
        // A wall found now starts its hand-off, which this then waits for. A widget only waits for the agent.
        // A check that ended before this call is reported by `look`, once; it is the result's fallback.
        let mut looked = self.look(r).await;
        let rx = r.lock().verification.as_ref().filter(|v| v.current().live()).map(|v| v.state.subscribe());
        if let Some(mut rx) = rx {
            // Woken as the owner gets it, the agent can post the link at once.
            let from_checking = *rx.borrow() == CheckState::Checking;
            let done = move |s: &CheckState| !s.live() || (from_checking && *s != CheckState::Checking);
            let _ = tokio::time::timeout(within.min(WAIT_LIMIT), rx.wait_for(done)).await;
            // Its page, and the check with it, may be gone already.
            looked = self.closed_report(r).or(looked);
        } else if self.waits_for_site(r) {
            let ended = async {
                while self.waits_for_site(r) {
                    tokio::time::sleep(TURN_POLL).await;
                }
            };
            let _ = tokio::time::timeout(within.min(WAIT_LIMIT), ended).await;
            // What the page shows now: still what it did, or a check of its own.
            looked = self.look(r).await.or_else(|| self.site_report(r));
        } else if looked.is_none() {
            looked = self.site_report(r);
        }
        let mut out = self.with_verification(r, Self::describe(r));
        if let Some(v) =
            looked.filter(|v| v.get("state").and_then(Value::as_str).is_some_and(|s| !is_live_name(s)))
        {
            out.entry("verification").or_insert(v);
        }
        Value::Object(out)
    }

    /// `check_wait {watch, kind}` (a wake command's call): until the hand-off holding this wake token
    /// ends, or [`WAIT_LIMIT`]. Every token is compared, in constant time (SR-72, SR-94), and only the
    /// kind, state and page id come back. A token of the other kind (`handoff` for a hand-off's wake, else
    /// a check's) is as unknown as no token: `gone`.
    pub(crate) async fn wait_watch(&self, watch: &str, handoff: bool) -> Value {
        let found = {
            let mut st = self.st();
            st.watches.retain(super::Watch::kept);
            let mut found = None;
            for w in &st.watches {
                if same_secret(w.token.as_bytes(), watch.as_bytes()) {
                    found = Some((w.page.clone(), w.state.clone()));
                }
            }
            found
        };
        let (kind, page, state) = match found {
            Some((page, super::Watched::Check(rx))) if !handoff => ("check", page, wait_end(rx).await),
            Some((page, super::Watched::Handoff(rx))) if handoff => ("handoff", page, wait_end(rx).await),
            _ => return json!({ "state": "gone" }),
        };
        json!({ "kind": kind, "state": state, "pageId": page })
    }

    /// The viewer's Done: Phantab looks for itself, since the owner may press it before the page has
    /// moved on.
    pub(crate) async fn owner_done(&self, r: &Arc<Rec>) -> EngineResult {
        let live = r.lock().verification.as_ref().is_some_and(|v| v.current().live());
        if !live {
            r.lock().handback = true;
            return Ok(json!({ "ready": true }));
        }
        let from = r.lock().verification.as_ref().and_then(|v| v.passkey.clone());
        if from.is_some() {
            // A passkey is the owner's own call: Done is his word that he gave it, or chose not to,
            // unless the site is plainly still waiting for it.
            if passkey::waiting(&r.page()).await {
                return Err(EngineError(
                    "The site is still waiting for your passkey. Give it in the pop-up, or close the pop-up, then press Done again."
                        .to_owned(),
                ));
            }
        } else if detect_within(&r.page(), WATCH_BUDGET).await != Seen::Nothing {
            return Err(EngineError(
                "The site still shows a check. Finish it, then press Done again.".to_owned(),
            ));
        }
        if let Some(v) = r.lock().verification.as_mut() {
            v.owner_done = true;
        }
        Ok(json!({ "ready": true }))
    }

    /// The viewer's Skip.
    pub(crate) fn owner_declined(r: &Rec) -> Value {
        if let Some(v) = r.lock().verification.as_mut() {
            v.declined = true;
        }
        json!({ "ready": true })
    }
}

pub(super) fn is_website(url: &str) -> bool {
    url.starts_with("http:") || url.starts_with("https:")
}

/// A watched state: one that ends, and its name.
pub(super) trait Ends: Copy + Send + Sync {
    fn ended(self) -> bool;
    fn name(self) -> &'static str;
}

impl Ends for CheckState {
    fn ended(self) -> bool {
        !self.live()
    }
    fn name(self) -> &'static str {
        CheckState::name(self)
    }
}

impl Ends for super::handoff_wake::WakeState {
    fn ended(self) -> bool {
        !self.live()
    }
    fn name(self) -> &'static str {
        super::handoff_wake::WakeState::name(self)
    }
}

/// Waits up to [`WAIT_LIMIT`] for a watched state to end; its name then, or the live one's at the limit.
async fn wait_end<S: Ends>(mut rx: watch::Receiver<S>) -> &'static str {
    let ended = tokio::time::timeout(WAIT_LIMIT, rx.wait_for(|s| s.ended())).await.map(|r| r.map(|s| *s));
    match ended {
        Ok(Ok(s)) => s.name(),
        // The hand-off went without an end state; nothing is left to wait for.
        Ok(Err(_)) => "gone",
        Err(_) => rx.borrow().name(),
    }
}

/// A reported state that is still live (a widget is reported but not yet a hand-off): the result's own
/// field is current for it, so `look`'s copy is not kept.
fn is_live_name(state: &str) -> bool {
    matches!(state, "checking" | "with-owner" | "resetting")
}

/// The `wake` command for a wake token: this binary, quoted, then `check-wait <token>`.
fn wake_command(watch: &str) -> Option<String> {
    wake_command_for("check-wait", watch)
}

/// A wake command: this binary, quoted, then `<verb> <token>`. Forward slashes, so the line runs as given
/// in a POSIX shell on Windows too. `None` if the binary's path is unknown.
pub(super) fn wake_command_for(verb: &str, watch: &str) -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let exe = exe.to_str()?;
    let exe = if cfg!(windows) { exe.replace('\\', "/") } else { exe.to_owned() };
    Some(format!("\"{exe}\" {verb} {watch}"))
}

fn kind_name(kind: CheckKind) -> &'static str {
    match kind {
        CheckKind::Wall => "wall",
        CheckKind::Widget => "widget",
        CheckKind::Passkey => "passkey",
    }
}

/// What the agent should do next, per kind and state. The link is posted once, as a plain line.
fn next_line(kind: CheckKind, state: CheckState, link: bool) -> &'static str {
    if kind == CheckKind::Passkey {
        return passkey_line(state, link);
    }
    match (state, link) {
        (CheckState::Checking, _) => {
            "A site is checking that a human is here. Leave this page alone for a moment and carry on with other sites; browser_wait {pageId, verification: true} returns once it clears or the owner has it."
        }
        (CheckState::WithOwner, true) => {
            "The owner has the check. Post the link once in your chat, as a plain line: \"A site needs you to confirm you're human: <link>\". Don't repeat it. Before you end your turn, start the wake command as a background command (in PowerShell, put & before it): it exits the moment the check ends, and your harness wakes you then. On waking, check the outcome at once. If the state is cleared, take a fresh snapshot before continuing. If verification failed, tell the owner in chat and ask before retrying. While your turn lasts, browser_wait {pageId, verification: true} also returns when the check ends."
        }
        (CheckState::WithOwner, false) => {
            "The check is open in the owner's Chrome. browser_wait {pageId, verification: true} returns once it clears; carry on with other sites meanwhile."
        }
        (CheckState::Resetting, _) => {
            "The site rejected the check, so Phantab is reloading the page for a fresh one, on the same link. Don't post the link again; browser_wait {pageId, verification: true} returns once the check ends."
        }
        (CheckState::Rejected, _) => {
            "The site rejected the check 4 times; Phantab set it up again after each of the first 3. The page is yours again. Tell the owner in chat and ask before trying again."
        }
        (CheckState::Cleared, _) => {
            "The check ended. The site may still have rejected it. Take a fresh snapshot before continuing. If verification failed, tell the owner in chat and ask before retrying."
        }
        (CheckState::Declined, _) => {
            "The owner chose not to solve this check now. Leave this site for now and tell the owner what is waiting on it."
        }
        (CheckState::Expired, _) => {
            "Nobody solved the check in 15 minutes and the link has stopped working. The page is yours again; tell the owner what is waiting on it."
        }
        (CheckState::Suspected, _) => {
            "Phantab reached the automatic pop-up limit for this page or site. If the owner wants to solve it, call browser_show {pageId, verification: true}."
        }
    }
}

/// What to do once an unanswered hand-off's page was closed ([`Engine::close_unanswered`]).
fn closed_line(kind: CheckKind) -> &'static str {
    if kind == CheckKind::Passkey {
        "Nobody gave the passkey in 15 minutes, so Phantab closed the page and the link has stopped working. Tell the owner what is waiting on it, and open the site again only once they can answer."
    } else {
        "Nobody solved the check in 15 minutes, so Phantab closed the page and the link has stopped working. Tell the owner what is waiting on it, and open the site again only once they can answer."
    }
}

/// [`next_line`] for a passkey hand-off: one line to the owner, in the agent's words, then wait.
fn passkey_line(state: CheckState, link: bool) -> &'static str {
    match (state, link) {
        (CheckState::Checking, _) => {
            "The site asked for the owner's passkey and Phantab is showing them the page. Leave this page alone; browser_wait {pageId, verification: true} returns once they have it."
        }
        (CheckState::WithOwner, true) => {
            "The site wants the owner's passkey, which only they can give, at their computer. Tell them once, as a plain line: \"<site> wants your passkey: confirm it in the pop-up on your computer (Bitwarden, Windows Hello or Touch ID) and I'll take it from there. Away from it? Open <link> to pick another way.\" Don't repeat it. Before you end your turn, start the wake command as a background command (in PowerShell, put & before it): it exits the moment they are done, and your harness wakes you then. While your turn lasts, browser_wait {pageId, verification: true} also returns then."
        }
        (CheckState::WithOwner, false) => {
            "The site wants the owner's passkey, which only they can give. Tell them once, as a plain line: \"<site> wants your passkey: confirm it in the pop-up on your computer (Bitwarden, Windows Hello or Touch ID) and I'll take it from there.\" browser_wait {pageId, verification: true} returns once they are done; carry on with other sites meanwhile."
        }
        // A passkey prompt is never reset (SR-102); these lines are only for completeness.
        (CheckState::Resetting, _) => {
            "Phantab is reloading the page for a fresh passkey prompt. browser_wait {pageId, verification: true} returns once the owner is done."
        }
        (CheckState::Rejected, _) => {
            "The site turned the passkey down 4 times. The page is yours again. Tell the owner in chat and ask before trying again."
        }
        (CheckState::Cleared, _) => {
            "The owner is done with the passkey and the page is yours again. Snapshot it to see whether the sign-in finished, and carry on."
        }
        (CheckState::Declined, _) => {
            "The owner chose not to give the passkey now. Leave this site for now and tell the owner what is waiting on it."
        }
        (CheckState::Expired, _) => {
            "Nobody gave the passkey in 15 minutes and the link has stopped working. The page is yours again; tell the owner what is waiting on it."
        }
        (CheckState::Suspected, _) => {
            "The site asked for a passkey, but nothing popped up. If the owner wants to give it, call browser_show {pageId, verification: true}."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(wall_title: bool, total: u64, empty: u64, usable: u64) -> Value {
        json!({ "wallTitle": wall_title, "fields": { "total": total, "empty": empty }, "usable": usable })
    }

    #[test]
    fn the_detector_rules() {
        // A wall by its title, with or without a frame.
        assert_eq!(classify(&state(true, 0, 0, 5), false), Seen::Check(CheckKind::Wall));
        // POC 7: a widget that is the page's only usable content is a wall.
        assert_eq!(classify(&state(false, 1, 1, 0), true), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&state(false, 0, 0, 0), true), Seen::Check(CheckKind::Wall));
        // A widget inside a form.
        assert_eq!(classify(&state(false, 1, 1, 4), true), Seen::Check(CheckKind::Widget));
        // Solved: every response field filled, even under a wall title.
        assert_eq!(classify(&state(true, 1, 0, 0), true), Seen::Nothing);
        assert_eq!(classify(&state(false, 2, 0, 4), true), Seen::Nothing);
        // A response field with no visible frame (an invisible reCAPTCHA) is not a check for the owner.
        assert_eq!(classify(&state(false, 1, 1, 4), false), Seen::Nothing);
        // An ordinary page.
        assert_eq!(classify(&state(false, 0, 0, 12), false), Seen::Nothing);
        // A loose title on an ordinary page (Google's "Security Checkup") is nothing. It is a wall with
        // next to nothing else on the page, with a captcha that shows, or with a check's frame that shows.
        let loose = |usable: u64, mark: bool| {
            let mut s = state(false, 0, 0, usable);
            s["looseTitle"] = json!(true);
            s["captchaMark"] = json!(mark);
            s
        };
        assert_eq!(classify(&loose(12, false), false), Seen::Nothing);
        // The edge the rule gives up: a slider a site draws inside four of its own links, with nothing
        // named for a captcha, is not recognised (`verify/slider-in-page`).
        assert_eq!(classify(&loose(NEARLY_EMPTY + 1, false), false), Seen::Nothing);
        // A small page with a field to type into is the site's own step ("One more step to finish
        // signing up"), and a check again once something on it is named for a captcha.
        let mut step = loose(NEARLY_EMPTY, false);
        step["typing"] = json!(true);
        assert_eq!(classify(&step, false), Seen::Nothing);
        step["captchaMark"] = json!(true);
        assert_eq!(classify(&step, false), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&loose(NEARLY_EMPTY, false), false), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&loose(0, false), false), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&loose(12, true), false), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&loose(12, false), true), Seen::Check(CheckKind::Wall));
        // A captcha with no loose title beside it says nothing by itself.
        let mut marked = state(false, 0, 0, 12);
        marked["captchaMark"] = json!(true);
        assert_eq!(classify(&marked, false), Seen::Nothing);
        // A page that did not answer the evaluate in shape counts as nothing, not a check.
        assert_eq!(classify(&json!(null), false), Seen::Nothing);
        // A site's own "I am human" box: a wall on a page full of the site's links, a widget in a form.
        let own = |check: &str| {
            let mut s = state(false, 0, 0, 80);
            s["humanCheck"] = json!(check);
            s
        };
        assert_eq!(classify(&own("wall"), false), Seen::Check(CheckKind::Wall));
        assert_eq!(classify(&own("widget"), false), Seen::Check(CheckKind::Widget));
        assert_eq!(classify(&state(false, 0, 0, 80), false), Seen::Nothing, "no box: nothing");
        let mut unknown = own("wall");
        unknown["humanCheck"] = json!(null);
        assert_eq!(classify(&unknown, false), Seen::Nothing);
    }

    // SR-69: a page with its owner and no debugger is watched through `lookQuiet`, with the same rules.
    #[test]
    fn a_quiet_look_follows_the_detector_rules() {
        let turnstile = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2";
        let look = |title: bool, usable: u64, frames: Value| json!({ "wallTitle": title, "fields": { "total": 0, "empty": 0 }, "usable": usable, "frames": frames });
        // A wall by its title, whatever its frames.
        assert_eq!(quiet_seen(&look(true, 3, json!([]))), Seen::Check(CheckKind::Wall));
        // A loose title: nothing on an ordinary page, a wall beside a check's frame that shows.
        let mut checkup = look(false, 12, json!([]));
        checkup["looseTitle"] = json!(true);
        assert_eq!(quiet_seen(&checkup), Seen::Nothing);
        checkup["frames"] = json!([{ "src": turnstile, "shows": true }]);
        assert_eq!(quiet_seen(&checkup), Seen::Check(CheckKind::Wall));
        // A check's frame that shows: a wall when nothing else can be used, else a widget.
        let shown = json!([{ "src": turnstile, "shows": true }]);
        assert_eq!(quiet_seen(&look(false, 0, shown.clone())), Seen::Check(CheckKind::Wall));
        assert_eq!(quiet_seen(&look(false, 4, shown)), Seen::Check(CheckKind::Widget));
        // Parked offscreen or hidden, or not a check's frame at all: nothing.
        assert_eq!(quiet_seen(&look(false, 0, json!([{ "src": turnstile, "shows": false }]))), Seen::Nothing);
        assert_eq!(
            quiet_seen(&look(false, 0, json!([{ "src": "https://ads.example/frame", "shows": true }]))),
            Seen::Nothing
        );
        // Solved: every response field filled.
        let mut solved = look(true, 0, json!([{ "src": turnstile, "shows": true }]));
        solved["fields"] = json!({ "total": 1, "empty": 0 });
        assert_eq!(quiet_seen(&solved), Seen::Nothing);
        // No answer (a page Chrome would not script, or the op failed): neither a check nor its absence.
        assert_eq!(quiet_seen(&json!(null)), Seen::Unknown);
        // A site's own "I am human" box stays a check while the owner has it, with no frame and a plain title.
        let mut own = look(false, 80, json!([]));
        own["humanCheck"] = json!("wall");
        assert_eq!(quiet_seen(&own), Seen::Check(CheckKind::Wall));
    }

    /// The extension's quiet read finds a site's own "I am human" box by the same text as `VERIFY_STATE`,
    /// so a hand-off the debugger began is not ended by a quiet read that cannot see its check.
    #[test]
    fn both_readers_find_a_sites_own_human_box_alike() {
        const QUIET: &str = include_str!("../../../../extension/src/look-quiet.js");
        let from = VERIFY_STATE.find("  // A site's own \"I am human\" box").unwrap();
        let to = from + VERIFY_STATE[from..].find("  return {").unwrap();
        let block = &VERIFY_STATE[from..to];
        assert!(block.contains("humanCheck = 'wall'"), "{block}");
        assert!(
            QUIET.contains(block),
            "extension/src/look-quiet.js must hold the same block:
{block}"
        );
        assert!(QUIET.contains("frames, humanCheck };"), "look-quiet.js returns humanCheck");
    }

    /// Both readers tell a wall title from a loose one by the same text, so the quiet read ends no
    /// hand-off the debugger began, and begins none it would not.
    #[test]
    fn both_readers_read_a_title_alike() {
        const QUIET: &str = include_str!("../../../../extension/src/look-quiet.js");
        let from = VERIFY_STATE.find("  // A title only a check page has").unwrap();
        let to = from + VERIFY_STATE[from..].find("  const captchaMark").unwrap();
        let to = to + VERIFY_STATE[to..].find('\n').unwrap();
        let block = &VERIFY_STATE[from..to];
        assert!(block.contains("const looseTitle = !wallTitle"), "{block}");
        assert!(
            QUIET.contains(block),
            "extension/src/look-quiet.js must hold the same block:
{block}"
        );
        assert!(block.contains("const typing = looseTitle &&"), "{block}");
        assert!(QUIET.contains("return { wallTitle, looseTitle, captchaMark, typing, fields:"));
    }

    // SR-69: a check `lookQuiet` cannot see keeps its page attached, so the watcher's "nothing" there
    // never ends a hand-off the owner is still on.
    #[test]
    fn a_check_the_quiet_look_cannot_see_keeps_the_page_attached() {
        let id = |s: &str| phantab_cdp::FrameId(s.to_owned());
        let frame = |me: &str, parent: Option<&str>, url: &str| phantab_cdp::FrameInfo {
            id: id(me),
            url: url.to_owned(),
            parent: parent.map(id),
            detached: false,
        };
        let turnstile = "https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/if/ov2";
        let main = frame("main", None, "https://shop.example/");
        // A check's frame in the main document: its element is read, so the page goes detached.
        let direct = [main.clone(), frame("c", Some("main"), turnstile)];
        assert!(!frames_hide_a_check(&direct, &id("main")));
        // The same check inside another site's frame (a login or checkout widget): stays attached.
        let nested = [
            main.clone(),
            frame("w", Some("main"), "https://login.example/widget"),
            frame("c", Some("w"), turnstile),
        ];
        assert!(frames_hide_a_check(&nested, &id("main")));
        // Another frame nested anywhere, with no check in it, changes nothing.
        let ads = [
            main.clone(),
            frame("w", Some("main"), "https://ads.example/slot"),
            frame("x", Some("w"), "https://ads.example/inner"),
        ];
        assert!(!frames_hide_a_check(&ads, &id("main")));
        // More frames than the quiet read lists: one past them could be the check.
        let mut many = vec![main];
        many.extend((0..QUIET_FRAMES).map(|i| frame(&format!("f{i}"), Some("main"), "https://ads.example/")));
        assert!(frames_hide_a_check(&many, &id("main")));
    }

    #[test]
    fn every_state_names_itself_and_says_what_next() {
        for s in [
            CheckState::Checking,
            CheckState::WithOwner,
            CheckState::Resetting,
            CheckState::Cleared,
            CheckState::Declined,
            CheckState::Expired,
            CheckState::Suspected,
            CheckState::Rejected,
        ] {
            assert_ne!(s.name(), "");
            for kind in [CheckKind::Wall, CheckKind::Widget, CheckKind::Passkey] {
                assert_ne!(next_line(kind, s, true), "");
                assert_ne!(next_line(kind, s, false), "");
            }
            assert_ne!(next_line(CheckKind::Passkey, s, true), next_line(CheckKind::Wall, s, true));
            assert_eq!(
                s.live(),
                matches!(s, CheckState::Checking | CheckState::WithOwner | CheckState::Resetting)
            );
            assert_eq!(is_live_name(s.name()), s.live(), "{}", s.name());
        }
        // The lines and the wake's say the site rejected it 4 times, after 3 resets.
        assert_eq!(MAX_RESETS, 3);
        assert!(next_line(CheckKind::Widget, CheckState::Rejected, false).contains("4 times"));
        // The owner is told of the passkey and the pop-up; the link is only for another way.
        for link in [true, false] {
            let line = next_line(CheckKind::Passkey, CheckState::WithOwner, link);
            assert!(line.contains("wants your passkey") && line.contains("Bitwarden"), "{line}");
            assert_eq!(line.contains("<link>"), link, "{line}");
        }
    }

    #[test]
    fn a_passkey_hand_off_ends_when_the_page_has_its_answer_or_moves_on() {
        use phantab_cdp::PasskeyAsks;
        let asks = |asked, pending, answered| Some(PasskeyAsks { asked, pending, answered, loading: 0 });
        let from = PasskeyFrom {
            url: "https://a.example/login".into(),
            asks: PasskeyAsks { asked: 1, pending: 1, answered: 0, loading: 0 },
        };
        let here = "https://a.example/login";
        // Waiting, or the pop-up closed with no answer: still the owner's.
        assert_eq!(passkey_rule(&from, here, asks(1, 1, 0)), Seen::Check(CheckKind::Passkey));
        assert_eq!(passkey_rule(&from, here, asks(1, 0, 0)), Seen::Check(CheckKind::Passkey));
        assert_eq!(
            passkey_rule(&from, "https://a.example/login#again", asks(2, 1, 0)),
            Seen::Check(CheckKind::Passkey)
        );
        // Answered, a new document at the same address, or another address.
        assert_eq!(passkey_rule(&from, here, asks(1, 0, 1)), Seen::Nothing);
        assert_eq!(passkey_rule(&from, here, asks(0, 0, 0)), Seen::Nothing);
        assert_eq!(passkey_rule(&from, "https://a.example/home", None), Seen::Nothing);
        // No frame answered: neither.
        assert_eq!(passkey_rule(&from, here, None), Seen::Unknown);
        assert_eq!(without_fragment("https://a.example/x?q=1#f"), "https://a.example/x?q=1");
    }
}
