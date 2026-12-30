//! The hand-off wake: `browser_show {pageId, wakeOn: {confirm?, error?}}` (THREAT-MODEL SR-94).
//!
//! An agent that hands a page to its owner (to pay, to confirm, to answer something only they can)
//! may declare, up front, a few plain phrases the site shows when that step went through or failed.
//! While the owner holds the tab, Phantab reads it through the extension's `lookFor` (no debugger is
//! attached: [`Engine::hand_to_owner`]), or by the same script over the debugger while they use the page in
//! Phantab Live, and, the first time one of them shows as something new,
//! ends the watch with its category, which wakes the agent's `handoff-wait` command. That is all it
//! does: the owner keeps the tab, nothing is attached, resumed, retried or clicked, and the agent
//! learns only `confirm` or `error`, never which phrase or any page text.
//!
//! What counts as new ([`Matcher`]): the watch reads its baseline right after the hand-off. A phrase
//! counts on the armed origin only, and only when, in the document read at the arm, a complete read
//! saw it absent earlier in the same visit, or it is in a document made after the baseline that was not
//! reached by reload or back/forward. A document reached by reload or back/forward, or made before the
//! arm, counts nothing at all. A read is complete only when the document had loaded and was read whole;
//! an incomplete one's misses are unknown, never proof that a phrase is gone. So a stale confirmation,
//! its reload (however slowly it loads), a back/forward return and a flicker never count. A phrase fires
//! once successive reads of one document, with no failed or off-origin read between them, have shown
//! it for [`STEADY`].

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use phantab_cdp::Arg;
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::Engine;
use super::record::Rec;
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{random_hex, truthy};

/// How often the watcher reads the page: one small script in the main frame each time.
const POLL: Duration = Duration::from_secs(1);
/// How long a phrase must keep showing, in one document, before it counts.
pub(crate) const STEADY: Duration = Duration::from_secs(1);
/// What one read may take. Past it the read counts as missed.
const READ_BUDGET: Duration = Duration::from_secs(2);
/// The most phrases a watch takes, in both lists together.
pub(crate) const MAX_PHRASES: usize = 8;
/// A phrase's length, in characters, once its spaces are collapsed.
const MIN_LEN: usize = 3;
const MAX_LEN: usize = 100;

/// Where a hand-off's watch is. `Watching` is live; every other state is its single, final answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WakeState {
    Watching,
    Confirm,
    Error,
    /// The page was handed back (`browser_resume`) before a phrase showed.
    Returned,
    /// The tab closed, or the page's record ended (released, forgotten).
    Closed,
    /// No phrase showed within [`super::verify::EXPIRY`] of the arm.
    Expired,
}

impl WakeState {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Watching => "watching",
            Self::Confirm => "confirm",
            Self::Error => "error",
            Self::Returned => "returned",
            Self::Closed => "closed",
            Self::Expired => "expired",
        }
    }

    pub(crate) fn live(self) -> bool {
        self == Self::Watching
    }
}

/// Which list a phrase came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Confirm,
    Error,
}

/// A parsed `wakeOn`: each phrase, collapsed and lower-cased, with its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WakeOn {
    pub phrases: Vec<(Kind, String)>,
}

/// A watch armed on a record (`RecState::wake`): the page's origin at the arm, what it looks for, and
/// its state, which the `watches` entry beside it hands to `handoff-wait`.
#[derive(Debug)]
pub(crate) struct Armed {
    pub id: u64,
    pub origin: String,
    pub phrases: Vec<(Kind, String)>,
    pub started: Instant,
    pub state: watch::Sender<WakeState>,
}

/// Each armed watch's own number, so a watcher task never ends a later watch on the same record.
static NEXT_WATCH: AtomicU64 = AtomicU64::new(1);

/// Sends a watch's final state, unless it already has one.
fn finish(w: &Armed, state: WakeState) {
    w.state.send_if_modified(|s| {
        let live = s.live();
        if live {
            *s = state;
        }
        live
    });
}

/// A URL's origin (`https://shop.example`), only for an http(s) page.
pub(super) fn website_origin(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    matches!(u.scheme(), "http" | "https").then(|| u.origin().ascii_serialization())
}

fn norm(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// `wakeOn`'s rules. An error names the rule broken, never the phrase.
pub(crate) fn parse_wake_on(v: &Value) -> EngineResult<WakeOn> {
    let bad = |rule: &str| EngineError(format!("wakeOn: {rule}"));
    let Value::Object(m) = v else {
        return Err(bad("give an object, {confirm: [phrases], error: [phrases]}."));
    };
    if m.keys().any(|k| k != "confirm" && k != "error") {
        return Err(bad("takes only confirm and error, each a list of phrases."));
    }
    let mut phrases = Vec::new();
    for (key, kind) in [("confirm", Kind::Confirm), ("error", Kind::Error)] {
        let Some(list) = m.get(key) else { continue };
        let Value::Array(list) = list else {
            return Err(bad(&format!("{key} must be a list of phrases.")));
        };
        for p in list {
            let Value::String(p) = p else {
                return Err(bad("every phrase is a string."));
            };
            if p.chars().any(char::is_control) {
                return Err(bad("a phrase holds no control characters (no line breaks or tabs)."));
            }
            let n = norm(p);
            if !(MIN_LEN..=MAX_LEN).contains(&n.chars().count()) || p.chars().count() > MAX_LEN {
                return Err(bad(&format!(
                    "each phrase is {MIN_LEN} to {MAX_LEN} characters: the words the site shows, as plain text."
                )));
            }
            if phrases.iter().any(|(_, q)| *q == n) {
                return Err(bad("each phrase once, in one list only."));
            }
            phrases.push((kind, n));
        }
    }
    if phrases.is_empty() || phrases.len() > MAX_PHRASES {
        return Err(bad(&format!("1 to {MAX_PHRASES} phrases in all.")));
    }
    Ok(WakeOn { phrases })
}

/// One read of the page, as `lookFor` answered it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Read {
    /// No answer, a late one, or one that makes no sense: a missed read.
    Failed,
    /// The tab is on another origin; nothing was read.
    Off,
    On {
        /// The document's `performance.timeOrigin`: a new one for every document.
        doc: f64,
        /// The page's clock when it was read, on the same scale.
        at: f64,
        /// Not reached by reload or back/forward.
        fresh_nav: bool,
        /// The document had loaded and was read whole: only then does a miss mean absent.
        complete: bool,
        hits: Vec<bool>,
    },
}

pub(crate) fn parse_read(v: &Value, phrases: usize) -> Read {
    if v.get("onOrigin").and_then(Value::as_bool) == Some(false) {
        return Read::Off;
    }
    let num = |k: &str| v.get(k).and_then(Value::as_f64).filter(|n| n.is_finite());
    let hits: Option<Vec<bool>> =
        v.get("hits").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_bool).collect());
    match (v.get("onOrigin").and_then(Value::as_bool), num("doc"), num("at"), hits) {
        (Some(true), Some(doc), Some(at), Some(hits)) if hits.len() == phrases => Read::On {
            doc,
            at,
            fresh_nav: !matches!(v.get("via").and_then(Value::as_str), Some("reload" | "back_forward")),
            complete: v.get("complete").and_then(Value::as_bool) == Some(true),
            hits,
        },
        _ => Read::Failed,
    }
}

/// Decides, read by read, whether a phrase showed as something new and stayed. Pure: the watcher feeds
/// it each read and the time it came back.
#[derive(Debug)]
pub(crate) struct Matcher {
    kinds: Vec<Kind>,
    base_doc: f64,
    armed_at: f64,
    /// The document of the last read on the origin; none after a read off it.
    doc: Option<f64>,
    /// The current document is the one read at the arm: a phrase counts there once seen absent.
    base: bool,
    /// The current document is one made after the arm and not reached by reload or back/forward: every
    /// phrase in it counts. A document neither `base` nor `fresh` counts nothing.
    fresh: bool,
    /// Per phrase: seen absent, by a complete read, in this visit to the current document.
    absent: Vec<bool>,
    /// Per phrase: since when it has shown, in reads of the current document with no gap.
    since: Vec<Option<Instant>>,
}

impl Matcher {
    /// From the baseline read; `None` unless it read the page on its origin.
    pub(crate) fn new(kinds: Vec<Kind>, baseline: &Read) -> Option<Self> {
        let Read::On { doc, at, complete, hits, .. } = baseline else { return None };
        if hits.len() != kinds.len() {
            return None;
        }
        Some(Self {
            since: vec![None; kinds.len()],
            absent: hits.iter().map(|h| *complete && !h).collect(),
            kinds,
            base_doc: *doc,
            armed_at: *at,
            doc: Some(*doc),
            base: true,
            fresh: false,
        })
    }

    /// Takes one read; the kind that fires with it, if one does. An error wins a tie.
    pub(crate) fn feed(&mut self, read: &Read, now: Instant) -> Option<Kind> {
        let Read::On { doc, fresh_nav, complete, hits, .. } = read else {
            // A missed read breaks every count; off the origin, the document is not known either.
            self.since.iter_mut().for_each(|s| *s = None);
            if *read == Read::Off {
                self.doc = None;
            }
            return None;
        };
        if hits.len() != self.kinds.len() {
            self.since.iter_mut().for_each(|s| *s = None);
            return None;
        }
        if self.doc.is_none_or(|d| d.to_bits() != doc.to_bits()) {
            self.doc = Some(*doc);
            self.base = doc.to_bits() == self.base_doc.to_bits();
            self.fresh = *fresh_nav && !self.base && *doc > self.armed_at;
            self.absent.iter_mut().for_each(|a| *a = false);
            self.since.iter_mut().for_each(|s| *s = None);
        }
        let mut fired = None;
        for (i, hit) in hits.iter().enumerate() {
            if !hit {
                // A miss in an incomplete read (loading, no body, cut short) is unknown, not absent.
                if *complete {
                    self.absent[i] = true;
                }
                self.since[i] = None;
                continue;
            }
            if !(self.fresh || (self.base && self.absent[i])) {
                continue;
            }
            let since = *self.since[i].get_or_insert(now);
            if now.duration_since(since) >= STEADY && fired != Some(Kind::Error) {
                fired = Some(self.kinds[i]);
            }
        }
        fired
    }
}

/// The extension's `lookFor` script as the function it exports.
fn look_for_function() -> &'static str {
    const SCRIPT: &str = include_str!("../../../../extension/src/look-for.js");
    let function = SCRIPT.split_once("export const lookFor = ").map_or("", |(_, f)| f);
    function.trim_end().trim_end_matches(';')
}

/// The `wake` command for a hand-off's token: this binary, quoted, then `handoff-wait <token>`.
fn wake_command(token: &str) -> Option<String> {
    super::verify::wake_command_for("handoff-wait", token)
}

const WATCHING: &str = "The owner has the tab, and Phantab watches it for one of your phrases. Before you end your turn, start the wake command as a background command (in PowerShell, put & before it): it exits once one of your phrases shows as something new (confirm or error), the owner hands the page back, the tab closes, or 15 minutes pass, and your harness wakes you then. The wake is only a hint, never a verdict: the owner still holds the tab, so don't resume, retry or act on it. Verify the outcome another way (open the site's orders or account page in a new page, or ask the owner), carry on, and call browser_resume only once the owner says they are done with it.";

/// The result field of a watch that could not be armed. The hand-off itself went ahead.
fn unavailable(reason: &str) -> Value {
    json!({ "state": "unavailable", "reason": reason, "next": "The owner has the tab as usual, but no wake will come. Ask them to tell you when they are done, and call browser_resume once they do." })
}

impl Engine {
    /// The checks `show {wakeOn}` makes before it shows anything. `Ok(None)` without `wakeOn`.
    pub(crate) fn wake_on_refusal(&self, r: &Rec, args: &Value) -> EngineResult<Option<WakeOn>> {
        let Some(v) = args.get("wakeOn").filter(|v| !v.is_null()) else { return Ok(None) };
        let wake = parse_wake_on(v)?;
        let on = |k: &str| args.get(k).is_some_and(truthy);
        if on("release") || on("verification") {
            return Err(EngineError(
                "wakeOn: only on an ordinary hand-off, not with release or verification (a check has its own wake)."
                    .to_owned(),
            ));
        }
        let (isolated, paused, armed, url) = {
            let s = r.lock();
            (s.isolated.is_some(), s.paused, s.wake.is_some(), s.page.url())
        };
        if isolated {
            return Err(EngineError(
                "wakeOn: an isolated page is shown through the live view, which has no wake. Use browser_show without wakeOn."
                    .to_owned(),
            ));
        }
        if paused || armed {
            return Err(EngineError(
                "wakeOn: the owner already has this page, and a hand-off's watch is set once, when it starts. Wait for their handback (browser_resume), then hand it over again."
                    .to_owned(),
            ));
        }
        if website_origin(&url).is_none() {
            return Err(EngineError("wakeOn: only on an http(s) page.".to_owned()));
        }
        if !self.knows_look_for(&r.profile) {
            return Err(EngineError(
                "wakeOn: the phantab bridge extension in this Chrome is older than this phantab and cannot watch a page. Update it (phantab update), then try again."
                    .to_owned(),
            ));
        }
        Ok(Some(wake))
    }

    /// Whether the profile's extension has `lookFor`: from 0.6.9, or one of this phantab's own version or
    /// later (a build from this same source, before its release).
    fn knows_look_for(&self, profile: &str) -> bool {
        let bridge = self.bridge();
        bridge.extension_at_least(profile, &[0, 6, 9])
            || bridge.extension_at_least(profile, &crate::mcp::version_numbers(env!("CARGO_PKG_VERSION")))
    }

    /// Arms the watch once `show` has handed the page over, and answers `show`'s `handoffWake` field.
    /// Never fails the hand-off: a page it cannot watch answers `unavailable`.
    pub(crate) async fn arm_wake(&self, r: &Arc<Rec>, wake: WakeOn) -> Value {
        let (theirs, url) = {
            let s = r.lock();
            ((s.handed || s.in_live()) && s.tab_id.is_some(), s.agent_url())
        };
        if !theirs {
            return unavailable(
                "this page stays attached while the owner has it (a remote viewer, a passkey or a check), so it cannot be watched quietly.",
            );
        };
        let Some(origin) = website_origin(&url) else {
            return unavailable("the page is not on an http(s) site.");
        };
        let phrases: Vec<String> = wake.phrases.iter().map(|(_, p)| p.clone()).collect();
        let baseline = self.look_for(r, &origin, &phrases).await;
        let kinds: Vec<Kind> = wake.phrases.iter().map(|(k, _)| *k).collect();
        let Some(matcher) = Matcher::new(kinds, &baseline) else {
            return unavailable("the page could not be read on its site just now.");
        };
        let Ok(token) = random_hex(24) else { return unavailable("no wake token could be made.") };
        let (tx, rx) = watch::channel(WakeState::Watching);
        let id = {
            let mut s = r.lock();
            // The owner may have handed it back already, while the baseline was read.
            if !(s.handed || s.in_live()) || s.wake.is_some() {
                drop(s);
                return unavailable("the page was handed back before its watch began.");
            }
            let id = NEXT_WATCH.fetch_add(1, Ordering::Relaxed);
            s.wake = Some(Armed { id, origin, phrases: wake.phrases, started: Instant::now(), state: tx });
            id
        };
        // The engine lock after the record's, never inside it (as `verify::pop_up`).
        {
            let mut st = self.st();
            st.watches.retain(super::Watch::kept);
            st.watches.push(super::Watch {
                token: token.clone(),
                page: r.id.clone(),
                made: Instant::now(),
                state: super::Watched::Handoff(rx),
            });
        }
        tracing::info!(page = %r.id, "hand-off wake armed");
        if let (Some(me), r) = (self.arc(), Arc::clone(r)) {
            tokio::spawn(async move { me.watch_wake(r, id, matcher).await });
        }
        let mut out = Map::new();
        out.insert("state".into(), json!(WakeState::Watching.name()));
        if let Some(cmd) = wake_command(&token) {
            out.insert("wake".into(), json!(cmd));
        }
        out.insert("next".into(), json!(WATCHING));
        Value::Object(out)
    }

    /// One `lookFor` read, within [`READ_BUDGET`]: through the extension while the page is an ordinary tab, and
    /// through its debugger while the owner has it in Phantab Live, where the extension reads nothing.
    async fn look_for(&self, r: &Rec, origin: &str, phrases: &[String]) -> Read {
        let (handed, live, tab, page) = {
            let s = r.lock();
            (s.handed, s.in_live(), s.tab_id, s.page.clone())
        };
        let read = async {
            if let Some(tab) = tab.filter(|_| handed) {
                let args = json!({ "tabId": tab, "origin": origin, "phrases": phrases });
                return self.bridge().op_in(&r.profile, "lookFor", args).await.ok();
            }
            if !live {
                return None;
            }
            let args = vec![Arg::Value(json!(origin)), Arg::Value(json!(phrases))];
            page.evaluate(&page.main_frame().ok()?, look_for_function(), args).await.ok()
        };
        match tokio::time::timeout(READ_BUDGET, read).await {
            Ok(Some(v)) => parse_read(&v, phrases.len()),
            Ok(None) | Err(_) => Read::Failed,
        }
    }

    /// The watch's own task, outside the service queue. Reads are one at a time, each awaited, so an
    /// answer always belongs to the read the matcher takes it as.
    async fn watch_wake(self: Arc<Self>, r: Arc<Rec>, id: u64, mut matcher: Matcher) {
        loop {
            tokio::time::sleep(POLL).await;
            let (started, origin, phrases) = {
                let s = r.lock();
                let Some(w) = s.wake.as_ref().filter(|w| w.id == id) else { return };
                let phrases: Vec<String> = w.phrases.iter().map(|(_, p)| p.clone()).collect();
                (w.started, w.origin.clone(), phrases)
            };
            if !self.alive(&r) {
                Self::end_wake(&r, WakeState::Closed);
                return;
            }
            if started.elapsed() >= super::verify::EXPIRY {
                Self::end_wake(&r, WakeState::Expired);
                return;
            }
            let read = self.look_for(&r, &origin, &phrases).await;
            if let Some(kind) = matcher.feed(&read, Instant::now()) {
                let state = if kind == Kind::Confirm { WakeState::Confirm } else { WakeState::Error };
                // Only the category is logged, never the phrase.
                tracing::info!(page = %r.id, state = state.name(), "hand-off wake");
                Self::end_wake_id(&r, id, state);
                return;
            }
        }
    }

    /// Ends the record's watch, if it has a live one, with `state`: its single, final answer.
    pub(crate) fn end_wake(r: &Rec, state: WakeState) {
        let armed = r.lock().wake.take();
        if let Some(w) = armed {
            finish(&w, state);
        }
    }

    /// [`Self::end_wake`] for the watch `id` only, under one lock: a later watch is not this task's.
    fn end_wake_id(r: &Rec, id: u64, state: WakeState) {
        let armed = {
            let mut s = r.lock();
            if s.wake.as_ref().is_some_and(|w| w.id == id) { s.wake.take() } else { None }
        };
        if let Some(w) = armed {
            finish(&w, state);
        }
    }
}
