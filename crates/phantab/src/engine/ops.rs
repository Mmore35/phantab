//! The engine's calls: `get`, `pages`, `adopt`, `open`, `tabs`, `attach`, `snapshot`, `lock`,
//! `screenshot`, `wait`, `act`, `show`, `resume`, `close`, `release`, `viewer` and `dispose`.

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use phantab_cdp::{BoundingBox, Browser, CdpError, LaunchOptions, OFF_LIMITS, Page, PageOptions};
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use super::handoff_wake::website_origin;
use super::read::{Abort, MAX_FROM, ReadOn, capture, on_abort, poll_until, read_page, settle, take_bound};
use super::record::{Fields, Rec};
use super::recover::Failed;
use super::{Engine, PAGE_TEXT_LIMIT, cut};
use crate::bridge::{Profile, TabId};
use crate::engine_api::{EngineError, EngineResult};
use crate::page_js::PRESENT;
use crate::signin::{Phase, SignInRecord};
use crate::util::{js_string, random_hex, same_secret, truthy};

const UNKNOWN_PAGE: &str = "Unknown page or page belongs to another agent session.";
pub(super) const NAVIGATE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long `open` waits for its page: the navigation time limit. A test build (`test-seams`, which a
/// release build cannot turn on) takes a shorter one from `PHANTAB_TEST_OPEN_WAIT_MS`, so a lane test
/// reaches it without waiting 30 seconds.
pub(super) fn open_wait() -> Duration {
    #[cfg(feature = "test-seams")]
    if let Some(ms) = std::env::var("PHANTAB_TEST_OPEN_WAIT_MS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_millis(ms);
    }
    NAVIGATE_TIMEOUT
}
/// SR-8: viewer actions per token per second.
pub(crate) const VIEWER_ACTIONS_PER_SECOND: usize = 20;
/// Pointer moves per second, counted apart from the actions: a drag across a slider sends a stream of
/// them, and 30 a second keeps it smooth (the plan's POC 3).
pub(crate) const VIEWER_MOVES_PER_SECOND: usize = 30;

/// How long `browser_wait` looks for a selector or text when `seconds` is left out.
const WAIT_FOR: Duration = Duration::from_secs(15);

/// `browser_wait`'s time for a selector or text: the `seconds` asked for, at most 60 as a plain pause is,
/// else [`WAIT_FOR`]. A fixed 15 s cut short every longer wait an agent asked for.
fn wait_within(seconds: Option<f64>) -> Duration {
    seconds.map_or(WAIT_FOR, |s| Duration::from_secs_f64(s.min(60.0)))
}

/// Room around a check in the zoomed view, in CSS pixels, so its edges and labels show.
const ZOOM_PAD: f64 = 40.0;
/// How far the zoom may enlarge a check; past this a phone shows JPEG blur, not detail.
const ZOOM_MAX: f64 = 3.0;
/// The width a zoomed view aims for: a phone held upright.
const ZOOM_WIDTH: f64 = 480.0;
/// Adds whether a window the OS hook showed ended up in front (`onScreen`) to a result, with what to tell
/// the owner when it did not.
pub(super) fn on_screen_fields(m: &mut Map<String, Value>, front: bool) {
    m.insert("onScreen".into(), Value::Bool(front));
    if !front {
        m.insert("note".into(), Value::String(BEHIND_NOTE.to_owned()));
    }
}

/// What the agent tells the owner when a shown window is still behind another (`onScreen: false`).
const BEHIND_NOTE: &str = "The page's window opened behind the app the owner is using, and its Chrome button on the taskbar is flashing. Tell the owner to click that flashing button to bring the page up.";

/// Spends one of `limit` a second from `times`, or refuses. "Too many …" is the wording the service
/// maps to 429 (SR-8).
pub(super) fn spend(
    times: &mut std::collections::VecDeque<Instant>,
    limit: usize,
    what: &str,
) -> EngineResult<()> {
    let now = Instant::now();
    while times.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(1)) {
        times.pop_front();
    }
    if times.len() >= limit {
        return Err(EngineError(format!("Too many {what}: at most {limit} a second.")));
    }
    times.push_back(now);
    Ok(())
}

/// The zoomed view around a check's box: padded, kept inside the viewport, scaled up to fit a phone.
pub(crate) fn zoom_clip(b: BoundingBox, vw: f64, vh: f64) -> (BoundingBox, f64) {
    let x = (b.x - ZOOM_PAD).max(0.0);
    let y = (b.y - ZOOM_PAD).max(0.0);
    let right = (b.x + b.width + ZOOM_PAD).min(vw.max(x + 1.0));
    let bottom = (b.y + b.height + ZOOM_PAD).min(vh.max(y + 1.0));
    let clip = BoundingBox { x, y, width: (right - x).max(1.0), height: (bottom - y).max(1.0) };
    let scale = (ZOOM_WIDTH / clip.width).clamp(1.0, ZOOM_MAX);
    (clip, scale)
}

/// Kept on the viewer itself, so even a second handoff of the same page starts without a note.
#[derive(Clone)]
pub(crate) struct HandoffNote {
    origin: String,
    text: String,
}

impl HandoffNote {
    pub(super) fn current<'a>(slot: &'a mut Option<Self>, url: &str) -> Option<&'a str> {
        let note = slot.as_ref()?;
        if website_origin(url).as_ref() != Some(&note.origin) {
            *slot = None;
        }
        slot.as_ref().map(|n| n.text.as_str())
    }

    pub(super) fn from_args(args: &Value, page: &Page) -> EngineResult<Option<Self>> {
        let Some(value) = arg(args, "handoffNote") else { return Ok(None) };
        let invalid =
            || EngineError("handoffNote: use one line of 1 to 160 plain text characters.".to_owned());
        let text = value.as_str().ok_or_else(invalid)?;
        if text.trim().is_empty()
            || text.chars().count() > 160
            || text
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            return Err(invalid());
        }
        Ok(website_origin(&page.url()).map(|origin| Self { origin, text: text.trim().to_owned() }))
    }
}

impl super::Viewer {
    pub(super) fn note_for(&mut self, url: &str) -> Option<&str> {
        HandoffNote::current(&mut self.note, url)
    }
}

/// One live-view frame. During a check it is zoomed onto the check's frame (unless the owner asked for
/// the whole page), so a phone shows it big enough to use. `clip` says what the image covers, in the
/// page's viewport coordinates, so the viewer can turn a tap on the image into a page point.
pub(super) async fn viewer_frame(page: &Page, checking: bool, passkey: bool, args: &Value) -> EngineResult {
    let whole = args.get("whole").is_some_and(truthy);
    let target = if checking && !passkey && !whole { super::verify::challenge_box(page).await } else { None };
    let view = page.visual_viewport().await?;
    let (image, clip, scale) = if let Some(b) = target {
        let (clip, scale) = zoom_clip(b, view.width, view.height);
        (page.screenshot_jpeg_clip(75, clip, scale).await?, clip, scale)
    } else {
        let clip = BoundingBox { x: 0.0, y: 0.0, width: view.width, height: view.height };
        (capture(page, 75).await?, clip, 1.0)
    };
    Ok(json!({
        "image": image,
        "url": super::report_url(&page.url()),
        "checking": checking,
        // A passkey hand-off: the page says so, and asks for the pop-up, not a check.
        "passkey": passkey,
        "zoomed": target.is_some(),
        "clip": { "x": clip.x, "y": clip.y, "width": clip.width, "height": clip.height, "scale": scale },
    }))
}

pub(super) fn arg<'a>(args: &'a Value, key: &str) -> Option<&'a Value> {
    args.get(key).filter(|v| !v.is_null())
}

/// A `fill` or `type` step's text, which must be a string: `Supply text to <verb>.` otherwise.
pub(super) fn text_to(args: &Value, verb: &str) -> Result<String, Failed> {
    match arg(args, "text") {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(Failed::Settled(EngineError(format!("Supply text to {verb}.")))),
    }
}

/// The point `actionable.js` gave for a selector's element that only an open shadow root has, read back
/// from the wait's failure: `… (an open shadow root has it at 32,192: click_xy reaches it …`.
pub(super) fn in_shadow_at(e: &Failed) -> Option<(f64, f64)> {
    let (Failed::Settled(EngineError(m)) | Failed::Unsure(EngineError(m))) = e;
    shadow_point(m)
}

/// [`in_shadow_at`] for the failure's words alone.
pub(super) fn shadow_point(m: &str) -> Option<(f64, f64)> {
    let (_, at) = m.split_once(": not found in the document (an open shadow root has it at ")?;
    let (x, rest) = at.split_once(',')?;
    let (y, _) = rest.split_once(": click_xy reaches it")?;
    Some((x.parse().ok()?, y.parse().ok()?))
}

/// `act`'s action. A click given a point and no selector is a click at that point: agents reading a
/// snapshot's `32,192` wrote `click` with x and y, in 5 of 25 of one task's runs in climb
/// 2026-11-13-phantab-2x-faster-than-competition, and each spent a call on the failure.
fn act_action(args: &Value) -> EngineResult<String> {
    let action = arg_str(args, "action").unwrap_or_else(|| "undefined".to_owned());
    let selector_given = matches!(arg(args, "selector"), Some(Value::String(_)));
    if action == "click" && !selector_given && arg(args, "x").is_some() && arg(args, "y").is_some() {
        return Ok("click_xy".to_owned());
    }
    if ["click", "fill", "select"].contains(&action.as_str()) && !selector_given {
        let point = if action == "click" { ", or x and y to click at a point" } else { "" };
        return Err(EngineError(format!("Supply a selector to {action}{point}.")));
    }
    Ok(action)
}

/// A mouse click at a point. If only the release times out, the button stays recorded as pressed and every
/// later click refuses, so a failed click resets the mouse.
pub(super) async fn click_at(p: &Page, x: f64, y: f64) -> Result<(), CdpError> {
    let clicked = p.mouse_click(x, y).await;
    if clicked.is_err() {
        let page = p.clone();
        super::relay::fire(async move {
            let _ = page.mouse_reset().await;
        });
    }
    clicked
}

pub(super) fn arg_str(args: &Value, key: &str) -> Option<String> {
    arg(args, key).map(|v| js_string(Some(v)))
}

/// JavaScript's `typeof` of a JSON value (absent is `undefined`).
pub(super) fn type_of(v: Option<&Value>) -> &'static str {
    match v {
        None => "undefined",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Null | Value::Array(_) | Value::Object(_)) => "object",
    }
}

/// A write on a page the owner has.
pub(super) const HANDED_OVER: &str = "Page is handed to the owner. Wait for handback, then resume.";

pub(super) fn is_website(url: &str) -> bool {
    url.starts_with("http:") || url.starts_with("https:")
}

/// `unconfirmed(e, what)`: a slow page can outlast the protocol timeout on an input event and still apply
/// it, and a resend then types twice. phantab: a covered click is left as it is: nothing was sent, and
/// its text names what covers the element, which the page chose (an `id` can read "timed out").
pub(super) fn unconfirmed(e: EngineError, what: &str) -> EngineError {
    if !e.0.starts_with(phantab_cdp::COVERED_PREFIX) && e.0.to_lowercase().contains("timed out") {
        EngineError(format!(
            "{what}: the page did not confirm in time, but it may still have landed. Screenshot before repeating it."
        ))
    } else {
        e
    }
}

/// Runs `f` unless `signal` aborts first (a locator's `{signal}`).
pub(super) async fn abortable<T>(
    signal: &Abort,
    f: impl Future<Output = Result<T, CdpError>>,
) -> EngineResult<T> {
    tokio::select! {
        r = f => r.map_err(EngineError::from),
        () = on_abort(Some(signal)) => Err(EngineError("The operation was aborted.".to_owned())),
    }
}

fn origin(url: &str) -> EngineResult<String> {
    let u = url::Url::parse(url).map_err(|_| EngineError("Invalid URL".to_owned()))?;
    Ok(u.origin().ascii_serialization())
}

impl Engine {
    pub(crate) fn validate_url(url: Option<&Value>) -> EngineResult<String> {
        let u = url::Url::parse(&js_string(url)).map_err(|_| EngineError("Invalid URL".to_owned()))?;
        if !["http", "https"].contains(&u.scheme()) {
            return Err(EngineError("Only HTTP(S) website URLs are accepted.".to_owned()));
        }
        Ok(u.to_string())
    }

    /// Why `owner` has no page `id`: Phantab closed it on an unanswered check, or it never had one.
    pub(super) fn gone_page(&self, id: &str, owner: &str) -> EngineError {
        self.closed_check(id, owner).unwrap_or_else(|| EngineError(UNKNOWN_PAGE.to_owned()))
    }

    /// `get(id, owner, write)`.
    pub(crate) fn get(&self, id: &str, owner: &str, write: bool) -> EngineResult<Arc<Rec>> {
        let r = self.find(id).filter(|r| r.lock().owner == owner).ok_or_else(|| self.gone_page(id, owner))?;
        // A filled password must not be left for a screenshot after a site's Show-password toggle, or a
        // later action.
        let held: Arc<dyn SignInRecord> = Arc::clone(&r) as Arc<dyn SignInRecord>;
        crate::signin::check_call(&held)?;
        if write && let Some(refusal) = self.verification_refusal(&r).or_else(|| self.site_refusal(&r)) {
            return Err(refusal);
        }
        let mut s = r.lock();
        if write && s.paused {
            return Err(EngineError(HANDED_OVER.to_owned()));
        }
        s.touched = Instant::now();
        s.dashboard_activity = Some(s.touched);
        drop(s);
        Ok(r)
    }

    /// [`Self::get`] for a read of the page itself: refused while its owner has it in Phantab Live, as every
    /// read is while they have it as an ordinary tab ([`super::recover::HANDED`]).
    pub(crate) fn get_to_read(&self, id: &str, owner: &str) -> EngineResult<Arc<Rec>> {
        let r = self.get(id, owner, false)?;
        Self::readable(&r)?;
        Ok(r)
    }

    fn readable(r: &Rec) -> EngineResult<()> {
        if r.lock().in_live() { Err(EngineError(super::recover::IN_LIVE.to_owned())) } else { Ok(()) }
    }

    /// `pages(owner)`. Another session's orphaned handoff shows only its pageId, mode and origin (SR-29).
    pub(crate) fn pages(&self, owner: &str) -> Value {
        let records = self.st().records.clone();
        let list = records
            .iter()
            .filter_map(|r| {
                let (mine, orphaned) = {
                    let s = r.lock();
                    (s.owner == owner, s.orphaned)
                };
                if !mine && !orphaned {
                    return None;
                }
                let mut d = Self::describe(r);
                if !mine {
                    // SR-29: pageId, mode and the origin (kept under `url`), nothing else: no path,
                    // query, fragment, title or detach text, which can carry what the page said.
                    let url = d.get("url").and_then(Value::as_str).unwrap_or("");
                    let origin = url::Url::parse(url)
                        .map_or_else(|_| String::new(), |u| u.origin().ascii_serialization());
                    d.retain(|k, _| k == "pageId" || k == "mode");
                    d.insert("url".into(), Value::String(origin));
                }
                d.insert("orphaned".into(), Value::Bool(orphaned));
                Some(Value::Object(d))
            })
            .collect();
        Value::Array(list)
    }

    /// `adopt(id, owner, confirmed)`. Only `guardrails: full` asks for the owner's confirmation first
    /// (`docs/GUARDRAILS.md`).
    pub(crate) fn adopt(&self, id: &str, owner: &str, confirmed: bool) -> EngineResult<Arc<Rec>> {
        let confirmed = confirmed || !self.guardrails().full();
        let r = self.find(id);
        let Some(r) = r.filter(|r| r.lock().orphaned && confirmed) else {
            return Err(EngineError(
                "Recover only an orphaned handoff after explicit owner confirmation.".to_owned(),
            ));
        };
        {
            let mut s = r.lock();
            owner.clone_into(&mut s.owner);
            s.orphaned = false;
        }
        Ok(r)
    }

    /// `open`'s url and mode, checked in its order. [`Self::ready_for`] reads them too.
    pub(crate) fn open_args(args: &Value) -> EngineResult<(String, String)> {
        let url = Self::validate_url(arg(args, "url"))?;
        let mode = arg_str(args, "mode").unwrap_or_else(|| "shared-hidden".to_owned());
        // SR-33: any other string is refused, not stored as the mode with a workspace opened; that text
        // would show in other sessions' `pages`.
        if !matches!(mode.as_str(), "shared-hidden" | "visible" | "isolated-headless") {
            return Err(EngineError("mode is shared-hidden, visible or isolated-headless.".to_owned()));
        }
        Ok((url, mode))
    }

    /// A missing or unusable display hint must never prevent an open.
    pub(super) fn initiative(args: &Value) -> Option<String> {
        args.get("initiative")
            .and_then(Value::as_str)
            .filter(|id| {
                (1..=64).contains(&id.len())
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
            .map(str::to_owned)
    }

    /// `open(owner, {url, mode, profile, initiative})`.
    pub(crate) async fn open(&self, owner: &str, args: &Value) -> EngineResult {
        let (url, mode) = Self::open_args(args)?;
        self.off_live(&url)?;
        let target = self.open_target(args, &mode)?;
        if mode == "isolated-headless" {
            let executable = self.chrome_executable().ok_or_else(|| {
                EngineError(
                    "isolated-headless needs chromeExecutable in config.json; phantab has no bundled Chrome."
                        .to_owned(),
                )
            })?;
            let b = Arc::new(
                Browser::launch(LaunchOptions {
                    executable,
                    headless: true,
                    user_data_dir: None,
                    args: Vec::new(),
                })
                .await?,
            );
            // Nobody can see a headless page's dialog, so it would block the page until it closed. Its
            // passkey requests are counted, as an agent page's are.
            let options = PageOptions {
                answer_dialogs: true,
                watch_passkeys: true,
                quiet_passkeys: cfg!(windows),
                // The owner's proxy names the owner for every browser on this computer, this one too.
                off_limits: self.live_origins(),
                ..PageOptions::default()
            };
            let page = match b.new_page_with(options).await {
                Ok(p) => p,
                Err(e) => {
                    let _ = b.close().await;
                    return Err(e.into());
                }
            };
            let timed_out = match page.goto(&url, open_wait()).await {
                Ok(()) => None,
                Err(e) if e.is_timeout() => Some(EngineError::from(e)),
                Err(e) => {
                    let _ = b.close().await;
                    return Err(e.into());
                }
            };
            let r = self.record(page, owner, Fields { mode, isolated: Some(b), ..Fields::default() })?;
            r.lock().initiative = Self::initiative(args);
            if let Some(e) = timed_out {
                return Err(Self::kept_after_timeout(&e, &r.id));
            }
            return Ok(Value::Object(self.looked(&r, Self::describe(&r)).await));
        }
        let profile = target.profile.clone();
        // No bridge reload starts in the profile until the page is a record (`reload`).
        let _using = self.use_profile(&profile).await?;
        self.require_browser(&profile).await?;
        let mut timed_out = None;
        let fields = if mode == "visible" {
            let created = self.bridge().op_in(&profile, "createTab", json!({ "url": url })).await?;
            let tab = created
                .get("tabId")
                .and_then(Value::as_i64)
                .ok_or_else(|| EngineError("The bridge answered without a tabId.".to_owned()))?;
            let p = self.page_for(&profile, tab, false).await?;
            (
                p.page,
                Fields {
                    profile: target.profile,
                    profile_name: target.name,
                    mode,
                    tab_id: Some(tab),
                    window_id: created.get("windowId").cloned(),
                    link: Some(p.link),
                    ..Fields::default()
                },
            )
        } else {
            let w = match self.reuse_spare(&profile, owner, &url).await {
                Some(w) => w,
                None => self.create_workspace(&profile, &url).await?,
            };
            timed_out = w.timed_out;
            (
                w.linked.page,
                Fields {
                    profile: target.profile,
                    profile_name: target.name,
                    mode,
                    tab_id: Some(w.tab_id),
                    window_id: w.window_id,
                    workspace: true,
                    native: w.native,
                    link: Some(w.linked.link),
                    ..Fields::default()
                },
            )
        };
        let r = self.record(fields.0, owner, fields.1)?;
        r.lock().initiative = Self::initiative(args);
        if let Some(e) = timed_out {
            return Err(Self::kept_after_timeout(&e, &r.id));
        }
        self.unless_live(&r, self.looked(&r, Self::describe(&r)).await)
    }

    /// An `open` whose navigation ran out of time: the page is kept where it got to, as `navigate` keeps
    /// one, and the error names it so the caller can read where it landed or close it (#61).
    fn kept_after_timeout(e: &EngineError, id: &str) -> EngineError {
        let said = e.to_string();
        EngineError(format!(
            "{}. The page is kept where it got to, as pageId {id}: read it with snapshot or evaluate, or close it.",
            said.trim_end_matches('.')
        ))
    }

    /// The origins Live is served at: this computer's own, and the address the owner's devices use. Any
    /// browser at the second is the owner to Live, so an agent there would act as the owner: its page ends on
    /// arrival at either, in the owner's Chrome and in a browser of its own alike (`PageOptions::off_limits`,
    /// SR-105).
    pub(super) fn live_origins(&self) -> Vec<String> {
        let shared = self.setup.remote_base.as_ref().and_then(|base| website_origin(base));
        std::iter::once(format!("http://127.0.0.1:{}", self.setup.port)).chain(shared).collect()
    }

    fn is_live(&self, url: &str) -> bool {
        website_origin(url).is_some_and(|origin| self.live_origins().contains(&origin))
    }

    /// Refuses to send an agent's page to Live.
    pub(super) fn off_live(&self, url: &str) -> EngineResult<()> {
        if self.is_live(url) {
            return Err(EngineError(
                "That is Phantab Live, the owner's own page. An agent cannot use it.".to_owned(),
            ));
        }
        Ok(())
    }

    /// The answer `out`, refused for a page found on Live as it was attached. It ends here: Chrome's word
    /// that would end it may still be on its way, or never come when the tab is detached or leaves Live first.
    fn unless_live(&self, r: &Arc<Rec>, out: Map<String, Value>) -> EngineResult {
        let page = r.page();
        if self.is_live(&page.url()) || page.closed().borrow().as_deref() == Some(OFF_LIMITS) {
            self.ended_on_live(r);
            return Err(EngineError(OFF_LIMITS.to_owned()));
        }
        Ok(Value::Object(out))
    }

    fn assigned(&self, profile: &Profile, tab: TabId) -> bool {
        // A kept window is no one's to adopt; asked first, as the records' check holds the state lock.
        self.is_spare(profile, tab)
            || self.st().records.iter().any(|r| {
                let s = r.lock();
                r.profile == *profile && (s.tab_id == Some(tab) || s.viewer_tab == Some(tab))
            })
    }

    /// `tabs({profile})`: the profile's website tabs no agent holds.
    pub(crate) async fn tabs(&self, args: &Value) -> EngineResult {
        let profile = self.target(args)?.profile;
        self.require_browser(&profile).await?;
        let tabs = self.bridge().op_in(&profile, "tabs", json!({})).await?;
        let list = tabs.as_array().map(Vec::as_slice).unwrap_or_default();
        let out = list
            .iter()
            .filter(|t| {
                let url = t.get("url").and_then(Value::as_str).unwrap_or("");
                let tab = t.get("tabId").and_then(Value::as_i64);
                is_website(url) && !self.is_live(url) && !tab.is_some_and(|id| self.assigned(&profile, id))
            })
            .map(|t| {
                let mut m = Map::new();
                m.insert("tabId".into(), Value::String(js_string(t.get("tabId"))));
                // Absent stays absent, as JSON.stringify drops undefined. Both are the page's own words: cut
                // as a snapshot cuts its title, and as every result cuts a page's URL (SR-34).
                for key in ["title", "url"] {
                    let v = match t.get(key) {
                        Some(Value::String(v)) if key == "url" => Value::String(super::report_url(v)),
                        Some(Value::String(v)) => {
                            Value::String(super::read::utf16_prefix(v, PAGE_TEXT_LIMIT))
                        }
                        Some(v) => v.clone(),
                        None => continue,
                    };
                    m.insert(key.into(), v);
                }
                Value::Object(m)
            })
            .collect();
        Ok(Value::Array(out))
    }

    /// `attach(owner, {tabId, profile})`: `Number(tabId)` must be an integer.
    pub(crate) async fn attach(&self, owner: &str, args: &Value) -> EngineResult {
        let target = self.target(args)?;
        let profile = target.profile.clone();
        let _using = self.use_profile(&profile).await?;
        self.require_browser(&profile).await?;
        let id = match arg(args, "tabId") {
            Some(Value::Number(n)) => {
                n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(js_int))
            }
            Some(Value::String(s)) => {
                let s = s.trim();
                if s.is_empty() {
                    Some(0)
                } else {
                    s.parse::<f64>().ok().filter(|f| f.fract() == 0.0).map(js_int)
                }
            }
            Some(Value::Bool(b)) => Some(i64::from(*b)),
            _ => None,
        };
        let Some(id) = id else { return Err(EngineError("Unknown tab id. List tabs again.".to_owned())) };
        if self.assigned(&profile, id) {
            return Err(EngineError("Tab is already assigned to an agent.".to_owned()));
        }
        let t = match self.bridge().op_in(&profile, "tab", json!({ "tabId": id })).await {
            Ok(t) if truthy(&t) => t,
            _ => return Err(EngineError("Tab no longer exists. List tabs again.".to_owned())),
        };
        let url = t.get("url").and_then(Value::as_str).unwrap_or("");
        if !is_website(url) || self.is_live(url) {
            return Err(EngineError("Select a normal website tab in the configured profile.".to_owned()));
        }
        let p = self.page_for(&profile, id, false).await?;
        let r = self.record(
            p.page,
            owner,
            Fields {
                profile: target.profile,
                profile_name: target.name,
                owned: Some(false),
                mode: "existing-tab".to_owned(),
                tab_id: Some(id),
                window_id: t.get("windowId").cloned(),
                link: Some(p.link),
                ..Fields::default()
            },
        )?;
        self.unless_live(&r, Self::describe(&r))
    }

    // The queue keys page calls by the same function, so the page it holds for a call is the page the
    // call gets.
    fn page_id(args: &Value) -> String {
        crate::engine_api::page_id(args)
    }

    /// The sign-up sweep (SR-80, SR-81) on a page a sign-up filled: a copy of the new password is
    /// blanked, or the page ended, before the call reads or acts. Nothing on any other page.
    pub(super) async fn sweep_sign_up(&self, r: &Arc<Rec>) -> EngineResult<()> {
        let held: Arc<dyn SignInRecord> = Arc::clone(r) as Arc<dyn SignInRecord>;
        crate::signin::sweep_sign_up(self, &held).await.map(drop)
    }

    /// `snapshot(owner, {pageId})`. At parity a text field also says what it holds (THREAT-MODEL R8),
    /// except on a page whose screenshot is refused: one that showed a password or code back, or holds a
    /// sign-up's new password.
    /// With `path` the snapshot is saved there as JSON, redacted as an answer is (SR-88), and the answer is
    /// the file, not the snapshot.
    /// With `textFrom` or `elementsFrom` (what an answer's `more` gave) it reads on: only the next part of
    /// the text or of the elements that the size limits cut, and `more` again while there is more.
    pub(crate) async fn snapshot(&self, owner: &str, args: &Value) -> EngineResult {
        let from = |key: &str| match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().filter(|n| *n <= MAX_FROM).map(Some).ok_or_else(|| {
                EngineError(format!(
                    "snapshot: {key} is a whole number from 0 to {MAX_FROM}: the one a snapshot's more gave."
                ))
            }),
        };
        let on = ReadOn { text: from("textFrom")?, elements: from("elementsFrom")? };
        let on = (on != ReadOn::default()).then_some(on);
        let follow = super::follow::wanted(args)?;
        let r = self.get_to_read(&Self::page_id(args), owner)?;
        let target = super::files::Target::of(args)?;
        // A follow snapshot binds the controls of the whole answer the agent reads, and only those.
        if follow && (on.is_some() || target.is_some()) {
            return Err(EngineError(
                "snapshot: follow binds the whole snapshot you read: leave textFrom, elementsFrom and path out.".to_owned(),
            ));
        }
        let token = follow.then(super::follow::new_token).transpose()?;
        let held: Arc<dyn SignInRecord> = Arc::clone(&r) as Arc<dyn SignInRecord>;
        let new_password = crate::signin::sweep_sign_up(self, &held).await?;
        let values = self.guardrails() == super::guardrails::Guardrails::Parity
            && !new_password
            && r.on_page().is_none()
            && !self.echo_marked(&r);
        // The text is redacted here, before it is cut to a part: a value that lies across the cut is
        // no longer whole in the answer, where every other string is redacted.
        let echoes = self.echoes();
        let mut data = self
            .cdp(&r, None, |page, _| {
                let (echoes, token) = (echoes.clone(), token.clone());
                async move { read_page(&page, values, on, &echoes, token.as_deref()).await.map_err(Failed::from) }
            })
            .await?;
        let mut out = Self::describe_reporting(&r);
        if let Some(token) = token {
            let bound = take_bound(&mut data);
            Self::keep_follow(&r, token.clone(), owner, bound);
            out.insert("followToken".into(), Value::String(token));
        }
        out.extend(data);
        let out = Value::Object(self.looked(&r, out).await);
        let Some(target) = target else { return Ok(out) };
        let text = serde_json::to_string_pretty(&self.redacted(out, false))
            .map_err(|e| EngineError(format!("snapshot: {e}")))?;
        let mut saved = target.write(text.into_bytes()).await?;
        saved.insert("pageId".into(), json!(r.id));
        Ok(Value::Object(saved))
    }

    /// `lock(r, url)`: the site lease a write takes. An isolated page shares no site with anyone. A lease is
    /// a site in one Chrome profile: two profiles are two logins, so each can change the same site at once.
    /// Under `siteLock: shared` (the default) no other page holds the site against this one, handed over or
    /// not; a handed-over page refuses its own writes in `get`, not here.
    pub(crate) fn lock_site(&self, r: &Arc<Rec>, url: Option<&str>) -> EngineResult<()> {
        let (isolated, owner, current) = {
            let s = r.lock();
            (s.isolated.is_some(), s.owner.clone(), s.page.url())
        };
        if isolated || self.site_lock() == super::guardrails::SiteLock::Shared {
            return Ok(());
        }
        let origin = (r.profile.clone(), origin(url.unwrap_or(&current))?);
        let mut st = self.st();
        let holders: Vec<String> =
            st.origins.iter().find(|(o, _)| *o == origin).map(|(_, ids)| ids.clone()).unwrap_or_default();
        let held = holders.iter().find_map(|id| {
            if id == &r.id {
                return None;
            }
            st.records.iter().find(|x| &x.id == id).filter(|other| {
                let o = other.lock();
                o.owner != owner || o.paused
            })
        });
        if let Some(holder) = held.cloned() {
            drop(st);
            // A check on the site says so, and where its link is, rather than the generic refusal. Only to
            // the page's own session: the text carries its pageId and link (SR-29, SR-71).
            let same_owner = holder.lock().owner == owner;
            if same_owner && let Some(refusal) = self.verification_refusal(&holder) {
                return Err(refusal);
            }
            return Err(EngineError(
                "Another agent or human handoff holds this site for changes. Wait for its release or handback.".to_owned(),
            ));
        }
        match st.origins.iter_mut().find(|(o, _)| *o == origin) {
            Some((_, ids)) => {
                if !ids.contains(&r.id) {
                    ids.push(r.id.clone());
                }
            }
            None => st.origins.push((origin, vec![r.id.clone()])),
        }
        Ok(())
    }

    /// `screenshot(owner, {pageId, path, overwrite, format, fullPage, selector, width, height})`. The
    /// refusals come before any argument is read, so every form of it is refused alike. With `path` the
    /// image is saved there (SR-88) and the answer is the file, not the image.
    ///
    /// `masked` is the `screenshot_masked` method, which takes a `mask` as well (SR-95): the elements its
    /// selectors match are painted over before the picture is saved or answered, and the answer says how
    /// many each matched (`masked`). The plain method refuses a `mask`, so a picture asked to be masked is
    /// never taken without; a service that predates masks does not know the masked method, and refuses
    /// it before it takes anything.
    pub(crate) async fn screenshot(&self, owner: &str, args: &Value, masked: bool) -> EngineResult {
        let r = self.get_to_read(&Self::page_id(args), owner)?;
        // An image of a page that showed a password or code back cannot be redacted.
        if self.echo_marked(&r) {
            return Err(EngineError(super::echo::SCREENSHOT_REFUSED.to_owned()));
        }
        // While a sign-up's new password is on the page, no picture of it (SR-82).
        let held: Arc<dyn SignInRecord> = Arc::clone(&r) as Arc<dyn SignInRecord>;
        crate::signin::before_screenshot(self, &held).await?;
        let shot = if masked { super::files::Shot::masked(args)? } else { super::files::Shot::of(args)? };
        let target = super::files::Target::of(args)?;
        // A mask is measured in the page and the view held still for it: not of the owner's window.
        if masked && r.lock().paused {
            return Err(EngineError(
                "mask: the owner holds this page (browser_show); a masked picture of it is taken after handback. Nothing was captured or saved."
                    .to_owned(),
            ));
        }
        // The view of a page the owner holds is his window: no picture resizes it, scrolls it or stretches
        // it, so those are refused before Chrome is asked anything.
        if let Some(named) = shot.moves_view().filter(|_| r.lock().paused) {
            return Err(EngineError(format!(
                "{named}: the owner holds this page (browser_show), so its view is his window, which a picture does not resize, scroll or stretch. Take the plain picture of the view, or this one after handback."
            )));
        }
        let mime = shot.mime();
        let (data, counts) = self
            .cdp(&r, None, |page, signal| {
                let shot = shot.clone();
                async move {
                    shot.take(&page, &signal).await.map_err(|e| match e {
                        Failed::Settled(e) | Failed::Unsure(e) if e.0.contains("timed out") => Failed::Settled(EngineError(
                            "Screenshot: the page did not paint in time, usually while it is loading. Retry in a few seconds."
                                .to_owned(),
                        )),
                        e => e,
                    })
                }
            })
            .await?;
        let Some(target) = target else {
            let mut out = json!({ "data": data, "mimeType": mime });
            if let Some(counts) = counts {
                out["masked"] = json!(counts);
            }
            return Ok(out);
        };
        let bytes = super::files::decode(&data)?;
        let size = super::files::image_size(&bytes);
        let mut out = target.write(bytes).await?;
        if let Some((width, height)) = size {
            out.insert("width".into(), json!(width));
            out.insert("height".into(), json!(height));
        }
        out.insert("mimeType".into(), json!(mime));
        if let Some(counts) = counts {
            out.insert("masked".into(), json!(counts));
        }
        Ok(Value::Object(out))
    }

    /// `wait(owner, {pageId, selector, text, seconds})`. With `settled`, which only `browser_act`'s wait step
    /// sends, it waits until the page stops changing ([`settle`]); one still changing after `seconds`
    /// answers `settled: false`, not an error, since the steps after it can go on.
    pub(crate) async fn wait(&self, owner: &str, args: &Value) -> EngineResult {
        let id = Self::page_id(args);
        let r = self.get(&id, owner, false)?;
        self.sweep_sign_up(&r).await?;
        if arg(args, "verification").is_some_and(truthy) {
            let within = arg(args, "seconds")
                .and_then(Value::as_f64)
                .filter(|s| *s > 0.0)
                .map_or(super::verify::WAIT_LIMIT, |s| Duration::from_secs_f64(s.min(60.0)));
            return Ok(self.wait_check(&r, within).await);
        }
        let selector = arg(args, "selector").filter(|v| truthy(v)).cloned();
        let text = arg(args, "text").filter(|v| truthy(v)).cloned();
        let seconds = arg(args, "seconds").and_then(Value::as_f64).filter(|s| *s > 0.0);
        if arg(args, "settled").is_some_and(truthy) {
            Self::readable(&r)?;
            let within = wait_within(seconds);
            let settled =
                self.cdp(&r, None, |page, signal| async move { settle(&page, within, &signal).await }).await;
            let settled = match settled {
                Ok(settled) => settled,
                Err(e) => return Err(self.explain(&r, e).await),
            };
            let mut out = Self::describe_reporting(&r);
            if !settled {
                out.insert("settled".into(), Value::Bool(false));
            }
            return Ok(Value::Object(self.looked(&r, out).await));
        }
        if selector.is_none() && text.is_none() {
            let Some(seconds) = seconds else {
                return Err(EngineError(
                    "Supply a selector, visible text or seconds to wait for.".to_owned(),
                ));
            };
            let tab = r.lock().tab_id;
            let wait = tokio::time::sleep(Duration::from_secs_f64(seconds.min(60.0)));
            self.awake(&r.profile, tab, wait).await;
            let r = self.get(&id, owner, false)?;
            return Ok(Value::Object(Self::describe(&r)));
        }
        Self::readable(&r)?;
        let label = [&selector, &text]
            .into_iter()
            .flatten()
            .map(|v| js_string(Some(v)))
            .collect::<Vec<_>>()
            .join(" + ");
        let check_args = [selector.unwrap_or(Value::Null), text.unwrap_or(Value::Null)];
        let waited = self
            .cdp(&r, None, |page, signal| {
                let label = label.clone();
                let check_args = check_args.clone();
                async move {
                    poll_until(&page, &label, PRESENT, &check_args, wait_within(seconds), Some(&signal)).await
                }
            })
            .await;
        if let Err(e) = waited {
            return Err(self.explain(&r, e).await);
        }
        Ok(Value::Object(self.looked(&r, Self::describe_reporting(&r)).await))
    }

    /// `act(owner, {pageId, action, selector, text, url, key, x, y, deltaY, to, toX, toY, files, answer})`.
    /// `follow_click` (`following`) is the same call with `follow`, a follow snapshot's token, for a
    /// click at x, y only (`super::follow`); `act` refuses `follow`.
    pub(crate) async fn act(&self, owner: &str, args: &Value, following: bool) -> EngineResult {
        let r = self.get(&Self::page_id(args), owner, true)?;
        self.lock_site(&r, None)?;
        self.sweep_sign_up(&r).await?;
        let action = act_action(args)?;
        let follow = super::follow::token_of(args, &action, following)?;
        super::steps::check_args(&action, args)?;
        let what =
            if action == "press" { format!("press {}", js_string(arg(args, "key"))) } else { action.clone() };
        if let Err(e) = self.let_menu_open(&r, &action).await {
            return Err(self.explain(&r, e).await);
        }
        // A follow is guarded on the element it presses, inside its own CDP call (`follow_click`).
        if follow.is_none()
            && let Err(e) = self.confirm_first(&r, args, &action).await
        {
            return Err(self.explain(&r, e).await);
        }
        let focused = match if action == "fill" { self.focus_first(&r, args).await } else { Ok(None) } {
            Ok(frame) => frame,
            Err(e) => return Err(self.explain(&r, e).await),
        };
        let page = r.page();
        let before = page.mouse_position().0;
        let acted = if let Some(token) = &follow {
            self.follow_click(&r, owner, args, token).await
        } else {
            self.cdp(&r, Some(&action), |p, signal| {
                let step = super::steps::Step {
                    args,
                    action: action.clone(),
                    what: what.clone(),
                    selector: js_string(arg(args, "selector")),
                    focused: focused.clone(),
                };
                let r = Arc::clone(&r);
                async move { self.run_step(&r, &p, &signal, &step).await }
            })
            .await
        };
        // The action may have put the new password somewhere else (a copy, a reveal): swept again first,
        // so a page that leaked it is ended whatever the action answered.
        self.sweep_sign_up(&r).await?;
        Self::note_focus(&r, &action, args);
        if let Err(e) = acted {
            return Err(self.explain(&r, e).await);
        }
        let (after, x, y) = page.mouse_position();
        if after != before
            && let Some((w, h)) = page.viewport()
            && w > 0
            && h > 0
        {
            let mut s = r.lock();
            s.agent_pointer = Some((Instant::now(), x / f64::from(w), y / f64::from(h), s.watch_epoch));
        }
        Ok(Value::Object(self.looked(&r, Self::describe_reporting(&r)).await))
    }

    fn handoff(r: &Rec, handoff: &str, exact: bool) -> Value {
        let mut d = Self::describe(r);
        d.insert("handoff".into(), Value::String(handoff.to_owned()));
        if exact {
            d.insert("exactPage".into(), Value::Bool(true));
        }
        Value::Object(d)
    }

    /// `show(owner, {pageId})`.
    pub(crate) async fn show(&self, owner: &str, args: &Value) -> EngineResult {
        self.show_for(owner, args, false).await
    }

    pub(super) async fn show_for(&self, owner: &str, args: &Value, paired_view: bool) -> EngineResult {
        let r = self.get(&Self::page_id(args), owner, false)?;
        let note = HandoffNote::from_args(args, &r.page())?;
        let shown = self.show_page(&r, args, paired_view).await?;
        // A verification link can already be open when the agent explains the task.
        // Keep the first explanation stable. A detached, ordinary tab gets no injected UI.
        if let Some(note) = note {
            // A shared window has no local viewer on which to keep its task.
            {
                let mut s = r.lock();
                if s.paused && s.viewer_token.is_none() && s.task_note.is_none() {
                    s.task_note = Some(note.clone());
                }
            }
            for viewer in &mut self.st().viewers {
                if viewer.page == r.id && viewer.note.is_none() {
                    viewer.note = Some(note.clone());
                }
            }
        }
        Ok(shown)
    }

    async fn show_page(&self, r: &Arc<Rec>, args: &Value, paired_view: bool) -> EngineResult {
        // A watch is refused before anything is shown (`handoff_wake`); without `wakeOn`, nothing changes.
        let wake = self.wake_on_refusal(r, args)?;
        if arg(args, "verification").is_some_and(truthy) {
            return self.show_check(r).await;
        }
        let release = arg(args, "release").is_some_and(truthy);
        if release {
            self.may_release(r)?;
            // The owner gets the tab as it is, without what the agent emulated on it (SR-91).
            self.end_emulation(r).await;
        }
        // Paused already, so shown already, unless a hand-back's failed keep left its window hidden: that one
        // is shown again, as the owner asked. The record already holds its site, being paused. A live check
        // Phantab started and has not popped up yet is paused with its window hidden on purpose (its grace):
        // it answers as shown, as before, and makes no window call, since a check that ends there gives the
        // page back unhidden. Both under one guard: a check ends by unpausing before it reports its outcome,
        // so "paused, and the check that paused it has ended" is never seen.
        let (again, grace) = {
            let s = r.lock();
            (s.paused, s.verification.as_ref().is_some_and(|v| v.current().live() && !v.shown))
        };
        if again && !release && (grace || !self.reads_hidden(r).await) {
            let mut out = Self::handoff(r, "already-shown", false);
            if let (Value::Object(m), Some(v)) = (&mut out, self.verification_field(r)) {
                m.insert("verification".into(), v);
            }
            return Ok(out);
        }
        // A page given away for good takes no hold on its site: it is about to hold none.
        if !again && !release {
            self.lock_site(r, None)?;
        }
        let (workspace, handback) = {
            let mut s = r.lock();
            s.watch_epoch = s.watch_epoch.wrapping_add(1);
            s.paused = true;
            let handback = std::mem::take(&mut s.handback);
            (s.workspace, handback)
        };
        match self.show_inner(r, workspace).await {
            Ok(shown) if release => {
                let mut out = self.let_go(r);
                if let (Value::Object(m), Some(front)) =
                    (&mut out, shown.get("onScreen").and_then(Value::as_bool))
                {
                    on_screen_fields(m, front);
                }
                Ok(out)
            }
            Ok(v) => {
                // Like a linked check, a paired viewer needs the debugger to
                // stream and relay input (SR-69). No agent argument can set this.
                if !paired_view {
                    self.hand_to_owner(r).await;
                }
                if !again {
                    let mut s = r.lock();
                    s.next_call += 1;
                    s.reveal = Some((s.next_call, Instant::now()));
                }
                let mut out = Self::handoff_now(r, v);
                if let (Some(wake), Value::Object(_)) = (wake, &out) {
                    let field = self.arm_wake(r, wake).await;
                    if let Value::Object(m) = &mut out {
                        m.insert("handoffWake".into(), field);
                    }
                }
                Ok(out)
            }
            Err(e) => {
                let window_id = {
                    let mut s = r.lock();
                    // A record shown again goes back to where it was: still paused, not the agent's.
                    if again {
                        s.handback = handback;
                    } else {
                        s.paused = false;
                    }
                    s.window_id.clone()
                };
                if workspace && (!again || self.reads_hidden(r).await) {
                    let _ = self
                        .bridge()
                        .op_in(&r.profile, "markShown", json!({ "windowId": window_id, "shown": false }))
                        .await;
                }
                Err(e)
            }
        }
    }

    /// A hand-off's result, read before the debugger let go: a page handed with no debugger has no
    /// emulation left.
    fn handoff_now(r: &Rec, mut out: Value) -> Value {
        if let Value::Object(m) = &mut out
            && Self::handed(r)
        {
            m.remove("emulation");
        }
        out
    }

    /// Whether `browser_show` may give this page to the owner for good (`release: true`). A page in
    /// phantab's own isolated browser has no tab of the owner's to become, and a check phantab is handing
    /// to the owner ends by itself first (SR-69).
    fn may_release(&self, r: &Arc<Rec>) -> EngineResult<()> {
        if r.lock().isolated.is_some() {
            return Err(EngineError(
                "release: an isolated page lives in phantab's own browser, not yours, so it cannot become your tab. Use browser_show without release."
                    .to_owned(),
            ));
        }
        match self.verification_refusal(r) {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// The end of `show` with `release: true`, once the page is on the owner's screen: the agent's record
    /// of it ends (its debugger is detached, its site hold dropped) and the tab stays open as the owner's
    /// ordinary tab. A workspace window was marked shown before the reveal, so the extension already treats
    /// it as the owner's: it never closes it, mutes it or answers its dialogs.
    fn let_go(&self, r: &Arc<Rec>) -> Value {
        let mut out = Self::describe(r);
        out.remove("paused");
        out.insert("handoff".into(), Value::String("released".to_owned()));
        self.forget(&r.id);
        Value::Object(out)
    }

    pub(crate) async fn show_inner(&self, r: &Arc<Rec>, workspace: bool) -> EngineResult {
        let (tab, window_id, mode) = {
            let s = r.lock();
            (s.tab_id, s.window_id.clone(), s.mode.clone())
        };
        if workspace {
            // A re-attach still running would put the fixed size back after the clear below.
            Self::settle_recovery(r).await;
            r.lock().shown_once = true;
            // Marked shown first, so a bridge drop mid-takeover leaves the owner's window open.
            self.bridge()
                .op_in(&r.profile, "markShown", json!({ "windowId": window_id, "shown": true }))
                .await?;
            // Left on, Chrome paints the fixed viewport as a box in the corner of the owner's window, gray
            // around it. Not a reload, so unsaved input stays. Chrome already cleared a detached page's.
            // Started before the reveal so the owner never sees the box; a busy page's slow answer doesn't
            // hold the window back.
            let (page, detached) = {
                let s = r.lock();
                (s.page.clone(), s.detached.is_some())
            };
            let mut fit = Box::pin(async move {
                if !detached {
                    let _ = page.set_viewport(None).await;
                }
            });
            let fitted = matches!(futures_util::poll!(fit.as_mut()), Poll::Ready(()));
            let on_screen = self.visibility(r, true).await?;
            // A window the OS hook showed is already above the owner's others. Chrome focusing it too would
            // take the owner's typing when they work in another Chrome window, Chrome's thread being the
            // foreground one then; so only its tab is made the active one. An extension from before 0.6.3
            // ignores `window` and would focus it, so it is not asked at all: the page's tab is the one its
            // agent window was made with.
            let focus = match on_screen {
                None => Some(json!({ "tabId": tab })),
                Some(_) if self.bridge().extension_at_least(&r.profile, &[0, 6, 3]) => {
                    Some(json!({ "tabId": tab, "window": false }))
                }
                Some(_) => None,
            };
            if let Some(focus) = focus {
                self.bridge().op_in(&r.profile, "focus", focus).await?;
            }
            if !fitted {
                fit.await;
            }
            let mut out = Self::handoff(r, "actual-tab", true);
            if let (Value::Object(m), Some(front)) = (&mut out, on_screen) {
                on_screen_fields(m, front);
            }
            return Ok(out);
        }
        if mode == "existing-tab" || mode == "visible" {
            self.bridge().op_in(&r.profile, "focus", json!({ "tabId": tab })).await?;
            return Ok(Self::handoff(r, "actual-tab", false));
        }
        let token = self.local_viewer(r)?;
        let viewer_url = format!("http://127.0.0.1:{}/view#{token}", self.setup.port);
        // The token stays local and is never returned through MCP or command-line arguments.
        self.require_browser(&r.profile).await?;
        let viewer_tab = r.lock().viewer_tab;
        let focused = match viewer_tab {
            Some(t) => self.bridge().op_in(&r.profile, "focus", json!({ "tabId": t })).await.is_ok(),
            None => false,
        };
        if !focused {
            let created = self.bridge().op_in(&r.profile, "createTab", json!({ "url": viewer_url })).await?;
            r.lock().viewer_tab = created.get("tabId").and_then(Value::as_i64);
        }
        Ok(Self::handoff(r, "interactive-live-view", true))
    }

    /// A queued isolated check needs a local viewer, but no foreground tab.
    pub(super) fn local_viewer(&self, r: &Rec) -> EngineResult<String> {
        let existing = r.lock().viewer_token.clone();
        let token = if let Some(t) = existing {
            t
        } else {
            let t = random_hex(24).map_err(|e| EngineError(e.to_string()))?;
            let note = {
                // The agent can provide its note before the window queue runs.
                let mut s = r.lock();
                s.viewer_token = Some(t.clone());
                s.task_note.take()
            };
            self.st().viewers.push(super::Viewer {
                token: t.clone(),
                page: r.id.clone(),
                remote: false,
                note,
            });
            t
        };
        Ok(token)
    }

    /// `resume(owner, {pageId, ownerConfirmed})`.
    pub(crate) async fn resume(&self, owner: &str, args: &Value) -> EngineResult {
        let id = Self::page_id(args);
        let confirmed = arg(args, "ownerConfirmed").is_some_and(truthy);
        let orphaned = self.find(&id).is_some_and(|r| r.lock().orphaned);
        let r = if orphaned { self.adopt(&id, owner, confirmed)? } else { self.get(&id, owner, false)? };
        // A check Phantab is handing to the owner ends by itself; the agent waits for it, it does not
        // resume it (SR-69).
        if let Some(refusal) = self.verification_refusal(&r) {
            return Err(refusal);
        }
        let (paused, handback) = {
            let mut s = r.lock();
            if confirmed && s.isolated.is_none() {
                s.handback = true;
            }
            (s.paused, s.handback)
        };
        // Without `guardrails: full` the agent's own word that the owner is done is enough
        // (`docs/GUARDRAILS.md`).
        if paused && !handback && self.guardrails().full() {
            return Err(EngineError(
                "Wait for owner handback: Done in Phantab Live, or ownerConfirmed after explicit handback for shared tabs."
                    .to_owned(),
            ));
        }
        self.hand_back(&r, false).await?;
        // A check that came up while the owner already held the page ends with his handback.
        self.drop_check(&r);
        Ok(Value::Object(Self::describe(&r)))
    }

    /// The handback half of `resume`, shared with the end of a verification check: hides a workspace
    /// window again, ends the live view, unpauses. `close_viewer` also closes the local viewer tab, which
    /// a verification opened and so takes away again; `resume` leaves it.
    pub(crate) async fn hand_back(&self, r: &Arc<Rec>, close_viewer: bool) -> EngineResult<()> {
        let (workspace, window_id) = {
            let s = r.lock();
            (s.workspace, s.window_id.clone())
        };
        if workspace {
            if let Err(e) = self.visibility(r, false).await {
                // A keep that failed still hides the window (`visibility`). The extension then hears it is
                // hidden, so it mutes it, answers its dialogs for the agent and may close it, as for every
                // hidden agent window. The record stays paused: the agent hears the error and waits for a
                // resume that works, and `show` shows the window again. A window still shown keeps its mark.
                if self.reads_hidden(r).await {
                    let _ = self
                        .bridge()
                        .op_in(&r.profile, "markShown", json!({ "windowId": window_id, "shown": false }))
                        .await;
                }
                return Err(e);
            }
            self.bridge()
                .op_in(&r.profile, "markShown", json!({ "windowId": window_id, "shown": false }))
                .await?;
        }
        let (token, tab, detached, handed, page, viewer_tab) = {
            let mut s = r.lock();
            s.give_back();
            let handed = std::mem::take(&mut s.handed);
            let viewer_tab = if close_viewer { s.viewer_tab.take() } else { None };
            (s.viewer_token.take(), s.tab_id, s.detached.is_some(), handed, s.page.clone(), viewer_tab)
        };
        Self::release_held(r);
        // The owner gave the page back: a hand-off's watch ends now, before the re-attach.
        Self::end_wake(r, super::handoff_wake::WakeState::Returned);
        if let Some(token) = token {
            self.st().viewers.retain(|v| v.token != token);
        }
        if let Some(t) = viewer_tab {
            let _ = self.bridge().op_in(&r.profile, "closeTab", json!({ "tabId": t })).await;
        }
        // A page handed with no debugger is attached again now, before the agent's next call needs it; a
        // hidden one gets its keepRendering and viewport from the re-attach. Should it fail, the page stays
        // detached, given back, and its next call tries again, as after any detach. One on Live ends (SR-105).
        if handed {
            return self.recover(r).await;
        }
        // A page still detached gets both from recover at its next call. A re-attach during the takeover
        // ended the screencast. The handback has already happened, so a page too busy to answer, or a
        // detach not yet reported, is not its failure.
        if workspace && !detached {
            let _ = self.bridge().op_in(&r.profile, "keepRendering", json!({ "tabId": tab })).await;
            let _ = Self::prepare(&page).await;
        }
        Ok(())
    }

    /// `close(owner, {pageId})`. Closing an agent's own tab takes the field with it; an owner's tab stays
    /// open, so it waits for the blank.
    pub(crate) async fn close(&self, owner: &str, args: &Value) -> EngineResult {
        let id = Self::page_id(args);
        self.close_page(owner, &id).await
    }

    async fn close_page(&self, owner: &str, id: &str) -> EngineResult {
        if let Some(r) = self.find(id).filter(|r| r.lock().owner == owner) {
            self.end_with_page(&r);
            Self::stop_waiting(&r);
        }
        let held = self.find(id).filter(|h| {
            let s = h.lock();
            s.owner == owner && s.owned && s.sign_in == Some(Phase::Unblanked) && !s.paused
        });
        let r = match held {
            Some(r) => r,
            None => self.get(id, owner, true)?,
        };
        let (viewer_tab, isolated, owns_tab) = {
            let s = r.lock();
            (s.viewer_tab, s.isolated.clone(), s.owned)
        };
        if let Some(t) = viewer_tab {
            let _ = self.bridge().op_in(&r.profile, "closeTab", json!({ "tabId": t })).await;
        }
        // A trace ends before its tab closes or waits as a spare (SR-91).
        self.stop_trace_of(id).await;
        // What the agent emulated ends with the page (SR-91): an owner's tab stays open, and the agent's
        // own tab can wait as a spare, still attached, for the same agent's next open. An isolated
        // browser closes whole.
        if isolated.is_none() {
            self.end_emulation(&r).await;
        }
        if let Some(b) = isolated {
            b.close().await?;
        } else if owns_tab && self.keep_spare(&r).await {
            // Kept for this client's next open; it closes by itself if none comes (`window::Spare`).
        } else if owns_tab {
            self.close_tab(&r).await?;
        }
        self.forget(id);
        Ok(json!({ "released": true, "closedOwnedTab": owns_tab }))
    }

    /// `release(owner)`: a page mid-handoff or mid-sign-in is orphaned instead of closed.
    pub(crate) async fn release_all(&self, owner: &str) -> EngineResult {
        let records = self.st().records.clone();
        for r in records {
            let mine = r.lock().owner == owner;
            if !mine {
                continue;
            }
            // Nobody is left to carry on after a check Phantab started, so its page closes like any other.
            self.end_with_page(&r);
            let busy = {
                let s = r.lock();
                s.paused || s.sign_in.is_some()
            };
            if busy {
                r.lock().orphaned = true;
            } else {
                self.close_page(owner, &r.id).await?;
            }
        }
        // A client that releases opens nothing more.
        self.release_spare(owner).await;
        Ok(json!({ "released": true }))
    }

    /// The page whose hand-off `token` views, among the tokens of the listener it came in on (`remote`).
    /// Every key is compared, in constant time, with no early exit (SR-8).
    pub(crate) fn viewer_page(&self, token: &str, remote: bool) -> Option<String> {
        // The stream probes this same lookup. A selected isolated page must
        // reach the isolated-view fallback instead of looking like an expired link.
        let local;
        let token = if !remote && token.starts_with("panel-") {
            local = self.panel_viewer(token)?;
            local.as_str()
        } else {
            token
        };
        let st = self.st();
        let mut found = None;
        for v in &st.viewers {
            if same_secret(v.token.as_bytes(), token.as_bytes()) && v.remote == remote {
                found = Some(v.page.clone());
            }
        }
        found
    }

    /// The agent's note for the view `token` while its page is on the note's site. Once the page is
    /// handed back, or was not `same` (it moved during the capture), the note is gone for good.
    pub(super) fn view_note(
        &self,
        r: &Rec,
        token: &str,
        remote: bool,
        url: &str,
        same: bool,
    ) -> Option<String> {
        let panel = self.panel_viewer(token);
        let token = panel.as_deref().unwrap_or(token);
        let returned = r.lock().handback;
        let mut note = None;
        for viewer in &mut self.st().viewers {
            if same_secret(viewer.token.as_bytes(), token.as_bytes()) && viewer.remote == remote {
                if returned || !same {
                    viewer.note = None;
                } else if let Some(text) = viewer.note_for(url) {
                    note = Some(text.to_owned());
                }
            }
        }
        note
    }

    /// `viewer(token, action, args)`. The token is compared in constant time (SR-8), and only against
    /// the tokens of the listener it came in on.
    pub(crate) async fn viewer_call(
        &self,
        token: &str,
        action: Option<&str>,
        args: &Value,
        remote: bool,
    ) -> EngineResult {
        let ended = || EngineError("This handoff has ended.".to_owned());
        let id = self.viewer_page(token, remote);
        let r = id.and_then(|id| self.find(&id)).filter(|r| r.lock().paused).ok_or_else(ended)?;
        if action != Some("frame") {
            self.claim_viewer(&r, token, args)?;
        }
        let page: Page = r.page();
        let check = super::cast::check_state(&r);
        match action {
            Some("frame") => {
                let mut frame = viewer_frame(&page, check.checking, check.passkey, args).await?;
                super::cast::check_fields(&mut frame, check);
                if args.get("fields").is_some_and(truthy)
                    && let Some(fields) =
                        super::fields::read(&page, &mut super::fields::Slow::default()).await
                {
                    frame["fields"] = fields;
                }
                // A check can end during capture. Never borrow a note from its successor.
                let url = page.url();
                let same = frame["url"] == super::report_url(&url);
                if let Some(text) = self.view_note(&r, token, remote, &url, same) {
                    frame["handoffNote"] = json!(text);
                }
                return Ok(frame);
            }
            Some("handback") => {
                r.lock().handback = true;
                return Ok(json!({ "ready": true }));
            }
            Some("done") => return self.owner_done(&r).await,
            Some("decline") => return Ok(Self::owner_declined(&r)),
            _ => {}
        }
        {
            let mut s = r.lock();
            if s.handback {
                return Err(EngineError("Control has been returned to the agent.".to_owned()));
            }
            let pointer_move = action == Some("pointer") && args.get("type") == Some(&json!("move"));
            if pointer_move {
                spend(&mut s.viewer_moves, VIEWER_MOVES_PER_SECOND, "pointer moves")?;
            } else if matches!(action, Some("click" | "type" | "press" | "scroll" | "pointer")) {
                spend(&mut s.viewer_actions, VIEWER_ACTIONS_PER_SECOND, "viewer actions")?;
                s.owner_input = Some(Instant::now());
            }
        }
        let num = |k: &str| args.get(k).and_then(Value::as_f64).unwrap_or(f64::NAN);
        match action {
            Some("click") => page.mouse_click(num("x"), num("y")).await?,
            // Several lines pasted at once: typed, each line's end would press Enter.
            Some("type") if args.get("paste").is_some_and(truthy) => {
                page.insert_text(&js_string(args.get("text"))).await?;
            }
            Some("type") => page.type_text(&js_string(args.get("text"))).await?,
            Some("press") => page.key_press(&js_string(args.get("key"))).await?,
            Some("scroll") => page.mouse_wheel(num("deltaY")).await?,
            // A press-and-hold or a slider is the owner's own pointer, relayed as he moves it.
            // Where it is held is kept, so a release that never arrives can be sent when the check ends.
            Some("pointer") => {
                let (x, y) = (num("x"), num("y"));
                match args.get("type").and_then(Value::as_str) {
                    Some("down") => {
                        // A press whose release was lost on the way ends before the next one.
                        let lost = r.lock().pointer_held.take();
                        if let Some((x, y)) = lost {
                            let _ = page.mouse_up(x, y).await;
                        }
                        // Kept before it is sent: a view that closes meanwhile finds a press to end.
                        r.lock().pointer_held = Some((x, y));
                        if let Err(e) = page.mouse_down(x, y).await {
                            r.lock().pointer_held = None;
                            return Err(e.into());
                        }
                        if r.lock().pointer_held.is_none() {
                            // Its end may have reached the page before the press did.
                            let _ = page.mouse_up(x, y).await;
                        }
                    }
                    Some("move") => {
                        page.mouse_move(x, y).await?;
                        if let Some(held) = r.lock().pointer_held.as_mut() {
                            *held = (x, y);
                        }
                    }
                    Some("up") => {
                        r.lock().pointer_held = None;
                        page.mouse_up(x, y).await?;
                    }
                    _ => return Err(EngineError("pointer type is down, move or up.".to_owned())),
                }
            }
            _ => return Err(EngineError("Unsupported viewer action".to_owned())),
        }
        Ok(json!({ "ok": true }))
    }

    /// Ends a live check Phantab started on a page that is about to close or be released.
    fn end_with_page(&self, r: &Arc<Rec>) {
        let ours = r.lock().verification.as_ref().is_some_and(|v| v.current().live() && !v.prior_paused);
        if ours {
            self.drop_check(r);
        }
    }

    /// `dispose()`: refuses while the owner holds a page.
    pub(crate) async fn dispose_all(&self) -> EngineResult<()> {
        let records = self.st().records.clone();
        if records.iter().any(|r| r.lock().paused) {
            return Err(EngineError(
                "Owner takeover is active; return control before stopping the service.".to_owned(),
            ));
        }
        for r in records {
            let (isolated, owned) = {
                let s = r.lock();
                (s.isolated.clone(), s.owned)
            };
            if let Some(b) = isolated {
                b.close().await?;
            } else if owned {
                self.close_tab(&r).await?;
            }
            self.forget(&r.id);
        }
        Ok(())
    }
}

/// The option value a select of `want` picks, from `options` (`select_options.js`'s `[value, label]`
/// list): the option whose value is `want`, else the one whose label is (trimmed, case aside), so the
/// label a snapshot shows works as well as the value behind it. Anything but a list (not a `<select>`)
/// leaves `want` as it is, for the select itself to refuse. No match is an error naming the options: a
/// select that matched nothing used to succeed with nothing chosen.
pub(super) fn pick_option(options: &Value, want: &str) -> Result<String, String> {
    let Some(list) = options.as_array() else { return Ok(want.to_owned()) };
    let pairs: Vec<(&str, &str)> =
        list.iter().filter_map(|o| Some((o.get(0)?.as_str()?, o.get(1)?.as_str()?))).collect();
    if pairs.iter().any(|(value, _)| *value == want) {
        return Ok(want.to_owned());
    }
    let folded = want.trim().to_lowercase();
    if let Some((value, _)) = pairs.iter().find(|(_, label)| label.trim().to_lowercase() == folded) {
        return Ok((*value).to_owned());
    }
    let named: Vec<String> = pairs
        .iter()
        .map(
            |(value, label)| {
                if value == label { format!("{value:?}") } else { format!("{label:?} (value {value:?})") }
            },
        )
        .collect();
    Err(format!(
        "no option has the value or label {:?}; the options are {}",
        cut(want, PAGE_TEXT_LIMIT),
        cut(&named.join(", "), PAGE_TEXT_LIMIT)
    ))
}

#[allow(clippy::cast_possible_truncation, reason = "a tab id far outside i64 is not a tab id anyway")]
fn js_int(f: f64) -> i64 {
    f as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_covered_click_is_not_called_unconfirmed() {
        let timeout = EngineError("Waiting timed out after 10000ms".to_owned());
        assert!(unconfirmed(timeout, "click").0.starts_with("click: the page did not confirm in time"));
        // The page chose the covering element's id; nothing was sent, so the error stays as it is.
        let covered = format!("{}<div#timed out>, so the click was not sent.", phantab_cdp::COVERED_PREFIX);
        assert_eq!(unconfirmed(EngineError(covered.clone()), "click").0, covered);
    }

    #[test]
    fn a_wait_for_a_selector_keeps_the_seconds_it_was_given() {
        assert_eq!(wait_within(None), Duration::from_secs(15));
        assert_eq!(wait_within(Some(40.0)), Duration::from_secs(40));
        assert_eq!(wait_within(Some(2.5)), Duration::from_millis(2500));
        assert_eq!(wait_within(Some(600.0)), Duration::from_secs(60));
    }

    #[test]
    fn a_select_matches_a_value_then_a_label() {
        let options = json!([["", "Month"], ["1", "January"], ["3", "March"], ["May", "May"]]);
        assert_eq!(pick_option(&options, "3").unwrap(), "3");
        assert_eq!(pick_option(&options, "March").unwrap(), "3");
        assert_eq!(pick_option(&options, " march ").unwrap(), "3");
        assert_eq!(pick_option(&options, "May").unwrap(), "May");
        // A value wins over another option's label.
        let tricky = json!([["March", "Third"], ["3", "March"]]);
        assert_eq!(pick_option(&tricky, "March").unwrap(), "March");
        let none = pick_option(&options, "Marzo").unwrap_err();
        assert!(
            none.starts_with(
                "no option has the value or label \"Marzo\"; the options are \"Month\" (value \"\")"
            ),
            "{none}"
        );
        assert!(none.contains("\"March\" (value \"3\")") && none.contains("\"May\""), "{none}");
        // Not a <select>: left to the select itself.
        assert_eq!(pick_option(&Value::Null, "x").unwrap(), "x");
    }
}
