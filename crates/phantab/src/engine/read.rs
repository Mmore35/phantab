//! Reading a page: `until` (polling from here), `readPage` (the page's frames) and `capture`.

use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt as _;
use phantab_cdp::{Arg, CdpError, FrameId, FrameInfo, Page};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::echo;
use super::recover::Failed;
use super::{PAGE_TEXT_LIMIT, cut};
use crate::engine_api::{EngineError, EngineResult};
use crate::page_js::{ACTIONABLE, ATTACHED, READ_FRAME, SETTLED};
use crate::signin::{Echo, REDACTED};
use crate::util::js_string;

/// A frame that doesn't answer in this long is left out rather than holding up the page.
pub const READ_TIMEOUT_FRAME: Duration = Duration::from_secs(3);
/// How long a snapshot reads again while the page navigates under it ([`read_page`]).
const NEW_DOCUMENT_WITHIN: Duration = Duration::from_secs(5);
/// The pause between those reads, so a page between documents is not asked in a tight loop.
const NEW_DOCUMENT_PAUSE: Duration = Duration::from_millis(50);
const MAX_FRAMES: usize = 20;
const MAX_ELEMENTS: usize = 180;
/// In UTF-16 units, as JavaScript's `slice` counts.
const MAX_TEXT: usize = 18_000;
/// Past the end of anything a frame holds: a read-on's offset for a part it does not want from a frame.
const PAST: u64 = 1 << 40;
/// The most a snapshot's `textFrom` or `elementsFrom` may be.
pub(crate) const MAX_FROM: u64 = 1_000_000_000;

/// Where a snapshot reads on from (`browser_snapshot`'s `textFrom` and `elementsFrom`, each as an
/// earlier answer's `more` gave it): `text` in UTF-16 units of the whole page text, `elements` in the
/// order every control, then every link. A part that is `None` is not read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReadOn {
    pub text: Option<u64>,
    pub elements: Option<u64>,
}
/// SR-34: what a page can put in each snapshot field, cut here as well as in readFrame, so the limits
/// hold whatever a frame answers. In UTF-16 units. The page title and an element's tag, id, name and type
/// get [`PAGE_TEXT_LIMIT`].
const MAX_ELEMENT_TEXT: usize = 160;
const MAX_HREF: usize = super::URL_LIMIT;
/// A field's value, which only a snapshot at parity reads (`read_frame.js`, THREAT-MODEL R8).
const MAX_VALUE: usize = 200;
const ELEMENT_FIELDS: [(&str, usize); 8] = [
    ("tag", PAGE_TEXT_LIMIT),
    ("id", PAGE_TEXT_LIMIT),
    ("name", PAGE_TEXT_LIMIT),
    ("type", PAGE_TEXT_LIMIT),
    ("text", MAX_ELEMENT_TEXT),
    ("href", MAX_HREF),
    ("selected", MAX_ELEMENT_TEXT),
    ("value", MAX_VALUE),
];

/// A call's abort signal (`AbortSignal`): set when the page detached or closed under the call.
pub(crate) type Abort = watch::Receiver<bool>;

pub(crate) fn aborted(signal: Option<&Abort>) -> bool {
    signal.is_some_and(|s| *s.borrow())
}

/// Resolves once `signal` is aborted (never without one).
pub(crate) async fn on_abort(signal: Option<&Abort>) {
    let Some(signal) = signal else { return std::future::pending().await };
    let mut signal = signal.clone();
    // A dropped sender means the call is over; nothing will abort it then.
    if signal.wait_for(|v| *v).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Polls `check` (a page function) from here, one evaluate per check; it returns true, or why not as a
/// short string, or `[why, mark]` (see [`GIVE_UP_QUIET`]).
///
/// Not a wait inside the page: that takes several round trips per wait, which a busy page's traffic
/// stretched past 10 s on a form that was there, and it waits out its timeout after losing the page to
/// a navigation, then reports only that the time ran out. A page too busy to answer holds an evaluate up
/// to the protocol timeout, so the deadline races it.
pub async fn until(
    page: &Page,
    label: &str,
    check: &str,
    args: &[Value],
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
) -> EngineResult<()> {
    poll(page, label, check, args, within, signal, false, false).await.map(drop).map_err(Into::into)
}

/// Checks come every 150 ms, except that `wait`'s and an action's (`poll_until`) come every 50 ms in the
/// first [`QUICK_FOR`] after a check that took at most [`QUICK_CHECK`]: most waits end early, and a check
/// that costs the page more than that (a heavy page's layout) is followed by the 150 ms that spares it
/// (perf-ops-15).
const QUICK_FOR: Duration = Duration::from_millis(300);
const QUICK_CHECK: Duration = Duration::from_millis(10);

/// A check that answers `[why, mark]` (`actionable` on a loaded page with no such element, its element
/// count as the mark) ends the wait once the mark has held this long: a page that has stopped changing is
/// not about to grow the element. An agent that guessed a selector waited out the whole 10 s in 9 of the
/// 10 app and shop runs of climb 2026-11-13-phantab-2x-faster-than-competition's benchmark. Longer than
/// the second a hidden window's timers can wait. A mark of null ends it at once: `actionable` answers that
/// for an element only an open shadow root has, which no selector will reach however long it waits.
///
/// The time counts only while the document's own requests have ended ([`Page::network_idle`]): a loaded
/// page still waiting for its data holds still too, and it is about to grow the element. So the wait
/// costs a wrong selector more only on a page that really is busy, and on one that keeps a request
/// open only in the first seconds after its load; a document that never loads waits out the caller's
/// time, as every page did before this limit.
const GIVE_UP_QUIET: Duration = Duration::from_millis(1500);

/// [`until`] with the quick start, saying whether a detach can be behind its failure: a timeout whose last
/// check the page answered is [`Failed::Settled`], as is a check that threw.
pub(crate) async fn poll_until(
    page: &Page,
    label: &str,
    check: &str,
    args: &[Value],
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
) -> Result<(), Failed> {
    poll(page, label, check, args, within, signal, true, false).await.map(drop)
}

/// The wait before an action on `selector`: `actionable` in the main frame, and, while the main document
/// has no such element, in each website frame too ([`check_frames`]). Answers the frame whose element is
/// ready: the sensitive-set check reads the element there, and the act finds it there alone
/// (`Page::query_selector_in`), so both land on the element waited for. With `quick`, as [`poll_until`].
pub(crate) async fn poll_actionable(
    page: &Page,
    selector: &str,
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
    quick: bool,
) -> Result<FrameId, Failed> {
    let args = [Value::String(selector.to_owned())];
    poll(page, selector, ACTIONABLE, &args, within, signal, quick, true).await
}

/// The wait before a picture of `selector`'s element: [`poll_actionable`]'s, in the same frames and order
/// and answering the same frame, except that a disabled or `aria-disabled` element is ready. A picture
/// changes nothing on the page, so it needs the element there with a size, not enabled.
pub(crate) async fn poll_pictured(
    page: &Page,
    selector: &str,
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
) -> Result<FrameId, Failed> {
    let args = [Value::String(selector.to_owned()), Value::Bool(true)];
    poll(page, selector, ACTIONABLE, &args, within, signal, true, true).await
}

/// [`poll_actionable`]'s wait for an element that need not be shown: an upload's file input, which pages often
/// hide behind a styled label. Answers the frame that has it, as that wait does.
pub(crate) async fn poll_attached(
    page: &Page,
    selector: &str,
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
) -> Result<FrameId, Failed> {
    let args = [Value::String(selector.to_owned())];
    poll(page, selector, ATTACHED, &args, within, signal, true, true).await
}

/// Waits until the page has stopped changing, up to `within`: whether it had. It has once the main document
/// and every website frame ([`website_frames`]) have loaded, show no `aria-busy` element and kept their
/// size ([`SETTLED`]) for [`GIVE_UP_QUIET`], counted as there only while the document's own requests have
/// ended. A request the page starts after its load is not seen ([`Page::network_idle`]), so a page that
/// holds still for that long before its answer comes counts as settled: a wait for the text is surer.
pub(crate) async fn settle(page: &Page, within: Duration, signal: &Abort) -> Result<bool, Failed> {
    let end = Instant::now() + within;
    let mut held: Option<(Vec<Value>, Instant)> = None;
    while Instant::now() < end && !aborted(Some(signal)) {
        let now = match tokio::time::timeout_at(end, settled_mark(page)).await {
            Ok(Err(e)) if !e.is_navigating() => return Err(e.into()),
            Err(_) | Ok(Err(_)) => None,
            Ok(Ok(mark)) => mark.filter(|_| page.network_idle()),
        };
        held = match (now, held) {
            (Some(now), Some((last, since))) if now == last => Some((last, since)),
            (now, _) => now.map(|m| (m, Instant::now())),
        };
        if held.as_ref().is_some_and(|(_, since)| since.elapsed() >= GIVE_UP_QUIET) {
            return Ok(true);
        }
        let gap = Duration::from_millis(150);
        tokio::time::sleep(end.saturating_duration_since(Instant::now()).min(gap)).await;
    }
    if aborted(Some(signal)) {
        return Err(Failed::Unsure(EngineError("The page detached or closed during the wait.".to_owned())));
    }
    Ok(false)
}

/// What [`SETTLED`] answers in the main document and each website frame, each with its frame; none while
/// one of them is still loading. A frame that cannot be read, or not in time, is left out.
async fn settled_mark(page: &Page) -> Result<Option<Vec<Value>>, CdpError> {
    let main = page.main_frame()?;
    let said = page.evaluate(&main, SETTLED, Vec::new()).await?;
    let frames = website_frames(page, &main);
    let asks = frames.iter().map(|f| async move {
        (f, tokio::time::timeout(READ_TIMEOUT_FRAME, page.evaluate(f, SETTLED, Vec::new())).await)
    });
    let mut mark = vec![said];
    for (frame, answer) in futures_util::future::join_all(asks).await {
        if let Ok(Ok(v)) = answer {
            mark.push(if v.is_null() { v } else { json!([frame, v]) });
        }
    }
    Ok((!mark.iter().any(Value::is_null)).then_some(mark))
}

/// The page's website frames but `main`, in `Page::frames` order: the first [`MAX_FRAMES`].
fn website_frames(page: &Page, main: &FrameId) -> Vec<FrameId> {
    page.frames()
        .into_iter()
        .filter(|f| f.id != *main && is_website(&f.url))
        .take(MAX_FRAMES)
        .map(|f| f.id)
        .collect()
}

/// `actionable`'s answer for an element the document does not have: `'not found'` while it loads, or
/// `['not found', <element count>]` once loaded.
fn not_found(v: &Value) -> bool {
    match v {
        Value::String(s) => s == "not found",
        Value::Array(a) => a.len() == 2 && a[0] == json!("not found") && a[1].is_number(),
        _ => false,
    }
}

/// One check of [`poll_actionable`]'s, across frames: the main frame's answer unless it is
/// [`not_found`], then the first website frame (in `Page::frames` order, the first [`MAX_FRAMES`], each
/// given [`READ_TIMEOUT_FRAME`]) whose element is there, ready or not. A frame's own pointer into its open
/// shadow roots counts as not there: its point is the frame's, not the page's. While no frame has it, the
/// mark is every frame's element count added up, so a frame still loading keeps the wait going; a frame
/// that has not loaded yet leaves the mark off.
async fn check_frames(page: &Page, check: &str, args: &[Value]) -> Result<(Value, FrameId), CdpError> {
    let main = page.main_frame()?;
    let said = page.evaluate(&main, check, args.iter().cloned().map(Arg::Value).collect()).await?;
    if !not_found(&said) {
        return Ok((said, main));
    }
    let frames = website_frames(page, &main);
    let asks = frames.iter().map(|f| async move {
        let ask = page.evaluate(f, check, args.iter().cloned().map(Arg::Value).collect());
        (f, tokio::time::timeout(READ_TIMEOUT_FRAME, ask).await)
    });
    let mut total = said.get(1).and_then(Value::as_u64);
    for (frame, answer) in futures_util::future::join_all(asks).await {
        let Ok(Ok(v)) = answer else { continue };
        match &v {
            v if not_found(v) => total = total.zip(v.get(1).and_then(Value::as_u64)).map(|(a, b)| a + b),
            Value::Array(a) if a.len() == 2 && a[1].is_null() => {}
            _ => return Ok((v, frame.clone())),
        }
    }
    Ok((total.map_or_else(|| json!("not found"), |n| json!(["not found", n])), main))
}

#[allow(clippy::too_many_arguments, reason = "the waits' one loop, each caller naming its own")]
async fn poll(
    page: &Page,
    label: &str,
    check: &str,
    args: &[Value],
    within: Duration,
    signal: Option<&watch::Receiver<bool>>,
    quick: bool,
    in_frames: bool,
) -> Result<FrameId, Failed> {
    let start = Instant::now();
    let end = start + within;
    let mut why = "the page did not answer".to_owned();
    let mut answers = 0u32;
    let mut answered = false;
    // The last mark the page answered and when it first did; `quiet` once it has held GIVE_UP_QUIET.
    let mut mark: Option<(Value, Instant)> = None;
    let mut quiet = false;
    let mut last_word = false;
    while Instant::now() < end && !aborted(signal) {
        let attempt = async {
            if in_frames {
                return check_frames(page, check, args).await;
            }
            let frame = page.main_frame()?;
            let said = page.evaluate(&frame, check, args.iter().cloned().map(Arg::Value).collect()).await?;
            Ok((said, frame))
        };
        answered = false;
        let sent = Instant::now();
        match tokio::time::timeout_at(end, attempt).await {
            Err(_) => {}
            Ok(Err(e)) if !e.is_navigating() => return Err(e.into()),
            Ok(Err(_)) => "the page was navigating".clone_into(&mut why),
            Ok(Ok((Value::Bool(true), frame))) => return Ok(frame),
            Ok(Ok((v, _))) => {
                let (said, now) = match v {
                    Value::Array(mut a) if a.len() == 2 => {
                        let m = a.pop();
                        (a.pop().unwrap_or(Value::Null), m)
                    }
                    v => (v, None),
                };
                // The page's own words (SR-32).
                why = cut(&js_string(Some(&said)), PAGE_TEXT_LIMIT);
                answers += 1;
                answered = true;
                if now == Some(Value::Null) {
                    last_word = true;
                    break;
                }
                // No mark is kept while the document is still fetching, so the quiet time starts when it
                // has gone idle (GIVE_UP_QUIET).
                let idle = page.network_idle();
                mark = match (now, mark) {
                    (Some(m), Some((last, since))) if idle && m == last => Some((last, since)),
                    (m, _) => m.filter(|_| idle).map(|m| (m, Instant::now())),
                };
                if mark.as_ref().is_some_and(|(_, since)| since.elapsed() >= GIVE_UP_QUIET) {
                    quiet = true;
                    break;
                }
            }
        }
        let gap =
            if quick && start.elapsed() < QUICK_FOR && sent.elapsed() <= QUICK_CHECK { 50 } else { 150 };
        tokio::time::sleep(end.saturating_duration_since(Instant::now()).min(Duration::from_millis(gap)))
            .await;
    }
    if aborted(signal) {
        return Err(Failed::Unsure(EngineError(format!(
            "{label}: the page detached or closed during the wait."
        ))));
    }
    if last_word {
        return Err(Failed::Settled(EngineError(format!("{label}: {why}."))));
    }
    if quiet {
        return Err(Failed::Settled(EngineError(format!(
            "{label}: {why} after {:.1} s, and the page had stopped changing (the page answered {answers} checks).",
            start.elapsed().as_secs_f64()
        ))));
    }
    let e = EngineError(format!(
        "{label}: {why} after {} s (the page answered {answers} checks).",
        (within.as_millis() + 500) / 1000
    ));
    Err(if answered { Failed::Settled(e) } else { Failed::Unsure(e) })
}

/// A hidden window can report 0 width for a moment across a cross-site navigation.
pub(crate) async fn capture(page: &Page, quality: u8) -> Result<String, CdpError> {
    match page.screenshot_jpeg(quality).await {
        Err(e) if e.to_string().contains("0 width") => {}
        other => return other,
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    page.screenshot_jpeg(quality).await
}

fn is_website(url: &str) -> bool {
    url.starts_with("http:") || url.starts_with("https:")
}

fn origin(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| "null".to_owned(), |u| u.origin().ascii_serialization())
}

/// One website frame's read: `None` when it has no area, `Err` when it failed or did not answer.
struct FrameRead {
    data: Map<String, Value>,
    /// The frame's id: where a follow snapshot's controls in it are bound ([`Bound`]).
    id: FrameId,
    /// The frame element's box in page coordinates.
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    origin: String,
}

async fn read_frame(page: &Page, f: &FrameInfo, args: &[Value]) -> Result<Option<FrameRead>, CdpError> {
    let Some(b) = page.frame_element_box(&f.id).await? else { return Ok(None) };
    if b.width == 0.0 || b.height == 0.0 || b.width.is_nan() || b.height.is_nan() {
        return Ok(None);
    }
    let args = args.iter().cloned().map(Arg::Value).collect();
    let data = match page.evaluate(&f.id, READ_FRAME, args).await? {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Ok(Some(FrameRead {
        data,
        id: f.id.clone(),
        x: b.x,
        y: b.y,
        width: b.width,
        height: b.height,
        origin: origin(&f.url),
    }))
}

/// `Math.round` as JavaScript does it, to an integer.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a page can send any coordinate; `as` saturates and maps NaN to 0, so none panics"
)]
fn js_round(v: f64) -> i64 {
    (v + 0.5).floor() as i64
}

fn num(v: Option<&Value>) -> f64 {
    v.and_then(Value::as_f64).unwrap_or(0.0)
}

fn count(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_i64).unwrap_or(0)
}

/// The first `n` UTF-16 units of `s`, not splitting a character.
pub(crate) fn utf16_prefix(s: &str, n: usize) -> String {
    let mut units = 0;
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        units += c.len_utf16();
        if units > n {
            end = i;
            break;
        }
    }
    s[..end].to_owned()
}

fn wide(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A string's length in UTF-16 units, as JavaScript counts it.
fn units(s: &str) -> u64 {
    wide(s.encode_utf16().count())
}

/// The line that goes before a frame's text in the page text.
fn frame_head(origin: &str) -> String {
    format!("\n[frame {origin}]\n")
}

/// What one frame holds, as its script counted it: the length of the line that goes before its text
/// (none for the main frame, or for a frame with no text), its text's length in UTF-16 units, and how
/// many controls and links it has. A page can tamper with every one of these, so they are only ever
/// added with saturation, and never trusted for more than what to ask for next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Size {
    head: u64,
    text: u64,
    controls: u64,
    links: u64,
}

impl Size {
    /// `frame` is a website frame's origin, `None` for the main frame. The text is at least what the
    /// answer itself holds.
    fn of(data: &Map<String, Value>, frame: Option<&str>) -> Self {
        let n = |k: &str| u64::try_from(count(data.get(k))).unwrap_or(0).min(PAST);
        let text = n("textLength").max(data.get("text").and_then(Value::as_str).map_or(0, units));
        let head = frame.filter(|_| text > 0).map_or(0, |o| units(&frame_head(o)));
        Self { head, text, controls: n("controls"), links: n("links") }
    }
}

/// What each frame holds, the main frame first, from a read that counted: nothing for a frame that did
/// not answer or has no area.
#[allow(clippy::option_option, reason = "read_page's own shape: unanswered, no area, or a read")]
fn sizes_of(
    data: &Map<String, Value>,
    counted: &[Option<Option<FrameRead>>],
    origins: &[String],
) -> Vec<Size> {
    std::iter::once(Size::of(data, None))
        .chain(counted.iter().zip(origins.iter().skip(1)).map(|(r, o)| match r {
            Some(Some(f)) => Size::of(&f.data, Some(o)),
            _ => Size::default(),
        }))
        .collect()
}

/// The length of the whole page text these frames make.
fn whole_text(sizes: &[Size]) -> u64 {
    sizes.iter().fold(0, |n, s| n.saturating_add(s.head).saturating_add(s.text))
}

/// Of a run of `len` items that starts at `start` in the whole order, what a window of `room` from
/// `from` takes: how many of the run to pass over, and how many to take. `None` when it takes none.
fn span(start: u64, len: u64, from: u64, room: usize) -> Option<(u64, u64)> {
    let skip = from.saturating_sub(start).min(len);
    let end = from.saturating_add(wide(room)).saturating_sub(start).min(len);
    (end > skip).then(|| (skip, end - skip))
}

/// What a read-on takes from one frame: of its line, its text, its controls and its links, how many to
/// pass over and how many to take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Part {
    head: Option<(u64, u64)>,
    text: Option<(u64, u64)>,
    controls: Option<(u64, u64)>,
    links: Option<(u64, u64)>,
}

impl Part {
    /// Whether the frame's script has anything to answer (its line is written here).
    fn asks(&self) -> bool {
        self.text.is_some() || self.controls.is_some() || self.links.is_some()
    }

    /// `read_frame.js`'s arguments for this part; `reach` is how far past each end of the text it
    /// reads ([`echo::reach`]).
    fn args(&self, values: bool, reach: u64) -> Vec<Value> {
        let at = |p: Option<(u64, u64)>| p.map_or(PAST, |(skip, _)| skip);
        let skip = json!([at(self.controls), at(self.links)]);
        vec![Value::Bool(values), json!(at(self.text)), skip, json!(reach)]
    }
}

/// `read_frame.js`'s arguments for a first read: the text from its start, and the first elements.
fn first_args(values: bool, reach: u64) -> Vec<Value> {
    vec![Value::Bool(values), json!(0), Value::Null, json!(reach)]
}

/// A control a follow snapshot showed at page point (x, y), bound as the `index`th element of its
/// frame's read (`read_frame.js`'s `bind`), for `browser_act`'s follow (`engine::follow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bound {
    pub(crate) x: i64,
    pub(crate) y: i64,
    pub(crate) frame: FrameId,
    pub(crate) index: u64,
}

/// The key each element of a follow snapshot's frame reads carries through [`combine`] to say where it
/// was bound; [`take_bound`] takes it out again, so the answer is an ordinary snapshot's.
const BOUND_AT: &str = "_at";

/// Marks each element of one frame's read with where it is bound: its frame and its place in the read.
fn mark_bound(data: &mut Map<String, Value>, frame: &FrameId) {
    let Some(Value::Array(list)) = data.get_mut("elements") else { return };
    for (i, e) in list.iter_mut().enumerate() {
        if let Some(e) = e.as_object_mut() {
            e.insert(BOUND_AT.into(), json!([frame.as_str(), i]));
        }
    }
}

/// A follow snapshot's answer back to an ordinary one's, and each control it shows with where that
/// control is bound, at the x, y the answer gives it.
pub(crate) fn take_bound(out: &mut Map<String, Value>) -> Vec<Bound> {
    let Some(Value::Array(list)) = out.get_mut("elements") else { return Vec::new() };
    let mut bound = Vec::new();
    for e in list.iter_mut().filter_map(Value::as_object_mut) {
        let Some(at) = e.remove(BOUND_AT) else { continue };
        let at = at.as_array().map(Vec::as_slice).unwrap_or_default();
        let (Some(frame), Some(index)) =
            (at.first().and_then(Value::as_str), at.get(1).and_then(Value::as_u64))
        else {
            continue;
        };
        let (Some(x), Some(y)) = (e.get("x").and_then(Value::as_i64), e.get("y").and_then(Value::as_i64))
        else {
            continue;
        };
        bound.push(Bound { x, y, frame: FrameId(frame.to_owned()), index });
    }
    bound
}

/// Of one frame's text, the characters that lie whole in its units `skip..skip + take`, added to
/// `out` with each form the echoes hold written `[redacted]`. Returns the unit the last of them ends
/// at, `skip` when there is none. `piece` is what the frame's script sent and `at` the unit it starts
/// at: with an echo held it reaches past both ends ([`echo::reach`]), so a form that lies across a
/// cut is found whole. Only a form's start writes `[redacted]`; a part that begins inside one leaves
/// the rest of it out, so parts read one after another are the redacted text, each piece once. A
/// character the end would cut in two is not taken, and one the start cuts in two is passed over.
fn take_text(out: &mut String, piece: &str, at: u64, skip: u64, take: u64, echoes: &[Arc<Echo>]) -> u64 {
    let spans = echo::spans(echoes, piece);
    let mut spans = spans.iter().peekable();
    let end = skip.saturating_add(take);
    let (mut unit, mut reached, mut hidden) = (at, skip, false);
    for (i, c) in piece.char_indices() {
        let next = unit.saturating_add(wide(c.len_utf16()));
        if next > end {
            break;
        }
        while spans.peek().is_some_and(|s| s.1 <= i) {
            spans.next();
        }
        let hide = spans.peek().is_some_and(|s| s.0 <= i);
        if unit >= skip {
            match (hide, hidden) {
                (false, _) => out.push(c),
                (true, false) => out.push_str(REDACTED),
                (true, true) => {}
            }
        }
        if next > skip {
            reached = next;
        }
        hidden = hide;
        unit = next;
    }
    reached
}

/// The page text's units from `from`, shared out by `parts` ([`window`]): each frame's line and its
/// text, in order, and the unit the text ends at. `answer(i)` is frame `i`'s read, the main frame
/// first; a frame with none adds nothing. The end counts the page's units, not the answer's: a
/// redaction is not as long as what it stands for, and a character the end of the part would cut in
/// two is left for the next part ([`take_text`]).
fn page_text<'a>(
    from: u64,
    parts: &[Part],
    origins: &[String],
    answer: impl Fn(usize) -> Option<&'a Map<String, Value>>,
    echoes: &[Arc<Echo>],
) -> (String, u64) {
    let mut text = String::new();
    let mut end = from;
    for (i, part) in parts.iter().enumerate() {
        if let Some((skip, take)) = part.head {
            // An origin is ASCII, so its line's units are its bytes.
            let head = origins.get(i).map(|o| frame_head(o)).unwrap_or_default();
            let at = |n: u64| usize::try_from(n).map_or(head.len(), |n| n.min(head.len()));
            let line = head.get(at(skip)..at(skip.saturating_add(take))).unwrap_or("");
            text.push_str(line);
            end = end.saturating_add(wide(line.len()));
        }
        if let Some((skip, take)) = part.text
            && let Some(data) = answer(i)
            && let Some(piece) = data.get("text").and_then(Value::as_str)
        {
            let at = u64::try_from(count(data.get("textAt"))).unwrap_or(0);
            let reached = take_text(&mut text, piece, at, skip, take, echoes);
            end = end.saturating_add(reached.saturating_sub(skip));
        }
    }
    (text, end)
}

/// Each frame's part of a read-on, the main frame first. The page text is the main frame's, then each
/// frame's line and text; the elements are every frame's controls, then every frame's links, which is
/// the order a snapshot past [`MAX_ELEMENTS`] shows them in.
fn window(sizes: &[Size], on: ReadOn) -> Vec<Part> {
    let controls = sizes.iter().fold(0u64, |n, s| n.saturating_add(s.controls));
    let (mut text_at, mut control_at, mut link_at) = (0u64, 0u64, controls);
    sizes
        .iter()
        .map(|s| {
            let mut part = Part::default();
            if let Some(from) = on.text {
                part.head = span(text_at, s.head, from, MAX_TEXT);
                part.text = span(text_at.saturating_add(s.head), s.text, from, MAX_TEXT);
            }
            if let Some(from) = on.elements {
                part.controls = span(control_at, s.controls, from, MAX_ELEMENTS);
                part.links = span(link_at, s.links, from, MAX_ELEMENTS);
            }
            text_at = text_at.saturating_add(s.head).saturating_add(s.text);
            control_at = control_at.saturating_add(s.controls);
            link_at = link_at.saturating_add(s.links);
            part
        })
        .collect()
}

/// Cuts an element's page-written fields to [`ELEMENT_FIELDS`]. Within the limits, unchanged.
fn cap_fields(e: &mut Map<String, Value>) {
    for (key, limit) in ELEMENT_FIELDS {
        if let Some(Value::String(v)) = e.get_mut(key)
            && v.len() > limit
        {
            *v = utf16_prefix(v, limit);
        }
    }
}

/// A frame's element in page coordinates. It is offscreen outside the main view, and also outside
/// its frame's box: a frame can report an element it clipped away (at `left: -300px`, say), whose
/// shifted x,y then fall on the embedding page's own controls, so a `click_xy` there would land on
/// those (sec-web-2).
fn place(e: &Value, f: &FrameRead, view: (f64, f64)) -> Value {
    let mut e = e.as_object().cloned().unwrap_or_default();
    let x = js_round(num(e.get("x")) + f.x);
    let y = js_round(num(e.get("y")) + f.y);
    e.insert("x".into(), json!(x));
    e.insert("y".into(), json!(y));
    link_path(&mut e, &f.origin);
    e.insert("frame".into(), Value::String(f.origin.clone()));
    #[allow(
        clippy::cast_precision_loss,
        reason = "x and y come from an f64 through js_round, so they convert back exactly; i64::MAX, \
                  the saturated case, becomes 2^63, past the view's far edge"
    )]
    let (px, py) = (x as f64, y as f64);
    let off_view = px < 0.0 || py < 0.0 || px >= view.0 || py >= view.1;
    let off_frame = px < f.x || py < f.y || px >= f.x + f.width || py >= f.y + f.height;
    if off_view || off_frame {
        e.insert("offscreen".into(), Value::Bool(true));
    }
    Value::Object(e)
}

/// The scheme of the link a site's two-factor setup page opens an authenticator app with.
const AUTHENTICATOR_SCHEME: &str = "otpauth:";

/// A link on its frame's own origin, written as its path (`/a?b#c`): a snapshot is read by a model, and
/// a page's links repeat its origin in every one of them. This is done here, not in `read_frame.js`, so
/// the page runs the frame script unchanged (SR-34). A link elsewhere, or a frame with an opaque
/// origin (`null`), keeps its whole URL. A two-factor setup link is written as its scheme alone: the rest
/// is the account's authenticator key (SR-99).
fn link_path(e: &mut Map<String, Value>, frame_origin: &str) {
    if let Some(Value::String(href)) = e.get_mut("href")
        && let Some(scheme) = href.get(..AUTHENTICATOR_SCHEME.len())
        && scheme.eq_ignore_ascii_case(AUTHENTICATOR_SCHEME)
    {
        AUTHENTICATOR_SCHEME.clone_into(href);
        return;
    }
    if frame_origin == "null" {
        return;
    }
    if let Some(Value::String(href)) = e.get_mut("href")
        && let Some(path) = href.strip_prefix(frame_origin).filter(|p| p.starts_with('/'))
    {
        *href = path.to_owned();
    }
}

fn is_link(e: &Value) -> bool {
    e.get("tag").and_then(Value::as_str) == Some("a")
}

/// Past the cap, links go last: a form's controls are what an agent needs most.
fn cap(elements: Vec<Value>) -> Vec<Value> {
    if elements.len() <= MAX_ELEMENTS {
        return elements;
    }
    let (links, controls): (Vec<Value>, Vec<Value>) = elements.into_iter().partition(is_link);
    controls.into_iter().chain(links).take(MAX_ELEMENTS).collect()
}

/// `readPage`: the main frame and each website frame, with x,y in the page's coordinates for
/// `click_xy`. Other extensions' frames stay unread: a password manager's menu lists saved logins.
/// `framesUnread` counts frames that failed or did not answer in 3 s (an empty page with framesUnread
/// above 0 is not yet read, not empty); `framesSkipped` and `elementsOmitted` count what the size limits
/// left out; a frame with no area holds nothing a person could use. With `values`, each text field
/// also says what it holds (`read_frame.js` leaves out every password, and every field of a form that
/// holds a new password, a card field, a code field or two password fields, THREAT-MODEL R8); the
/// snapshot asks for that at parity alone.
///
/// What the size limits cut is not lost: `more` holds where to read on from (`textFrom`,
/// `elementsFrom`), for the parts that have more. With `on`, the read is that next part and nothing
/// else ([`read_on`]). It takes two reads of every frame: one that only counts, since where a frame's
/// share of the part starts depends on what the frames before it hold, then one for the part itself.
/// The page can change between them, and between one call and the next: a read-on is of the page as it
/// is now, so on a page that is changing a line can come twice or not at all.
///
/// `echoes` are the values a sign-in saw a site show back (SR-45). The text is redacted of them here,
/// before it is cut to a part, and each frame is asked for a little more than its part at each end
/// ([`echo::reach`]): a value that lies across a cut is otherwise in no answer whole, and the
/// redaction every answer gets finds only whole values.
///
/// A read the page navigated under (its document went: "Execution context was destroyed") is read again
/// from the new document, for up to [`NEW_DOCUMENT_WITHIN`]: the page an agent asked about is the one
/// it is moving to, and a page still navigating after that fails as before.
pub(crate) async fn read_page(
    page: &Page,
    values: bool,
    on: Option<ReadOn>,
    echoes: &[Arc<Echo>],
    bind: Option<&str>,
) -> Result<Map<String, Value>, CdpError> {
    let end = Instant::now() + NEW_DOCUMENT_WITHIN;
    loop {
        match read_document(page, values, on, echoes, bind).await {
            Err(e) if e.is_navigating() && Instant::now() < end => {
                tokio::time::sleep(NEW_DOCUMENT_PAUSE).await;
            }
            read => return read,
        }
    }
}

/// [`read_page`] of the document the page holds now, failing if it goes mid-read. With `bind` (a
/// follow snapshot's token; never with `on`), every frame's script binds the controls it reads under
/// that token, and each element of the answer carries where it is bound until [`take_bound`].
async fn read_document(
    page: &Page,
    values: bool,
    on: Option<ReadOn>,
    echoes: &[Arc<Echo>],
    bind: Option<&str>,
) -> Result<Map<String, Value>, CdpError> {
    let main = page.main_frame()?;
    let all = page.frames();
    let main_origin = all.iter().find(|f| f.id == main).map_or_else(|| "null".to_owned(), |f| origin(&f.url));
    let website: Vec<FrameInfo> = all.into_iter().filter(|f| f.id != main && is_website(&f.url)).collect();
    let frames = &website[..website.len().min(MAX_FRAMES)];
    let skipped = website.len() - frames.len();
    let reach = echo::reach(echoes);
    let Some(on) = on else {
        let mut args = first_args(values, reach);
        if let Some(token) = bind {
            args.push(Value::String(token.to_owned()));
        }
        let asked = vec![Some(args); frames.len() + 1];
        let (mut data, mut results) = read_frames(page, &main, frames, &asked).await?;
        if bind.is_some() {
            mark_bound(&mut data, &main);
            for f in results.iter_mut().flatten().flatten() {
                mark_bound(&mut f.data, &f.id);
            }
        }
        return Ok(combine(&data, &main_origin, &results, [frames.len(), skipped], echoes));
    };
    let counting = vec![Some(Part::default().args(false, 0)); frames.len() + 1];
    let (data, counted) = read_frames(page, &main, frames, &counting).await?;
    let origins: Vec<String> =
        std::iter::once(main_origin).chain(frames.iter().map(|f| origin(&f.url))).collect();
    let answered = |i: usize| i == 0 || matches!(counted[i - 1], Some(Some(_)));
    let sizes = sizes_of(&data, &counted, &origins);
    let parts = window(&sizes, on);
    // The main frame is always asked: its view is what places a frame's controls. A frame that did not
    // answer the count is not asked again, and one with nothing in this part has nothing to say.
    let asked: Vec<Option<Vec<Value>>> = parts
        .iter()
        .enumerate()
        .map(|(i, p)| (i == 0 || (p.asks() && answered(i))).then(|| p.args(values, reach)))
        .collect();
    let (data, results) = read_frames(page, &main, frames, &asked).await?;
    let unread = counted.iter().chain(&results).filter(|r| r.is_none()).count();
    Ok(read_on(on, &sizes, &origins, &data, &results, [frames.len(), unread, skipped], echoes))
}

/// The main frame's answer and each website frame's, read at once (the time is the slower of them, not
/// the sum); a failed main read still fails the snapshot straight away. `asked[0]` is the main frame's
/// arguments and `asked[i + 1]` those of `frames[i]`; a frame given `None` is not asked, and counts as
/// one with no area.
async fn read_frames(
    page: &Page,
    main: &FrameId,
    frames: &[FrameInfo],
    asked: &[Option<Vec<Value>>],
) -> Result<(Map<String, Value>, Vec<Option<Option<FrameRead>>>), CdpError> {
    let reads = futures_util::future::join_all(frames.iter().zip(&asked[1..]).map(|(f, args)| async move {
        let Some(args) = args else { return Some(None) };
        match tokio::time::timeout(READ_TIMEOUT_FRAME, read_frame(page, f, args)).await {
            Ok(Ok(read)) => Some(read),
            Ok(Err(_)) | Err(_) => None,
        }
    }));
    let args = asked[0].iter().flatten().cloned().map(Arg::Value).collect();
    let (data, results): (Value, Vec<Option<Option<FrameRead>>>) =
        futures_util::future::try_join(page.evaluate(main, READ_FRAME, args), reads.map(Ok)).await?;
    let data = match data {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    Ok((data, results))
}

/// A read-on's answer: only the parts asked for (`text`, `elements` with how many come after them as
/// `elementsLeft`), the frame counts, and `more` for each part that has more after this one. A part
/// that came back empty has no `more`, whatever the counts say: a page that miscounts gets no agent to
/// read on forever. `counts` is `frames`, `framesUnread` and `framesSkipped`.
#[allow(clippy::option_option, reason = "read_page's own shape: unanswered, no area, or a read")]
fn read_on(
    on: ReadOn,
    sizes: &[Size],
    origins: &[String],
    data: &Map<String, Value>,
    results: &[Option<Option<FrameRead>>],
    counts: [usize; 3],
    echoes: &[Arc<Echo>],
) -> Map<String, Value> {
    let parts = window(sizes, on);
    let frame = |i: usize| i.checked_sub(1).and_then(|j| results.get(j)?.as_ref()?.as_ref());
    let answer = |i: usize| if i == 0 { Some(data) } else { frame(i).map(|f| &f.data) };
    let mut out = Map::new();
    let mut more = Map::new();
    if let Some(from) = on.text {
        let (text, end) = page_text(from, &parts, origins, answer, echoes);
        if end > from && end < whole_text(sizes) {
            more.insert("textFrom".into(), json!(end));
        }
        out.insert("text".into(), Value::String(text));
    }
    if let Some(from) = on.elements {
        let view = data.get("view").and_then(Value::as_array);
        let view = (num(view.and_then(|v| v.first())), num(view.and_then(|v| v.get(1))));
        let (mut controls, mut links) = (Vec::new(), Vec::new());
        for (i, part) in parts.iter().enumerate() {
            let Some(list) = answer(i).and_then(|d| d.get("elements")).and_then(Value::as_array) else {
                continue;
            };
            let placed = |e: &Value| {
                if let Some(f) = frame(i) {
                    return place(e, f, view);
                }
                let mut e = e.as_object().cloned().unwrap_or_default();
                link_path(&mut e, &origins[0]);
                Value::Object(e)
            };
            let take = |p: Option<(u64, u64)>| p.map_or(0, |(_, n)| usize::try_from(n).unwrap_or(usize::MAX));
            controls.extend(list.iter().filter(|e| !is_link(e)).take(take(part.controls)).map(&placed));
            links.extend(list.iter().filter(|e| is_link(e)).take(take(part.links)).map(&placed));
        }
        let mut elements: Vec<Value> = controls.into_iter().chain(links).take(MAX_ELEMENTS).collect();
        for e in &mut elements {
            if let Some(e) = e.as_object_mut() {
                cap_fields(e);
            }
        }
        let whole = sizes.iter().fold(0u64, |n, s| n.saturating_add(s.controls).saturating_add(s.links));
        let end = from.saturating_add(wide(elements.len()));
        let left = whole.saturating_sub(end);
        if !elements.is_empty() && left > 0 {
            more.insert("elementsFrom".into(), json!(end));
        }
        out.insert("elements".into(), Value::Array(elements));
        out.insert("elementsLeft".into(), json!(left));
    }
    out.insert("frames".into(), json!(counts[0]));
    out.insert("framesUnread".into(), json!(counts[1]));
    out.insert("framesSkipped".into(), json!(counts[2]));
    if !more.is_empty() {
        out.insert("more".into(), Value::Object(more));
    }
    out
}

/// The main frame's read and the website frames' reads as one `readPage` answer. Every count here comes
/// from a frame's script, which the page can tamper with (it runs in the page's own world), so the sums
/// saturate: a hostile page gets a capped count, never a wrapped one or an overflow. `more` is there
/// when the limits cut the text or the elements: where a read-on starts ([`ReadOn`]). The text is the
/// first part of the page text, put together as a read-on's is ([`page_text`]). `counts` is `frames`
/// and `framesSkipped`.
#[allow(clippy::option_option, reason = "read_page's own shape: unanswered, no area, or a read")]
fn combine(
    data: &Map<String, Value>,
    main_origin: &str,
    results: &[Option<Option<FrameRead>>],
    [frames, skipped]: [usize; 2],
    echoes: &[Arc<Echo>],
) -> Map<String, Value> {
    let mut origins = vec![main_origin.to_owned()];
    let mut answers = vec![data];
    let mut sizes = vec![Size::of(data, None)];
    let mut elements: Vec<Value> = data
        .get("elements")
        .and_then(Value::as_array)
        .map(|es| {
            es.iter()
                .map(|e| {
                    let mut e = e.as_object().cloned().unwrap_or_default();
                    link_path(&mut e, main_origin);
                    Value::Object(e)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut shadow_roots = count(data.get("shadowRoots"));
    let mut omitted = count(data.get("omitted"));
    let view = data.get("view").and_then(Value::as_array);
    let (width, height) = (num(view.and_then(|v| v.first())), num(view.and_then(|v| v.get(1))));
    for f in results.iter().flatten().flatten() {
        origins.push(f.origin.clone());
        answers.push(&f.data);
        sizes.push(Size::of(&f.data, Some(&f.origin)));
        shadow_roots = shadow_roots.saturating_add(count(f.data.get("shadowRoots")));
        omitted = omitted.saturating_add(count(f.data.get("omitted")));
        let list = f.data.get("elements").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        elements.extend(list.iter().map(|e| place(e, f, (width, height))));
    }
    for e in &mut elements {
        if let Some(e) = e.as_object_mut() {
            cap_fields(e);
        }
    }
    let total = elements.len();
    let kept = cap(elements);
    let unread = results.iter().filter(|r| r.is_none()).count();
    let omitted = omitted.saturating_add(i64::try_from(total - kept.len()).unwrap_or(i64::MAX));
    let mut out = Map::new();
    let title = match data.get("title") {
        Some(Value::String(t)) => Value::String(utf16_prefix(t, PAGE_TEXT_LIMIT)),
        other => other.cloned().unwrap_or(Value::Null),
    };
    let first = window(&sizes, ReadOn { text: Some(0), elements: None });
    let (text, end) = page_text(0, &first, &origins, |i| answers.get(i).copied(), echoes);
    let mut more = Map::new();
    if end < whole_text(&sizes) {
        more.insert("textFrom".into(), json!(end));
    }
    if omitted > 0 {
        more.insert("elementsFrom".into(), json!(kept.len()));
    }
    out.insert("title".into(), title);
    out.insert("text".into(), Value::String(text));
    out.insert("elements".into(), Value::Array(kept));
    out.insert("elementsOmitted".into(), json!(omitted));
    out.insert("frames".into(), json!(frames));
    out.insert("framesUnread".into(), json!(unread));
    out.insert("framesSkipped".into(), json!(skipped));
    out.insert("shadowRoots".into(), json!(shadow_roots));
    if !more.is_empty() {
        out.insert("more".into(), Value::Object(more));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_and_cutting_follow_javascript() {
        assert_eq!([js_round(2.5), js_round(-2.5), js_round(-0.4), js_round(3.49)], [3, -2, 0, 3]);
        assert_eq!(utf16_prefix("ab😀c", 3), "ab");
        assert_eq!(utf16_prefix("ab😀c", 4), "ab😀");
        assert_eq!(utf16_prefix("abc", 10), "abc");
    }

    fn frame_at(x: f64, y: f64, width: f64, height: f64) -> FrameRead {
        FrameRead {
            data: Map::new(),
            id: FrameId("f".into()),
            x,
            y,
            width,
            height,
            origin: "https://ad.example".into(),
        }
    }

    #[test]
    fn frame_elements_outside_their_frame_are_offscreen() {
        // The sec-web-2 case: a 300x100 frame at (400, 80) reports a button it clipped at left:-290px.
        let f = frame_at(400.0, 80.0, 300.0, 100.0);
        let view = (1280.0, 900.0);
        let clipped = place(&json!({"tag": "button", "text": "Close ad", "x": -280, "y": 30}), &f, view);
        assert_eq!(clipped["x"], 120);
        assert_eq!(clipped["y"], 110);
        assert_eq!(clipped["offscreen"], true, "would land on the embedding page");
        assert_eq!(clipped["frame"], "https://ad.example");
        // Inside the box, an honest element is unchanged but for the shift.
        let shown = place(&json!({"tag": "button", "x": 150, "y": 50}), &f, view);
        assert_eq!(shown, json!({"tag": "button", "x": 550, "y": 130, "frame": "https://ad.example"}));
        // Each edge: the box is [x, x + width) by [y, y + height).
        for (x, y, off) in [
            (0, 0, false),
            (299, 99, false),
            (300, 50, true),
            (50, 100, true),
            (-1, 50, true),
            (50, -1, true),
        ] {
            let e = place(&json!({"x": x, "y": y}), &f, view);
            assert_eq!(e.get("offscreen").is_some(), off, "({x}, {y})");
        }
        // Inside the frame but outside the main view stays offscreen, as before.
        let low = frame_at(0.0, 850.0, 300.0, 200.0);
        assert_eq!(place(&json!({"x": 10, "y": 100}), &low, view)["offscreen"], true);
    }

    #[test]
    fn page_written_fields_are_cut() {
        let long = "x".repeat(5000);
        let mut e =
            json!({"tag": long, "id": long, "name": long, "type": long, "text": long, "href": long, "selected": long, "value": long, "x": 1})
                .as_object()
                .cloned()
                .unwrap();
        cap_fields(&mut e);
        for (key, limit) in [
            ("tag", 300),
            ("id", 300),
            ("name", 300),
            ("type", 300),
            ("text", 160),
            ("href", 2048),
            ("selected", 160),
            ("value", 200),
        ] {
            assert_eq!(e[key].as_str().unwrap().len(), limit, "{key}");
        }
        assert_eq!(e["x"], 1);
        // Within the limits nothing changes, and a cut never splits a character.
        let mut e =
            json!({"id": "a", "text": format!("{}😀", "t".repeat(159))}).as_object().cloned().unwrap();
        let before = e.clone();
        cap_fields(&mut e);
        assert_eq!(e["id"], before["id"]);
        assert_eq!(e["text"].as_str().unwrap(), "t".repeat(159));
    }

    /// A page's script can report any count (`read_frame.js` runs in the page's own world, where
    /// `Array.prototype.slice` can be replaced). Two frames each reporting about 4.7e18 sum past i64:
    /// the answer saturates instead of wrapping, and a debug build, which checks overflow, does not panic.
    #[test]
    fn huge_counts_from_two_frames_saturate() {
        let huge = json!(4_700_000_000_000_000_000_i64);
        let main = json!({ "text": "", "elements": [], "omitted": huge, "shadowRoots": huge });
        let Value::Object(main) = main else { unreachable!() };
        let frame = |data: Value| {
            let Value::Object(data) = data else { unreachable!() };
            Some(Some(FrameRead {
                data,
                id: FrameId("f".into()),
                x: 0.0,
                y: 0.0,
                width: 100.0,
                height: 100.0,
                origin: "https://a.example".into(),
            }))
        };
        let results = [
            frame(json!({ "omitted": huge, "shadowRoots": huge })),
            frame(json!({ "omitted": huge, "shadowRoots": huge })),
        ];
        let out = combine(&main, "https://m.example", &results, [2, 0], &[]);
        assert_eq!(out["elementsOmitted"], json!(i64::MAX), "{out:?}");
        assert_eq!(out["shadowRoots"], json!(i64::MAX), "{out:?}");
        let low = json!(-4_700_000_000_000_000_000_i64);
        let Value::Object(main) = json!({ "omitted": low }) else { unreachable!() };
        let results = [frame(json!({ "omitted": low })), frame(json!({ "omitted": low }))];
        let out = combine(&main, "https://m.example", &results, [2, 0], &[]);
        assert_eq!(out["elementsOmitted"], json!(i64::MIN));
    }

    #[test]
    fn links_on_their_frames_origin_are_paths() {
        let Value::Object(main) = json!({ "elements": [
            { "tag": "a", "href": "https://m.example/a?b#c" },
            { "tag": "a", "href": "https://m.example.evil/x" },
            { "tag": "a", "href": "https://a.example/y" },
            { "tag": "a", "href": "mailto:m@m.example" },
            { "tag": "button" },
        ] }) else {
            unreachable!()
        };
        let Value::Object(data) = json!({ "elements": [
            { "tag": "a", "href": "https://a.example/z" },
            { "tag": "a", "href": "https://m.example/w" },
        ] }) else {
            unreachable!()
        };
        let results = [Some(Some(FrameRead {
            data,
            id: FrameId("f".into()),
            x: 0.0,
            y: 0.0,
            width: 100.0,
            height: 100.0,
            origin: "https://a.example".into(),
        }))];
        let out = combine(&main, "https://m.example", &results, [1, 0], &[]);
        let hrefs: Vec<&Value> = out["elements"].as_array().unwrap().iter().map(|e| &e["href"]).collect();
        assert_eq!(
            hrefs,
            [
                &json!("/a?b#c"),
                &json!("https://m.example.evil/x"),
                &json!("https://a.example/y"),
                &json!("mailto:m@m.example"),
                &Value::Null,
                &json!("/z"),
                &json!("https://m.example/w"),
            ]
        );
        let Value::Object(opaque) = json!({ "elements": [{ "tag": "a", "href": "null/x" }] }) else {
            unreachable!()
        };
        assert_eq!(combine(&opaque, "null", &[], [0, 0], &[])["elements"][0]["href"], json!("null/x"));
    }

    #[test]
    fn a_two_factor_setup_link_is_written_without_its_key() {
        let link = || {
            json!({ "elements": [
                { "tag": "a", "href": "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ" },
                { "tag": "a", "href": "OTPAUTH://totp/x?secret=GEZDGNBVGY3TQOJQ" },
            ] })
        };
        let Value::Object(main) = link() else { unreachable!() };
        let Value::Object(data) = link() else { unreachable!() };
        for origin in ["https://m.example", "null"] {
            let results = [Some(Some(FrameRead {
                data: data.clone(),
                id: FrameId("f".into()),
                x: 0.0,
                y: 0.0,
                width: 100.0,
                height: 100.0,
                origin: origin.into(),
            }))];
            let out = combine(&main, origin, &results, [1, 0], &[]);
            let elements = out["elements"].as_array().unwrap();
            assert_eq!(elements.len(), 4);
            assert!(elements.iter().all(|e| e["href"] == "otpauth:"), "{origin}");
            assert!(!json!(out).to_string().contains("GEZDGNBV"), "{origin}");
        }
    }

    #[test]
    fn the_cap_keeps_controls_before_links() {
        let mut list: Vec<Value> = (0..150).map(|i| json!({"tag": "a", "i": i})).collect();
        list.extend((0..50).map(|i| json!({"tag": "button", "i": i})));
        let kept = cap(list);
        assert_eq!(kept.len(), 180);
        assert!(kept[..50].iter().all(|e| e["tag"] == "button"));
        assert_eq!(kept[50]["i"], 0);
    }

    #[test]
    fn a_window_takes_from_a_run_only_what_falls_in_it() {
        // A run of 10 that starts at 100, and windows of 180 before it, over its start, inside it, over
        // its end and past it.
        assert_eq!(span(100, 10, 0, 50), None);
        assert_eq!(span(100, 10, 0, 105), Some((0, 5)));
        assert_eq!(span(100, 10, 0, 180), Some((0, 10)));
        assert_eq!(span(100, 10, 103, 4), Some((3, 4)));
        assert_eq!(span(100, 10, 108, 180), Some((8, 2)));
        assert_eq!(span(100, 10, 110, 180), None);
        assert_eq!(span(100, 0, 100, 180), None);
        // Counts a page made up saturate: at the end of what can be counted a window takes nothing.
        assert_eq!(span(u64::MAX, u64::MAX, u64::MAX, 180), None);
        assert_eq!(span(0, u64::MAX, u64::MAX - 1, 180), Some((u64::MAX - 1, 1)));
    }

    /// A frame for the tests of reading on: what it holds, and `read_frame.js`'s answer about it.
    struct Held {
        origin: &'static str,
        text: String,
        controls: usize,
        links: usize,
    }

    impl Held {
        fn new(origin: &'static str, rows: usize, controls: usize, links: usize) -> Self {
            let text = (0..rows).map(|i| format!("{origin} line {i}")).collect::<Vec<_>>().join("\n");
            Self { origin, text, controls, links }
        }

        fn of(origin: &'static str, text: String) -> Self {
            Self { origin, text, controls: 0, links: 0 }
        }

        /// As the script answers: the first 180 with no `skip` (controls first past that many), else
        /// the controls and the links after what `skip` passes over; the text from `textFrom`, 18,000
        /// units and `pad` more at each end, moved in to whole characters, and where it starts.
        fn answer(&self, args: &[Value]) -> Map<String, Value> {
            let n = |v: Option<&Value>| usize::try_from(v.and_then(Value::as_u64).unwrap_or(0)).unwrap();
            let controls = (0..self.controls).map(|i| json!({"tag": "button", "id": format!("c{i}")}));
            let links = (0..self.links).map(|i| json!({"tag": "a", "id": format!("l{i}")}));
            let elements: Vec<Value> = match args.get(2).and_then(Value::as_array) {
                Some(skip) => {
                    controls.skip(n(skip.first())).chain(links.skip(n(skip.get(1)))).take(180).collect()
                }
                None => controls.chain(links).take(180).collect(),
            };
            let all: Vec<u16> = self.text.encode_utf16().collect();
            let (at, pad) = (n(args.get(1)).min(all.len()), n(args.get(3)));
            let lead = |u: u16| (0xD800..0xDC00).contains(&u);
            let (mut lo, mut hi) = (at.saturating_sub(pad), (at + 18_000 + pad).min(all.len()));
            if lo > 0 && lo < hi && (0xDC00..0xE000).contains(&all[lo]) && lead(all[lo - 1]) {
                lo += 1;
            }
            if hi > lo && lead(all[hi - 1]) {
                hi -= 1;
            }
            let text = String::from_utf16(&all[lo..hi]).unwrap();
            let answer = json!({
                "text": text, "textAt": lo, "textLength": all.len(), "elements": elements,
                "omitted": self.controls + self.links - elements.len(),
                "controls": self.controls, "links": self.links, "view": [1000, 1000],
            });
            answer.as_object().unwrap().clone()
        }
    }

    type Reads = (Map<String, Value>, Vec<Option<Option<FrameRead>>>);

    fn ask(held: &[Held], asked: &[Option<Vec<Value>>]) -> Reads {
        let frames = held[1..].iter().zip(&asked[1..]).map(|(h, args)| {
            let data = h.answer(args.as_ref()?);
            Some(FrameRead {
                data,
                id: FrameId("f".into()),
                x: 0.0,
                y: 0.0,
                width: 500.0,
                height: 500.0,
                origin: h.origin.into(),
            })
        });
        (held[0].answer(asked[0].as_ref().unwrap()), frames.map(Some).collect())
    }

    /// `read_page` over `held`, the main frame first.
    fn read(held: &[Held], on: Option<ReadOn>) -> Map<String, Value> {
        read_with(held, on, &[])
    }

    /// The same after a sign-in saw `echoes` shown back.
    fn read_with(held: &[Held], on: Option<ReadOn>, echoes: &[Arc<Echo>]) -> Map<String, Value> {
        let reach = echo::reach(echoes);
        let Some(on) = on else {
            let (data, results) = ask(held, &vec![Some(first_args(false, reach)); held.len()]);
            return combine(&data, held[0].origin, &results, [held.len() - 1, 0], echoes);
        };
        let (data, counted) = ask(held, &vec![Some(Part::default().args(false, 0)); held.len()]);
        let origins: Vec<String> = held.iter().map(|h| h.origin.to_owned()).collect();
        let sizes = sizes_of(&data, &counted, &origins);
        let parts = window(&sizes, on);
        let asked: Vec<Option<Vec<Value>>> = parts
            .iter()
            .enumerate()
            .map(|(i, p)| (i == 0 || p.asks()).then(|| p.args(false, reach)))
            .collect();
        let (data, results) = ask(held, &asked);
        read_on(on, &sizes, &origins, &data, &results, [held.len() - 1, 0, 0], echoes)
    }

    /// The text of a read-on from `from`, and where it says the next part starts.
    fn part(held: &[Held], from: u64, echoes: &[Arc<Echo>]) -> (String, Option<u64>) {
        let answer = read_with(held, Some(ReadOn { text: Some(from), elements: None }), echoes);
        let more = answer.get("more").and_then(|m| m["textFrom"].as_u64());
        (answer["text"].as_str().unwrap().to_owned(), more)
    }

    /// A first read, then every part its `more` leads to: the texts end to end, and where each part
    /// started.
    fn read_through(held: &[Held], echoes: &[Arc<Echo>]) -> (String, Vec<u64>) {
        let first = read_with(held, None, echoes);
        let mut text = first["text"].as_str().unwrap().to_owned();
        let mut from = first.get("more").and_then(|m| m["textFrom"].as_u64());
        let mut starts = Vec::new();
        while let Some(at) = from {
            assert!(starts.len() < 20, "reading on does not end: {starts:?}");
            starts.push(at);
            let (more, next) = part(held, at, echoes);
            text.push_str(&more);
            from = next;
        }
        (text, starts)
    }

    fn echo_of(password: &str, code: Option<&str>) -> Vec<Arc<Echo>> {
        vec![Arc::new(crate::signin::echo_for_test(password, code))]
    }

    /// The value a site showed back is redacted before the text is cut to a part. Redacting after
    /// the cut, as every other string is, finds only whole values: a part that started or ended
    /// inside one showed that piece of it.
    #[test]
    fn a_part_that_cuts_a_value_shown_back_shows_no_piece_of_it() {
        let password = "S3ntinel pw+/=!";
        let echoes = echo_of(password, Some("914207"));
        // The password lies across the first cut: units 17,995 to 18,010 of the main frame's text.
        let main = format!("{}{password} tail {}", "m".repeat(17_995), "n".repeat(30_000));
        let held = [Held::of("https://main.example", main.clone())];
        let first = read_with(&held, None, &echoes);
        assert_eq!(first["text"].as_str().unwrap(), format!("{}[redacted]", "m".repeat(17_995)));
        assert_eq!(first["more"], json!({"textFrom": 18_000}));
        let (next, _) = part(&held, 18_000, &echoes);
        assert!(next.starts_with(" tail nnn"), "{}", &next[..20]);
        let (all, starts) = read_through(&held, &echoes);
        assert_eq!(all, main.replace(password, "[redacted]"));
        assert_eq!(starts, [18_000, 36_000]);
        // A part from any unit of the value: the rest of the value is left out, and only a part that
        // starts at the value's own start says a value was there.
        for k in 0..password.len() {
            let (text, more) = part(&held, 17_995 + wide(k), &echoes);
            assert!(!text.contains(&password[k..]), "a part from {k} units in shows the rest");
            assert!(text.starts_with(if k == 0 { "[redacted] tail n" } else { " tail n" }), "from {k}");
            assert_eq!(more, Some(17_995 + wide(k) + 18_000));
        }
        // A part that ends inside it (a part from unit k ends 5 + k units into the value): the start
        // of the value is redacted, and the next part starts where this one's units end.
        for k in 0..password.len() - 5 {
            let (text, more) = part(&held, wide(k), &echoes);
            assert!(!text.contains(&password[..5 + k]), "a part that ends {} units in shows them", 5 + k);
            assert!(text.ends_with("m[redacted]"), "to {}", 5 + k);
            assert_eq!(more, Some(wide(k) + 18_000));
        }
        // The code in a frame, across the cut: it is found as the whole token it is on the page,
        // and the same digits inside a longer number are no code.
        let framed = format!("{} 914207 {} 19142071 end", "f".repeat(7_969), "g".repeat(20_000));
        let held = [
            Held::of("https://main.example", "m".repeat(10_000)),
            Held::of("https://a.example", framed.clone()),
        ];
        let whole = format!("{}\n[frame https://a.example]\n{framed}", held[0].text);
        assert_eq!(whole.find("914207"), Some(17_997));
        let first = read_with(&held, None, &echoes);
        assert_eq!(first["text"].as_str().unwrap(), format!("{}[redacted]", &whole[..17_997]));
        for k in 1..6 {
            let (text, _) = part(&held, 17_997 + k, &echoes);
            assert!(text.starts_with(" ggg"), "a part from {k} units into the code");
        }
        let (all, starts) = read_through(&held, &echoes);
        assert_eq!(all, whole.replacen(" 914207 ", " [redacted] ", 1));
        assert_eq!(starts, [18_000, 36_000]);
    }

    /// A part never ends or starts on half a character, with or without an echo held, and what a
    /// first read leaves out is its last character, never a piece of the frame line after it: that
    /// sent the next read to the second half of the character.
    #[test]
    fn a_character_the_cut_would_split_starts_the_next_part() {
        let (a, b) = ("a".repeat(17_999), "b".repeat(17_997));
        let main = format!("{a}\u{1F600}{b}\u{1F600} after");
        let held = [
            Held::of("https://main.example", main.clone()),
            Held::of("https://a.example", "a framed paragraph".to_owned()),
        ];
        let rest = "\u{1F600} after\n[frame https://a.example]\na framed paragraph";
        for echoes in [Vec::new(), echo_of("not on the page", None)] {
            let first = read_with(&held, None, &echoes);
            assert_eq!(first["text"].as_str().unwrap(), a);
            assert_eq!(first["more"], json!({"textFrom": 17_999}));
            // A read-on that would end in the middle of the second one stops before it.
            assert_eq!(part(&held, 17_999, &echoes), (format!("\u{1F600}{b}"), Some(35_998)));
            assert_eq!(part(&held, 35_998, &echoes), (rest.to_owned(), None));
            // From the middle of a character, the part starts after it.
            assert_eq!(part(&held, 18_000, &echoes), (format!("{b}\u{1F600}"), Some(36_000)));
            assert_eq!(part(&held, 35_999, &echoes), (rest[4..].to_owned(), None));
            assert_eq!(read_through(&held, &echoes).0, format!("{main}{}", &rest[10..]));
        }
    }

    fn ids(answer: &Map<String, Value>) -> Vec<String> {
        let name = |e: &Value| {
            format!(
                "{} {}",
                e.get("frame").and_then(Value::as_str).unwrap_or("main"),
                e["id"].as_str().unwrap()
            )
        };
        answer["elements"].as_array().unwrap().iter().map(name).collect()
    }

    #[test]
    fn reading_on_gives_every_element_and_all_the_text_once_across_frames() {
        let held = [
            Held::new("https://main.example", 2000, 100, 150),
            Held::new("https://a.example", 30, 120, 30),
            Held::new("https://b.example", 0, 0, 250),
            Held::new("https://c.example", 1500, 3, 0),
        ];
        // Every control, frame by frame, then every link.
        let run =
            |frame: &'static str, kind: char, n: usize| (0..n).map(move |i| format!("{frame} {kind}{i}"));
        let every: Vec<String> = run("main", 'c', 100)
            .chain(run("https://a.example", 'c', 120))
            .chain(run("https://c.example", 'c', 3))
            .chain(run("main", 'l', 150))
            .chain(run("https://a.example", 'l', 30))
            .chain(run("https://b.example", 'l', 250))
            .collect();
        let whole = format!(
            "{}\n[frame https://a.example]\n{}\n[frame https://c.example]\n{}",
            held[0].text, held[1].text, held[3].text
        );

        let first = read(&held, None);
        assert_eq!(first["more"], json!({"textFrom": 18_000, "elementsFrom": 180}));
        assert_eq!(first["elementsOmitted"], json!(every.len() - 180));
        let (mut seen, mut text) = (ids(&first), first["text"].as_str().unwrap().to_owned());
        let mut more = first["more"].clone();
        // The elements, a part at a time: a part holds no text, and counts what comes after it.
        while let Some(from) = more.get("elementsFrom").and_then(Value::as_u64) {
            let part = read(&held, Some(ReadOn { text: None, elements: Some(from) }));
            assert!(!part.contains_key("text") && !part.contains_key("title"), "{part:?}");
            seen.extend(ids(&part));
            assert_eq!(part["elementsLeft"], json!(every.len() - seen.len()));
            more = part.get("more").cloned().unwrap_or(Value::Null);
        }
        assert_eq!(seen, every);
        // The text, likewise; a frame's line can fall across two parts.
        let mut from = first["more"]["textFrom"].as_u64();
        let mut parts = 1;
        while let Some(at) = from {
            let part = read(&held, Some(ReadOn { text: Some(at), elements: None }));
            assert!(!part.contains_key("elements"), "{part:?}");
            text.push_str(part["text"].as_str().unwrap());
            from = part.get("more").and_then(|m| m["textFrom"].as_u64());
            parts += 1;
        }
        assert_eq!(text, whole);
        assert_eq!(parts, whole.len().div_ceil(18_000));
        // Both at once, and a part from the middle is the same as that stretch of the whole.
        let both = read(&held, Some(ReadOn { text: Some(40_000), elements: Some(215) }));
        assert_eq!(both["text"].as_str().unwrap(), &whole[40_000..58_000]);
        assert_eq!(ids(&both), every[215..395]);
        assert_eq!(both["more"], json!({"textFrom": 58_000, "elementsFrom": 395}));
    }

    #[test]
    fn a_page_within_the_limits_has_no_more_and_a_part_past_its_end_is_empty() {
        let held = [Held::new("https://main.example", 20, 5, 9), Held::new("https://a.example", 3, 2, 1)];
        let first = read(&held, None);
        assert!(!first.contains_key("more"), "{first:?}");
        assert_eq!(first["elements"].as_array().unwrap().len(), 17);
        let past = read(&held, Some(ReadOn { text: Some(5000), elements: Some(17) }));
        assert_eq!(past["text"], json!(""));
        assert_eq!(past["elements"], json!([]));
        assert!(!past.contains_key("more"), "{past:?}");
        // From the start, a read-on is the whole of a short page, controls first.
        let all = read(&held, Some(ReadOn { text: Some(0), elements: Some(0) }));
        assert_eq!(all["text"], first["text"]);
        assert_eq!(
            ids(&all)[..8],
            [
                "main c0",
                "main c1",
                "main c2",
                "main c3",
                "main c4",
                "https://a.example c0",
                "https://a.example c1",
                "main l0"
            ]
        );
        assert!(!all.contains_key("more"), "{all:?}");
    }

    #[test]
    fn a_page_that_miscounts_gets_no_endless_reading_on() {
        // It says it holds far more than it gives: the first answer offers more, and the part that
        // then comes back empty offers none.
        let lying = json!({
            "text": "all there is", "textLength": 9_000_000_000_000_000_000_u64, "elements": [],
            "omitted": 7, "controls": i64::MAX, "links": i64::MAX, "view": [1000, 1000],
        });
        let data = lying.as_object().unwrap();
        let first = combine(data, "https://main.example", &[], [0, 0], &[]);
        assert_eq!(first["more"], json!({"textFrom": 12, "elementsFrom": 0}));
        let on = ReadOn { text: Some(12), elements: Some(0) };
        let sizes = sizes_of(data, &[], &["https://main.example".to_owned()]);
        let parts = window(&sizes, on);
        assert_eq!(parts[0].args(true, 0), vec![json!(true), json!(12), json!([0, PAST]), json!(0)]);
        let empty = json!({"text": "", "elements": [], "view": [1000, 1000]});
        let part = read_on(on, &sizes, &["x".to_owned()], empty.as_object().unwrap(), &[], [0, 0, 0], &[]);
        assert!(!part.contains_key("more"), "{part:?}");
        assert_eq!(part["elementsLeft"], json!(2 * PAST));
    }
}
