//! The live view's moving picture (THREAT-MODEL SR-101). The viewed tab's screencast runs at view size
//! (the extension's `liveCast`), its pictures reach the bridge's per-tab sink, and each view reads the
//! newest one as a stream of length-prefixed pictures (`viewer_stream`). The polled `frame` stays for a
//! view that cannot stream: an isolated page, or an extension from before `liveCast`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use phantab_cdp::BoundingBox;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::Engine;
use super::ops::{VIEWER_ACTIONS_PER_SECOND, spend, viewer_frame, zoom_clip};
use super::record::Rec;
use super::relay::fire;
use crate::bridge::{Bridge, CastFrame, CastSink, Profile, TabId};
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{lock, truthy};

/// The screencast's JPEG quality: in the plan's trial, 60 kept text readable at 4 to 9 kB a picture.
const QUALITY: u8 = 60;
/// The longest side of a picture, in pixels. Chrome sends CSS pixels, so a phone-sized page comes whole.
const MAX_SIDE: u32 = 1280;
/// About 30 pictures a second: acks go out this far apart, and Chrome sends a picture only for an ack.
pub(crate) const MIN_GAP: Duration = Duration::from_millis(33);
/// A tile's acks go this far apart, about 20 pictures a second: smooth to look at, and still less than a
/// full-rate cast for a small tile. A slow connection gets the newest picture, never a queue of old ones.
const TILE_GAP: Duration = Duration::from_millis(50);
/// During a check, after this long with no new picture, one sharp still of the check: the screencast's
/// pictures are CSS pixels, soft on a phone's screen once zoomed.
const STILL_AFTER: Duration = Duration::from_millis(150);
/// After this long with no picture, the cast is asked for again: a re-attach, or a new extension worker,
/// ends a screencast without a word, and Chrome sometimes sends no picture of a page's last change.
pub(super) const REARM_AFTER: Duration = Duration::from_secs(2);
/// How long a view waits for the extension, then for the page, when it asks again: it sends nothing
/// meanwhile, and a preview's reader gives up after 6.5 s without a word.
const ASK_WAIT: Duration = Duration::from_secs(1);
/// How often the window's size, and a check's box for the zoom, are read again.
const BOX_EVERY: Duration = Duration::from_millis(500);
/// After a sharp still, the cast's pictures that came during its capture or this soon after it are
/// passed over: the capture's own repaint would replace the still and ask for another. By every view of the
/// tab: the repaint reaches them all, and two that each settled alone could set each other off without end.
const STILL_SETTLE: Duration = Duration::from_millis(300);
/// The longest a capture under way holds the cast's pictures back; its end sets [`STILL_SETTLE`].
const CAPTURE_HOLD: Duration = Duration::from_secs(2);
/// A reader that makes no room for a picture this long is dropped: it holds the tab's cast and its place.
const STALLED: Duration = Duration::from_secs(10);
/// A hand-off's stream says it is alive this often on a page that holds still, so its reader can tell a
/// still page from a dead connection.
const BEAT: Duration = Duration::from_secs(2);
/// Live views of one tab at once. Each is a stream and a loop; one more ends the oldest. The newest is the
/// one a person looks at: a phone that reloads or loses its network can leave its old ones open unread.
pub(crate) const VIEWS_PER_TAB: usize = 4;
/// What the viewer hears when it cannot stream; it polls `frame` instead.
pub(crate) const NO_STREAM: &str = "This view cannot stream; poll frame instead.";
/// A cast that did not start this time (the extension reconnecting, a call timed out): the viewer polls
/// and asks again a while later, where [`NO_STREAM`] keeps it polling.
pub(crate) const NOT_STARTED: &str = "The live view did not start; poll frame and stream again later.";
/// A stream's picture or header past this is not sent (a bug, never a page's picture: 4096 px at most).
const CHUNK_LIMIT: usize = 16 * 1024 * 1024;

/// One tab's live cast, shared by every view of it. Dropping the last view's ends it.
pub(crate) struct Cast {
    bridge: Arc<Bridge>,
    profile: Profile,
    tab: TabId,
    id: u64,
    frames: CastSink,
    acks: AbortHandle,
    /// The views that stream it, oldest first, and what ends each.
    views: Mutex<Vec<(u64, Arc<Notify>)>>,
    purpose: Purpose,
    /// When the screencast was last asked for, by any view.
    armed: Mutex<Instant>,
    /// Pictures that arrived before this are passed over by every view ([`STILL_SETTLE`]).
    settled: Mutex<Instant>,
}

#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Tile(u64),
    Expanded(u64),
    Handoff,
}

impl std::fmt::Debug for Cast {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cast").field("tab", &self.tab).finish_non_exhaustive()
    }
}

impl Drop for Cast {
    fn drop(&mut self) {
        self.acks.abort();
        // An expanded view can replace a thumbnail before its reader disconnects.
        if !self.bridge.end_cast(&self.profile, self.tab, self.id) {
            return;
        }
        let (bridge, profile, tab) = (Arc::clone(&self.bridge), self.profile.clone(), self.tab);
        fire(async move {
            let _ = bridge.op_in(&profile, "liveCastStop", json!({ "tabId": tab })).await;
        });
    }
}

/// A view's place in its cast, kept while the view streams.
pub(super) struct View {
    cast: Arc<Cast>,
    id: u64,
    over: Arc<Notify>,
}

impl View {
    pub(super) fn frames(&self) -> CastSink {
        self.cast.frames.clone()
    }

    /// A place for the newest view, the oldest's when the tab has [`VIEWS_PER_TAB`].
    fn take(cast: Arc<Cast>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let (id, over) = (NEXT.fetch_add(1, Ordering::Relaxed), Arc::new(Notify::new()));
        let mut views = lock(&cast.views);
        while views.len() >= VIEWS_PER_TAB {
            views.remove(0).1.notify_one();
        }
        views.push((id, Arc::clone(&over)));
        drop(views);
        Self { cast, id, over }
    }

    /// Once a newer view has taken this one's place.
    pub(super) async fn over(&self) {
        self.over.notified().await;
    }
}

impl Drop for View {
    fn drop(&mut self) {
        lock(&self.cast.views).retain(|(id, _)| *id != self.id);
    }
}

/// Acks each picture the view side has, so that pictures come [`MIN_GAP`] apart ([`TILE_GAP`] for a
/// tile). Chrome keeps up to two pictures in flight and sends one more for each ack, so the rate is the
/// acks' rate: each ack goes out a gap after the one before, or when its picture arrives if that is
/// later ([`ack_due`]).
async fn ack_pictures(bridge: Arc<Bridge>, profile: Profile, tab: TabId, mut frames: CastSink, tile: bool) {
    let gap = if tile { TILE_GAP } else { MIN_GAP };
    let mut acked: Option<Instant> = None;
    while frames.changed().await.is_ok() {
        let Some((ack, at)) = frames.borrow_and_update().as_ref().map(|f| (f.ack, Instant::from_std(f.at)))
        else {
            continue;
        };
        tokio::time::sleep_until(ack_due(acked, gap, at)).await;
        acked = Some(Instant::now());
        let _ = bridge.op_in(&profile, "liveCastAck", json!({ "tabId": tab, "frame": ack })).await;
    }
}

/// When to ack a picture that arrived `at`: a gap after the last ack, never before the picture is here.
/// The acks were once timed from the picture's arrival, less a lag measured only when a picture came
/// after its ack. A still page left that lag near the whole gap, and once the page moved, a picture was
/// always waiting at the ack, so it was never measured again: acks came too close, and a Mac painting
/// at 60 a second got 36 to 38 pictures a second (`the_phone_view_streams_live_frames`, 2026-12-19).
fn ack_due(acked: Option<Instant>, gap: Duration, at: Instant) -> Instant {
    acked.map_or(at, |t| at.max(t + gap))
}

/// The stream's wire form of one picture: a 4-byte big-endian length and the JSON header, then a 4-byte
/// big-endian length and the JPEG.
pub(crate) fn chunk(header: &Value, jpeg: &[u8]) -> Option<Bytes> {
    let head = serde_json::to_vec(header).ok()?;
    if head.len() > CHUNK_LIMIT || jpeg.len() > CHUNK_LIMIT {
        return None;
    }
    let mut out = BytesMut::with_capacity(8 + head.len() + jpeg.len());
    out.put_u32(u32::try_from(head.len()).ok()?);
    out.put_slice(&head);
    out.put_u32(u32::try_from(jpeg.len()).ok()?);
    out.put_slice(jpeg);
    Some(out.freeze())
}

fn region(b: BoundingBox) -> Value {
    json!({ "x": b.x, "y": b.y, "width": b.width, "height": b.height })
}

/// A cast picture's header. `image` is the part of the viewport the picture shows (all of it), `clip` the
/// part to show and where a tap lands (the check's, zoomed, during one), both in CSS pixels as input is.
/// `view` is the window's CSS size as the page last gave it ([`phantab_cdp::Page::window_size`]): the
/// picture's own size is in device independent pixels, which differ under Chrome's page zoom.
fn cast_header(f: &CastFrame, view: Option<(f64, f64)>, zoom: Option<BoundingBox>) -> Value {
    let (width, height) = view.unwrap_or((f.width, f.height));
    let whole = BoundingBox { x: 0.0, y: 0.0, width, height };
    let (clip, scale) = zoom.map_or((whole, 1.0), |b| zoom_clip(b, width, height));
    let mut clip_v = region(clip);
    clip_v["scale"] = json!(scale);
    json!({ "kind": "cast", "image": region(whole), "clip": clip_v, "zoomed": zoom.is_some() })
}

/// Whether a cast picture shows the whole window. A capture of a clip (a check's sharp still, a polled
/// frame's zoom) makes Chrome's screencast send a picture of that clip alone, which a view would
/// stretch over the whole window: the shape tells it apart, page zoom keeping the window's.
fn shows_window(f: &CastFrame, window: Option<(f64, f64)>) -> bool {
    let Some((w, h)) = window else { return true };
    if f.width <= 0.0 || f.height <= 0.0 {
        return false;
    }
    ((f.width / f.height) / (w / h) - 1.0).abs() < 0.03
}

/// What a view's reader was last sent.
#[derive(Default)]
struct Seen {
    /// The cast picture of it, and the page's address then.
    picture: Option<(Bytes, String)>,
    /// Whether the reader surely sees `picture`. A still that it asked for may show something else, if the
    /// page changed for a moment while it was captured.
    sure: bool,
    /// The still, whole as sent, when it was one.
    still: Option<Bytes>,
}

impl Seen {
    /// A cast picture went out.
    fn sent(&mut self, f: &CastFrame, url: String) {
        *self = Self { picture: Some((f.jpeg.clone(), url)), sure: true, still: None };
    }

    /// A still was captured, for the cast picture `answer` if one asked for it. Whether to send it: not
    /// when the reader has it already, and `answer` then surely shows the same.
    fn captured(&mut self, still: &Bytes, answer: Option<(Arc<CastFrame>, String)>) -> bool {
        let sure = self.still.as_ref() == Some(still);
        let picture = answer.map(|(f, url)| (f.jpeg.clone(), url));
        *self = Self { picture, sure, still: Some(still.clone()) };
        !sure
    }

    /// Whether this is the picture of what was last sent. At another address it is news: the view shows
    /// the address too.
    fn is(&self, f: &CastFrame, url: &str) -> bool {
        self.picture.as_ref().is_some_and(|(j, u)| *j == f.jpeg && u == url)
    }
}

/// A packet with no picture: the stream is alive and the page as it was.
fn alive() -> Bytes {
    chunk(&json!({ "kind": "alive" }), &[]).unwrap_or_default()
}

/// Sends [`alive`] unless a picture is still on its way, which says the same.
fn beat(tx: &mpsc::Sender<Bytes>, sent: &mut Instant) {
    let _ = tx.try_send(alive());
    *sent = Instant::now();
}

/// The cast's latest picture, if it is of the window as it is and not from around a still's capture.
fn newest(frames: &mut CastSink, view: &View, size: Option<(f64, f64)>) -> Option<Arc<CastFrame>> {
    let f = frames.borrow_and_update().clone()?;
    (shows_window(&f, size) && Instant::from_std(f.at) >= *lock(&view.cast.settled)).then_some(f)
}

/// Waits for `f`, a read of a page that may be too busy to answer, and keeps the reader meanwhile.
async fn beating<T>(
    tx: &mpsc::Sender<Bytes>,
    sent: &mut Instant,
    mut f: impl Future<Output = T> + Unpin,
) -> T {
    loop {
        tokio::select! {
            done = &mut f => return done,
            () = tokio::time::sleep(BEAT) => beat(tx, sent),
        }
    }
}

/// What a view is told of the hand-off's check.
#[allow(clippy::struct_excessive_bools, reason = "what one picture tells the view, one field each")]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) struct ViewCheck {
    /// A check is live.
    pub checking: bool,
    /// It is a passkey's.
    pub passkey: bool,
    /// The site rejected it and Phantab is setting it up again (SR-102).
    pub resetting: bool,
    /// The site rejected it once too often: the view is about to end.
    pub rejected: bool,
}

/// What the stream knows of the hand-off's check.
pub(super) fn check_state(r: &Rec) -> ViewCheck {
    let s = r.lock();
    let live = s.verification.as_ref().filter(|v| v.current().live());
    ViewCheck {
        checking: live.is_some(),
        passkey: live.is_some_and(|v| v.kind == super::record::CheckKind::Passkey),
        resetting: live.is_some_and(|v| v.current() == super::record::CheckState::Resetting),
        rejected: live.is_some_and(|v| v.rejected),
    }
}

impl Engine {
    /// The tab's live cast, started if no view has one.
    async fn cast_for(&self, profile: &Profile, tab: TabId, purpose: Purpose) -> EngineResult<Arc<Cast>> {
        let key = (profile.clone(), tab);
        let cast = {
            let mut casts = lock(&self.casts);
            casts.retain(|_, c| c.strong_count() > 0);
            // Share only the same work generation. Replacing a cast on each
            // device subscription makes two dashboards disconnect each other.
            if let Some(c) = casts.get(&key).and_then(Weak::upgrade) {
                let can_downsize = matches!((c.purpose, purpose),
                    (Purpose::Expanded(a), Purpose::Tile(b)) if a == b);
                if c.purpose == purpose || can_downsize {
                    return Ok(c);
                }
                if c.purpose == Purpose::Handoff {
                    return Err(EngineError(NOT_STARTED.into()));
                }
            }
            let bridge = Arc::clone(self.bridge());
            let (id, frames) = bridge.start_cast(profile, tab);
            let acks = tokio::spawn(ack_pictures(
                Arc::clone(&bridge),
                profile.clone(),
                tab,
                frames.clone(),
                matches!(purpose, Purpose::Tile(_)),
            ));
            let cast = Arc::new(Cast {
                bridge,
                profile: profile.clone(),
                tab,
                id,
                frames,
                acks: acks.abort_handle(),
                views: Mutex::default(),
                purpose,
                armed: Mutex::new(Instant::now()),
                settled: Mutex::new(Instant::now()),
            });
            casts.insert(key, Arc::downgrade(&cast));
            cast
        };
        self.arm(&cast).await.map_err(|_| EngineError(NOT_STARTED.to_owned()))?;
        Ok(cast)
    }

    /// Asks the extension for the tab's screencast at view size. Again, it restarts it, and a page that
    /// holds still sends its picture once more.
    async fn arm(&self, cast: &Cast) -> Result<Value, crate::bridge::BridgeError> {
        *lock(&cast.armed) = Instant::now();
        let side = if matches!(cast.purpose, Purpose::Tile(_)) { 384 } else { MAX_SIDE };
        let args = json!({ "tabId": cast.tab, "quality": QUALITY, "maxWidth": side, "maxHeight": side });
        self.bridge().op_in(&cast.profile, "liveCast", args).await
    }

    pub(super) async fn preview_cast(
        &self,
        profile: &Profile,
        tab: TabId,
        tile: bool,
        generation: u64,
    ) -> EngineResult<View> {
        let purpose = if tile { Purpose::Tile(generation) } else { Purpose::Expanded(generation) };
        Ok(View::take(self.cast_for(profile, tab, purpose).await?))
    }

    /// Asks again for the cast of `view`, whose pictures stopped ([`REARM_AFTER`]), and has its page `r`
    /// draw, if it `may` still be watched then: asked alone, Chrome can send the picture from before the
    /// last change every time ([`phantab_cdp::Page::draw_again`]).
    pub(super) async fn ask_again(&self, r: &Rec, view: &View, may: impl Fn() -> bool) {
        let _ = tokio::time::timeout(ASK_WAIT, self.arm(&view.cast)).await;
        if may() {
            let page = r.page();
            let _ = tokio::time::timeout(ASK_WAIT, page.draw_again()).await;
        }
    }

    /// Whether `token` still views the page `id` on its listener, the hand-off still live.
    fn view_live(&self, token: &str, remote: bool, id: &str) -> bool {
        self.viewer_page(token, remote).as_deref() == Some(id)
            && self.find(id).is_some_and(|r| r.lock().paused)
    }

    /// `stream` (SR-101): the hand-off's page as it changes, until the view's link dies or the reader goes.
    /// Each item is one [`chunk`]. Only a relay page streams; anything else answers [`NO_STREAM`].
    pub(crate) async fn viewer_stream(
        &self,
        token: &str,
        args: &Value,
        remote: bool,
    ) -> EngineResult<mpsc::Receiver<Bytes>> {
        let ended = || EngineError("This handoff has ended.".to_owned());
        let id = self.viewer_page(token, remote).ok_or_else(ended)?;
        let r = self.find(&id).filter(|r| r.lock().paused).ok_or_else(ended)?;
        let tab = {
            let mut s = r.lock();
            // Each start asks the extension for a screencast: counted as an action (SR-8).
            spend(&mut s.viewer_actions, VIEWER_ACTIONS_PER_SECOND, "viewer actions")?;
            s.tab_id.filter(|_| s.isolated.is_none())
        };
        let tab = tab.ok_or_else(|| EngineError(NO_STREAM.to_owned()))?;
        let me = self.me.upgrade().ok_or_else(ended)?;
        let view = View::take(self.cast_for(&r.profile, tab, Purpose::Handoff).await?);
        let (tx, rx) = mpsc::channel(1);
        let whole = args.get("whole").is_some_and(truthy);
        let touch = args.get("fields").is_some_and(truthy);
        let token = token.to_owned();
        tokio::spawn(async move {
            // Beside the pictures, which never wait for it.
            let (found, fields) = watch::channel(None);
            tokio::select! {
                () = view.over() => {}
                () = super::fields::follow(&r, found), if touch => {}
                () = me.stream_pictures(&r, &view, &token, remote, whole, fields, &tx) => {}
            }
        });
        Ok(rx)
    }

    /// The stream's loop: a still at once, then each new picture, the window's size and the check's box read
    /// again every [`BOX_EVERY`], and a sharp still once a check's picture holds still for [`STILL_AFTER`].
    /// The link is checked again before each picture goes, however long the reader took to make room.
    /// `fields` is where the page's text fields are (`super::fields`): each change goes out by itself when
    /// the reader has room, else with the next picture.
    #[allow(clippy::too_many_arguments, reason = "the view's link and what it shows, one each")]
    #[allow(clippy::too_many_lines, reason = "one loop, whose order is what it is about")]
    async fn stream_pictures(
        &self,
        r: &Arc<Rec>,
        view: &View,
        token: &str,
        remote: bool,
        whole: bool,
        mut fields: watch::Receiver<Option<Value>>,
        tx: &mpsc::Sender<Bytes>,
    ) {
        let mut found: Option<Value> = None;
        let mut frames = view.frames();
        let mut zoom: Option<BoundingBox> = None;
        let mut size: Option<(f64, f64)> = None;
        let mut box_read: Option<Instant> = None;
        let (mut last_picture, mut sent) = (Instant::now(), Instant::now());
        let (mut want_still, mut still_sent) = (true, false);
        // The check state the last picture told: a change sends a picture though the page paints none.
        let mut told = None;
        let mut seen = Seen::default();
        // Not a sleep, which would start over with each picture: a page can draw the same one all the time.
        let mut look = tokio::time::interval(STILL_AFTER);
        // The picture that made the next still due, and the page's address then.
        let mut answer: Option<(Arc<CastFrame>, String)> = None;
        loop {
            if !self.view_live(token, remote, &r.id) {
                return;
            }
            if let Some(f) = &found
                && let Some(c) = chunk(&json!({ "kind": "fields", "fields": f }), &[])
                && tx.try_send(c).is_ok()
            {
                found = None;
                sent = Instant::now();
            }
            let check = check_state(r);
            let ViewCheck { checking, passkey, .. } = check;
            if told.is_some_and(|t| t != check) {
                want_still = true;
            }
            let zoomable = checking && !passkey && !whole;
            if !zoomable {
                zoom = None;
            }
            if box_read.is_none_or(|t| t.elapsed() >= BOX_EVERY) {
                let (window, check_box) =
                    beating(tx, &mut sent, Box::pin(self.read_window(r, zoomable))).await;
                size = window.or(size);
                zoom = check_box;
                box_read = Some(Instant::now());
            }
            if want_still {
                want_still = false;
                still_sent = true;
                let answer = answer.take();
                // The still is taken once the reader has room, and nothing but a beat goes out meanwhile.
                if self.room(tx, token, remote, &r.id).await.is_none() {
                    return;
                }
                let still = Box::pin(self.capture_still(r, view, check, whole));
                let still = beating(tx, &mut sent, still).await;
                let Some(permit) = self.room(tx, token, remote, &r.id).await else { return };
                let c = if let Some(c) = still.and_then(|f| self.still_chunk(r, token, remote, check, f)) {
                    seen.captured(&c, answer).then_some(c)
                } else {
                    // With no still to be had, the picture that asked for one is better than none, unless
                    // the page has left the address it was taken on. The next one asks for a still again.
                    seen = Seen::default();
                    let f = answer.filter(|(_, url)| *url == r.page().url());
                    f.and_then(|(f, _)| self.cast_chunk(r, token, remote, check, &f, size, zoom, &mut found))
                };
                if let Some(c) = c {
                    permit.send(c);
                    sent = Instant::now();
                }
                told = Some(check);
                continue;
            }
            tokio::select! {
                changed = frames.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let Some(f) = newest(&mut frames, view, size) else { continue };
                    let url = r.page().url();
                    let asked = *lock(&view.cast.armed) > last_picture;
                    let has = seen.is(&f, &url);
                    // Drawn again, a page that holds still can send the same picture a second time.
                    if has && !asked {
                        continue;
                    }
                    last_picture = Instant::now();
                    // The cast was asked for again and the page holds still. Sent, its picture would replace
                    // a sharp still with a soft one: a fresh still shows any change the last one missed, and
                    // goes out only then.
                    if asked {
                        want_still = !(has && seen.sure);
                        answer = want_still.then_some((f, url));
                        continue;
                    }
                    still_sent = false;
                    let Some(permit) = self.room(tx, token, remote, &r.id).await else { return };
                    // The newest by the time the reader had room.
                    let f = newest(&mut frames, view, size).unwrap_or(f);
                    if let Some(c) = self.cast_chunk(r, token, remote, check, &f, size, zoom, &mut found) {
                        permit.send(c);
                        sent = Instant::now();
                    }
                    seen.sent(&f, r.page().url());
                    // However long the reader took: the page still moves, and gets no still yet.
                    look.reset();
                    told = Some(check);
                }
                _ = look.tick() => {
                    if sent.elapsed() >= BEAT {
                        beat(tx, &mut sent);
                    }
                    if zoom.is_some() && !still_sent && last_picture.elapsed() >= STILL_AFTER {
                        want_still = true;
                    }
                    if last_picture.elapsed() >= REARM_AFTER && lock(&view.cast.armed).elapsed() >= REARM_AFTER {
                        self.ask_again(r, view, || self.view_live(token, remote, &r.id)).await;
                    }
                }
                // Closed, it has none to tell: a view that asked for no fields.
                Ok(()) = fields.changed() => found.clone_from(&fields.borrow_and_update()),
                () = tx.closed() => return,
            }
        }
    }

    /// A sharp still of the page, as the polled frame gives it. The cast's pictures that a view has not
    /// read when its capture starts, and those until it has settled, are passed over by that view.
    async fn capture_still(&self, r: &Rec, view: &View, check: ViewCheck, whole: bool) -> Option<Value> {
        let args = json!({ "whole": whole });
        let page = r.page();
        let capture = async {
            *lock(&view.cast.settled) = Instant::now() + CAPTURE_HOLD;
            let frame = viewer_frame(&page, check.checking, check.passkey, &args).await;
            *lock(&view.cast.settled) = Instant::now() + STILL_SETTLE;
            frame
        };
        self.setup.serializer.view(&r.id, capture).await.ok()
    }

    /// The window's CSS size, and the check's box when the view may zoom to it. The page reads take the
    /// page's turn, as the polled frame's do.
    async fn read_window(&self, r: &Rec, zoomable: bool) -> (Option<(f64, f64)>, Option<BoundingBox>) {
        let page = r.page();
        let read = async {
            let window = page.window_size().await.ok().filter(|(w, h)| *w > 0.0 && *h > 0.0);
            let check = if zoomable { super::verify::challenge_box(&page).await } else { None };
            (window, check)
        };
        self.setup.serializer.view(&r.id, read).await
    }

    /// Room for one picture once the reader makes it, the link still live then. None when the link dies
    /// while the reader makes none (checked every [`STILL_AFTER`]), or after [`STALLED`]: a reader that
    /// stops reading must neither hold the tab's cast nor get a picture from after its link died.
    async fn room<'a>(
        &self,
        tx: &'a mpsc::Sender<Bytes>,
        token: &str,
        remote: bool,
        id: &str,
    ) -> Option<mpsc::Permit<'a, Bytes>> {
        let since = Instant::now();
        loop {
            tokio::select! {
                permit = tx.reserve() => return permit.ok().filter(|_| self.view_live(token, remote, id)),
                () = tokio::time::sleep(STILL_AFTER) => {
                    if !self.view_live(token, remote, id) || since.elapsed() >= STALLED {
                        return None;
                    }
                }
            }
        }
    }

    /// A cast picture as a stream picture.
    #[allow(clippy::too_many_arguments, reason = "the view's link and what it shows, one each")]
    fn cast_chunk(
        &self,
        r: &Rec,
        token: &str,
        remote: bool,
        check: ViewCheck,
        f: &CastFrame,
        size: Option<(f64, f64)>,
        zoom: Option<BoundingBox>,
        fields: &mut Option<Value>,
    ) -> Option<Bytes> {
        let mut header = cast_header(f, size, zoom);
        if let Some(fields) = fields.take() {
            header["fields"] = fields;
        }
        self.tell_view(r, token, remote, check, None, &mut header);
        chunk(&header, &f.jpeg)
    }

    /// A polled frame's answer as a stream picture: the image out of the JSON, `image` the part of the
    /// viewport it shows (its clip).
    fn still_chunk(
        &self,
        r: &Rec,
        token: &str,
        remote: bool,
        check: ViewCheck,
        mut frame: Value,
    ) -> Option<Bytes> {
        let jpeg = frame
            .get("image")
            .and_then(Value::as_str)
            .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())?;
        let clip = frame.get("clip")?.clone();
        let mut header = json!({
            "kind": "still",
            "image": { "x": clip["x"], "y": clip["y"], "width": clip["width"], "height": clip["height"] },
            "clip": clip,
            "zoomed": frame["zoomed"],
        });
        if let Some(m) = frame.as_object_mut() {
            m.remove("image");
        }
        self.tell_view(r, token, remote, check, Some(&frame["url"]), &mut header);
        chunk(&header, &jpeg)
    }

    /// What every picture's header says besides the picture: the page's address, the check, and the
    /// agent's note while it is on the note's site. `captured` is the address a still was taken on, as
    /// the polled frame gives it: the still keeps that label, and the note only while the page is still
    /// there, as the polled frame does (SR-8). A cast picture is labelled with the page as it is now.
    fn tell_view(
        &self,
        r: &Rec,
        token: &str,
        remote: bool,
        check: ViewCheck,
        captured: Option<&Value>,
        header: &mut Value,
    ) {
        let url = r.page().url();
        let now = json!(super::report_url(&url));
        let same = captured.is_none_or(|c| *c == now);
        header["url"] = captured.cloned().unwrap_or(now);
        check_fields(header, check);
        if let Some(note) = self.view_note(r, token, remote, &url, same) {
            header["handoffNote"] = json!(note);
        }
    }
}

/// A picture's or frame's check fields: `checking` and `passkey`, and `resetting` and `rejected` only
/// when set.
pub(super) fn check_fields(out: &mut Value, check: ViewCheck) {
    out["checking"] = json!(check.checking);
    out["passkey"] = json!(check.passkey);
    if check.resetting {
        out["resetting"] = json!(true);
    }
    if check.rejected {
        out["rejected"] = json!(true);
    }
}

/// The views' casts by tab: a second view of a tab shares the first one's.
pub(crate) type Casts = Mutex<HashMap<(Profile, TabId), Weak<Cast>>>;

#[cfg(test)]
mod tests {
    use super::*;

    /// A page that showed something else for a moment while its still was captured is sent as it is, and a
    /// page that holds still gets one still.
    #[test]
    fn a_still_is_sent_once_and_one_taken_at_the_wrong_moment_is_replaced() {
        const ONE: &str = "https://one.example/";
        let at = std::time::Instant::now();
        let a =
            Arc::new(CastFrame { jpeg: Bytes::from_static(b"a"), ack: 1, width: 800.0, height: 600.0, at });
        let b = CastFrame { jpeg: Bytes::from_static(b"b"), ack: 1, width: 800.0, height: 600.0, at };
        let (still_a, still_b) = (Bytes::from_static(b"still a"), Bytes::from_static(b"still b"));
        let asked_by_a = || Some((Arc::clone(&a), ONE.to_owned()));
        let mut seen = Seen::default();
        assert!(seen.captured(&still_b, asked_by_a()), "the page showed b for a moment");
        assert!(seen.is(&a, ONE) && !seen.sure, "a asks for a still once more");
        assert!(seen.captured(&still_a, asked_by_a()), "the page as it is");
        assert!(!seen.sure);
        assert!(!seen.captured(&still_a, asked_by_a()), "the reader has it");
        assert!(seen.is(&a, ONE) && seen.sure, "and now that is known");
        assert!(!seen.is(&b, ONE));
        assert!(!seen.is(&a, "https://two.example/"), "the view shows the address too");
        seen.sent(&b, ONE.to_owned());
        assert!(seen.is(&b, ONE) && seen.sure);
        assert!(
            seen.captured(&still_a, None),
            "a still replaces a soft picture, also one like the last still"
        );
    }

    /// Pictures a second over seconds 2 to 5 of a model Chrome that paints every `paint` once a still
    /// first second is over (a paint each 300 ms), holds up to `in_flight` pictures unacked (Chrome's own
    /// limit is two) and delivers each `delay` after its paint, acked as [`ack_pictures`] does: the newest
    /// picture, at [`ack_due`]. The pacer once ran fast after a still start (see [`ack_due`]).
    fn paced(paint: Duration, in_flight: u32, delay: Duration, gap: Duration) -> Vec<usize> {
        let tick = Duration::from_micros(100);
        let start = Instant::now();
        let (mut next_paint, mut unacked, mut arriving) = (Duration::ZERO, 0, Vec::new());
        let (mut fresh, mut acked, mut due): (Option<Duration>, Option<Instant>, Option<Instant>) =
            (None, None, None);
        let mut per_second = [0; 6];
        let mut t = Duration::ZERO;
        while t < Duration::from_secs(6) {
            if t >= next_paint {
                next_paint += if t < Duration::from_secs(1) { Duration::from_millis(300) } else { paint };
                if unacked < in_flight {
                    unacked += 1;
                    arriving.push(t + delay);
                }
            }
            for at in arriving.extract_if(.., |a| *a <= t) {
                per_second[usize::try_from(at.as_secs()).unwrap()] += 1;
                fresh = Some(at);
            }
            if due.is_some_and(|d| start + t >= d) {
                (due, acked, unacked) = (None, Some(start + t), unacked - 1);
            }
            if due.is_none()
                && let Some(at) = fresh.take()
            {
                due = Some(ack_due(acked, gap, start + at));
            }
            t += tick;
        }
        per_second[2..].to_vec()
    }

    #[test]
    fn pictures_come_about_30_a_second_however_soon_chrome_answers_an_ack() {
        let ms = Duration::from_millis;
        for (paint, in_flight, delay) in [
            (Duration::from_micros(16_667), 2, ms(1)),
            (Duration::from_micros(16_667), 2, ms(5)),
            (Duration::from_micros(16_667), 2, ms(20)),
            (Duration::from_micros(8_333), 2, ms(3)),
            (Duration::from_micros(16_667), 1, ms(2)),
            (Duration::from_micros(16_667), 1, ms(10)),
        ] {
            let seconds = paced(paint, in_flight, delay, MIN_GAP);
            assert!(
                seconds.iter().all(|n| (29..=31).contains(n)),
                "{seconds:?} a second at a paint every {paint:?}, {in_flight} in flight, {delay:?} late"
            );
        }
        // A page that paints fewer than 30 a second sends every one of them.
        let seconds = paced(ms(40), 2, ms(5), MIN_GAP);
        assert!(seconds.iter().all(|n| (24..=26).contains(n)), "{seconds:?}");
        // A tile's cast is held to about 20 a second.
        let seconds = paced(Duration::from_micros(16_667), 2, ms(5), TILE_GAP);
        assert!(seconds.iter().all(|n| (19..=21).contains(n)), "{seconds:?}");
    }

    #[test]
    fn a_chunk_is_two_length_prefixed_parts() {
        let c = chunk(&json!({ "kind": "cast" }), &[0xFF, 0xD8]).unwrap();
        let head = br#"{"kind":"cast"}"#;
        let mut want = Vec::new();
        want.extend_from_slice(&u32::try_from(head.len()).unwrap().to_be_bytes());
        want.extend_from_slice(head);
        want.extend_from_slice(&2u32.to_be_bytes());
        want.extend_from_slice(&[0xFF, 0xD8]);
        assert_eq!(&c[..], &want[..]);
    }

    #[test]
    fn a_cast_header_zooms_onto_the_check_and_keeps_the_whole_picture() {
        let f = CastFrame {
            jpeg: Bytes::new(),
            ack: 1,
            width: 390.0,
            height: 844.0,
            at: std::time::Instant::now(),
        };
        let plain = cast_header(&f, None, None);
        assert_eq!(plain["image"], json!({ "x": 0.0, "y": 0.0, "width": 390.0, "height": 844.0 }));
        assert_eq!(plain["clip"]["width"], json!(390.0));
        assert_eq!(plain["zoomed"], json!(false));
        let b = BoundingBox { x: 45.0, y: 300.0, width: 300.0, height: 65.0 };
        let zoomed = cast_header(&f, None, Some(b));
        let (clip, scale) = zoom_clip(b, 390.0, 844.0);
        assert_eq!(zoomed["clip"]["x"], json!(clip.x));
        assert_eq!(zoomed["clip"]["width"], json!(clip.width));
        assert_eq!(zoomed["clip"]["scale"], json!(scale));
        assert_eq!(zoomed["image"], plain["image"], "the picture is still the whole viewport");
        assert_eq!(zoomed["zoomed"], json!(true));
    }

    #[test]
    fn a_picture_of_a_clip_alone_does_not_show_the_window() {
        let at = std::time::Instant::now();
        let frame = |width, height| CastFrame { jpeg: Bytes::new(), ack: 1, width, height, at };
        let window = Some((784.0, 605.0));
        assert!(shows_window(&frame(784.0, 605.0), window));
        // Page zoom at 125 %: the picture is bigger, its shape the window's.
        assert!(shows_window(&frame(980.0, 756.0), window));
        // A check's sharp still captured: Chrome casts the clip alone (seen on Chrome 158).
        assert!(!shows_window(&frame(704.0, 234.0), window));
        assert!(!shows_window(&frame(0.0, 0.0), window));
        assert!(shows_window(&frame(704.0, 234.0), None), "before the window's size is read");
    }

    #[test]
    fn a_cast_header_is_in_the_pages_css_pixels_under_page_zoom() {
        // At 125 % page zoom the picture is 984 device independent pixels wide, the page 787.2 CSS pixels.
        let f = CastFrame {
            jpeg: Bytes::new(),
            ack: 1,
            width: 984.0,
            height: 700.0,
            at: std::time::Instant::now(),
        };
        let view = Some((787.2, 560.0));
        let plain = cast_header(&f, view, None);
        assert_eq!(plain["image"], json!({ "x": 0.0, "y": 0.0, "width": 787.2, "height": 560.0 }));
        assert_eq!(plain["clip"]["width"], json!(787.2));
        let b = BoundingBox { x: 700.0, y: 500.0, width: 80.0, height: 50.0 };
        let (clip, _) = zoom_clip(b, 787.2, 560.0);
        let zoomed = cast_header(&f, view, Some(b));
        assert_eq!(zoomed["clip"]["x"], json!(clip.x));
        assert_eq!(zoomed["clip"]["width"], json!(clip.width));
        assert!(
            clip.x + clip.width <= 787.2 && clip.y + clip.height <= 560.0,
            "kept inside the CSS viewport"
        );
    }
}
