//! A screenshot's `mask` (THREAT-MODEL SR-95): the elements CSS selectors match are painted over in
//! the picture's own pixels before it is saved or answered. Nothing on the page changes. The boxes are
//! measured in phantab's isolated world (SR-34), in the main frame and in each website frame the picture
//! shows; Chrome is asked for a PNG; the page is measured again, with what a watcher saw in between; and
//! only a page that held still is painted, decoded and encoded again here. Whatever cannot be placed on
//! the picture for certain refuses the call, and then nothing is saved or answered.
//!
//! It hides what the selectors match, nothing else: it finds no personal data, and a copy of the same
//! value that no selector matches is pictured. Only the matches' geometry and computed style are read,
//! never their text or values, and no answer or refusal repeats a selector: they name its index.

use std::io::Cursor;
use std::time::Duration;

use base64::Engine as _;
use futures_util::future::join_all;
use phantab_cdp::{Arg, BoundingBox, CdpError, FrameId, Page};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::read::{Abort, aborted};
use super::recover::Failed;
use crate::engine_api::{EngineError, EngineResult};

/// The most selectors one picture takes.
pub(crate) const MOST_SELECTORS: usize = 20;
/// The longest selector, in characters.
const LONGEST_SELECTOR: usize = 1000;
/// The largest picture painted, in pixels: 160 MB as RGBA. A 1872 × 11565 page (21.6 M pixels) took
/// 80 ms to decode and 545 ms to encode again (2026-12-12), next to Chrome's own 2.4 s to capture it.
const MOST_PIXELS: u64 = 40_000_000;
/// The longest side of a picture painted, in pixels.
const LONGEST_SIDE: u32 = 32_768;
/// The most frames a page may hold besides its own for a masked picture.
const MOST_FRAMES: usize = 50;
/// How long a frame in the picture has to answer; one that does not refuses the call.
const FRAME_TIMEOUT: Duration = Duration::from_secs(3);
/// How long the page itself has to answer each measurement.
const PAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pictures taken before a page that keeps changing is refused.
const TRIES: usize = 3;
/// How far a picture's size may be from the measured view's, in device pixels (Chrome rounds), and an
/// element's box past the view's edge, in CSS pixels.
const SIZE_SLACK: f64 = 2.0;
/// The wait before measuring a page again that changed while it was pictured.
const SETTLE: Duration = Duration::from_millis(250);
/// How many frames the page must draw after it was measured and before it is pictured ([`DRAWN`]).
const DRAWN_FRAMES: u64 = 2;
/// How long a page has to draw them before the picture is refused.
const DRAW_TIMEOUT: Duration = Duration::from_secs(2);

/// Measures the matches of `selectors` in this document and its open shadow roots: their boxes, padded,
/// in the view's CSS pixels, and how many each selector matched; the view's scale, scroll and size; and
/// whether a Web Animation runs that could move them. `phase` 'watch' also installs a watcher in this
/// world (a `MutationObserver` on the document and its open shadow roots; scroll, resize, load, font and
/// animation events; a sampler of the matches' boxes on each animation frame), which ends itself after
/// 30 s; 'check' reads what the watcher saw since, then ends it.
///
/// A match's box is the union of its border box, every descendant element's box and every text range
/// in it, the scroll overflow of each that shows its overflow (what a closed shadow root or a pseudo
/// element draws past it), padded by 2 px plus the largest shadow and outline any of them draws, as
/// large as the `zoom`, transforms and `scale` on it and above it draw them. What could draw a match
/// where none of that reaches refuses: a `filter` or `-webkit-box-reflect` on it, above it or in it; a
/// `::before` or `::after` that is positioned, floated or transformed; a shadow or outline drawn at a
/// scale no style shows (turned in 3D, in or on an `<svg>`, on a `::before` or `::after` with a zoom
/// of its own); a list marker outside its item that is not a plain bullet or number. The shadows of a
/// `::first-letter` and `::first-line` are counted too, those of the elements above a match included,
/// since they draw the match's text. A selector
/// that does not parse refuses by its index; the page's own words for it are never returned, nor is
/// any text or value. Everything goes through the prototypes: markup such as <img name=...> shadows a
/// document's own properties, even in the isolated world.
const MEASURE: &str = r"(selectors, phase) => {
  try {
  const KEY = '__phantabMask';
  const get = (proto, key) => Object.getOwnPropertyDescriptor(proto, key).get;
  const shadowOf = get(Element.prototype, 'shadowRoot'), hostOf = get(ShadowRoot.prototype, 'host');
  const parentOf = get(Node.prototype, 'parentNode'), slotOf = get(Element.prototype, 'assignedSlot');
  const kidsOf = get(Node.prototype, 'childNodes'), connected = get(Node.prototype, 'isConnected');
  const fontsOf = get(Document.prototype, 'fonts');
  const scrollWidthOf = get(Element.prototype, 'scrollWidth'), scrollHeightOf = get(Element.prototype, 'scrollHeight');
  const stateOf = get(Animation.prototype, 'playState'), effectOf = get(Animation.prototype, 'effect');
  const rectOf = Element.prototype.getBoundingClientRect, rectsOf = Element.prototype.getClientRects;
  const read = (s, k) => CSSStyleDeclaration.prototype.getPropertyValue.call(s, k);
  const none = (s, k) => ['', 'none'].includes(read(s, k));
  const px = (s, k) => parseFloat(read(s, k)) || 0;
  const all = (root, sel) => (root instanceof Document ? Document.prototype : DocumentFragment.prototype).querySelectorAll.call(root, sel);
  const MOST = 200000;
  const vv = visualViewport;
  const view = {dpr: devicePixelRatio, sx: scrollX, sy: scrollY, w: innerWidth, h: innerHeight, zoom: vv ? vv.scale : 1};
  let seen = 0;
  const roots = [document];
  for (let i = 0; i < roots.length; i++) {
    for (const el of all(roots[i], '*')) {
      if (++seen > MOST) return {refuse: 'large'};
      const root = shadowOf.call(el);
      if (root) roots.push(root);
    }
  }
  const counts = [], matches = [];
  let refuse = '';
  for (let i = 0; i < selectors.length; i++) {
    const found = new Set();
    for (const root of roots) {
      let hits;
      try { hits = all(root, selectors[i]); } catch { return {refuse: 'selector', index: i}; }
      for (const el of hits) found.add(el);
    }
    counts.push(found.size);
    for (const el of found) matches.push(el);
  }
  // How far a shadow or an outline reaches past a box: every px length in it, added (more than enough).
  const lengths = (v) => { let n = 0; for (const m of v.matchAll(/(-?[\d.]+(?:e[-+]?\d+)?)px/g)) n += Math.abs(Number(m[1])); return n; };
  const outlined = (s) => none(s, 'outline-style') ? 0 : px(s, 'outline-width') + Math.abs(px(s, 'outline-offset'));
  const reach = (s) => Math.max(lengths(read(s, 'box-shadow')), lengths(read(s, 'text-shadow'))) + outlined(s);
  // In an <svg> only text draws a text shadow and only the <svg> itself a box shadow: an icon in a
  // shadowed button inherits a text shadow it never draws.
  const reachOf = (n, s) => !(n instanceof SVGElement) ? reach(s) :
    Math.max(n instanceof SVGSVGElement ? lengths(read(s, 'box-shadow')) : 0,
      n instanceof SVGTextContentElement ? lengths(read(s, 'text-shadow')) : 0) + outlined(s);
  const copies = (s) => !none(s, 'filter') || !none(s, '-webkit-box-reflect');
  const up = (n) => n instanceof ShadowRoot ? hostOf.call(n) : ((n instanceof Element && slotOf.call(n)) || parentOf.call(n));
  // How much an element's own zoom, transform and scale draw it larger, never taken below 1 (more than
  // enough): a matrix's Frobenius norm bounds how far it stretches any length. Infinity when it is 3D.
  const factor = (v) => { const f = parseFloat(v); return v.trim().endsWith('%') ? f / 100 : f; };
  const own = (s) => {
    let k = Math.max(1, factor(read(s, 'zoom')) || 1);
    const t = read(s, 'transform');
    if (!['', 'none'].includes(t)) {
      const m = /^matrix\(([^)]*)\)$/.exec(t);
      if (!m) return Infinity;
      const [a, b, c, d] = m[1].split(',').map(Number);
      k *= Math.max(1, Math.hypot(a, b, c, d));
    }
    const sc = read(s, 'scale');
    if (!['', 'none'].includes(sc)) k *= Math.max(1, ...sc.trim().split(/\s+/).map((v) => Math.abs(factor(v))));
    if (read(s, 'rotate').trim().split(/\s+/).length > 1 || read(s, 'translate').trim().split(/\s+/).length > 2) return Infinity;
    return Number.isNaN(k) ? Infinity : k;
  };
  // How much `n` and everything above it draw what `n` draws larger. An <svg> draws what is in it at
  // the scale of its viewBox, which no style shows (HTML in a <foreignObject> included): not known.
  const grown = new Map();
  const magnified = (n) => {
    const path = [];
    let k = 1;
    for (let a = n; a; a = up(a)) {
      if (++seen > MOST) return Infinity;
      if (grown.has(a)) { k = grown.get(a); break; }
      path.push(a);
    }
    for (let i = path.length - 1; i >= 0; i--) {
      if (path[i] instanceof SVGElement) k = Infinity;
      else if (path[i] instanceof Element) k *= own(getComputedStyle(path[i]));
      grown.set(path[i], k);
    }
    return k;
  };
  // A shadow or outline's reach as drawn, or 'scaled' when how large it is drawn is not known.
  const drawn = (r, n) => {
    if (!(r > 0)) return 0;
    const k = magnified(n);
    if (!Number.isFinite(k)) { refuse = refuse || (seen > MOST ? 'large' : 'scaled'); return 0; }
    return r * k;
  };
  // A list marker drawn outside its item's box, whose text is not a plain bullet or number.
  const PLAIN = new Set(['none', 'disc', 'circle', 'square', 'decimal', 'decimal-leading-zero', 'lower-roman',
    'upper-roman', 'lower-alpha', 'upper-alpha', 'lower-latin', 'upper-latin', 'lower-greek', 'disclosure-open',
    'disclosure-closed']);
  const marked = (s, ms) => read(s, 'display').includes('list-item') && read(s, 'list-style-position') !== 'inside' &&
    (!['', 'none', 'normal'].includes(read(ms, 'content')) || !PLAIN.has(read(s, 'list-style-type')) || !none(s, 'list-style-image'));
  const near = new Set();
  const boxes = [];
  for (const el of matches) {
    // An ancestor's first letter and first line draw the text in them, the match's included: their
    // shadows reach from that text.
    let above = 0;
    for (let a = up(el); a; a = up(a)) {
      if (++seen > MOST) return {refuse: 'large'};
      if (!(a instanceof Element)) continue;
      near.add(a);
      if (copies(getComputedStyle(a))) refuse = refuse || 'filter';
      for (const p of ['::first-letter', '::first-line']) above = Math.max(above, reachOf(a, getComputedStyle(a, p)));
    }
    let l = Infinity, t = Infinity, r = -Infinity, b = -Infinity, pad = 0;
    const add = (x0, y0, x1, y1) => {
      if (!(x1 > x0 && y1 > y0)) return;
      l = Math.min(l, x0); t = Math.min(t, y0); r = Math.max(r, x1); b = Math.max(b, y1);
    };
    const visited = new Set(), stack = [el];
    while (stack.length) {
      const n = stack.pop();
      if (visited.has(n)) continue;
      visited.add(n);
      if (++seen > MOST) return {refuse: 'large'};
      if (n instanceof Text) {
        const range = Document.prototype.createRange.call(document);
        Range.prototype.selectNodeContents.call(range, n);
        for (const q of Range.prototype.getClientRects.call(range)) add(q.left, q.top, q.right, q.bottom);
        if (above > 0) pad = Math.max(pad, drawn(above, n));
        continue;
      }
      if (!(n instanceof Element)) continue;
      near.add(n);
      const s = getComputedStyle(n);
      if (copies(s)) refuse = refuse || 'filter';
      // A first letter or line above the match draws whatever text this draws too: its ::before and
      // ::after, a closed shadow root's, a field's value. Not an SVG's, which only its text holds.
      pad = Math.max(pad, drawn(Math.max(reachOf(n, s), n instanceof SVGElement ? 0 : above), n));
      if (marked(s, getComputedStyle(n, '::marker'))) refuse = refuse || 'marker';
      // Its first letter and first line draw its text with a shadow of their own.
      for (const p of ['::first-letter', '::first-line']) pad = Math.max(pad, drawn(reachOf(n, getComputedStyle(n, p)), n));
      if (rectsOf.call(n).length) {
        const q = rectOf.call(n);
        add(q.left, q.top, q.right, q.bottom);
        if (read(s, 'display') !== 'inline' && ['visible', ''].includes(read(s, 'overflow-x')) && ['visible', ''].includes(read(s, 'overflow-y'))) {
          const x = q.left + px(s, 'border-left-width'), y = q.top + px(s, 'border-top-width');
          add(x, y, x + scrollWidthOf.call(n), y + scrollHeightOf.call(n));
        }
      }
      for (const p of ['::before', '::after', '::marker']) {
        const ps = getComputedStyle(n, p);
        if (['', 'none', 'normal'].includes(read(ps, 'content'))) continue;
        const r = Math.max(reach(ps), above);
        // A zoom of its own draws its shadow larger than its style says: how much larger is not counted.
        if (r > 0 && factor(read(ps, 'zoom')) > 1) refuse = refuse || 'scaled';
        pad = Math.max(pad, drawn(r, n));
        if (copies(ps)) refuse = refuse || 'filter';
        if (p !== '::marker' && (['absolute', 'fixed'].includes(read(ps, 'position')) || !none(ps, 'float') ||
            ['transform', 'translate', 'rotate', 'scale', 'offset-path'].some((k) => !none(ps, k)))) refuse = refuse || 'pseudo';
      }
      const root = shadowOf.call(n);
      if (root) for (const c of kidsOf.call(root)) stack.push(c);
      if (n instanceof HTMLSlotElement) for (const c of HTMLSlotElement.prototype.assignedNodes.call(n, {flatten: true})) stack.push(c);
      for (const c of kidsOf.call(n)) stack.push(c);
    }
    if (l < r && t < b) {
      const p = 2 + pad;
      boxes.push([l - p, t - p, r + p, b + p]);
    }
  }
  // A running animation on a match, above one or in one moves what is measured; elsewhere, one that
  // animates more than paint (colour, opacity, a transform of its own) may move the layout around them.
  const calm = new Set(['offset', 'computedOffset', 'easing', 'composite', 'opacity', 'color', 'backgroundColor',
    'background', 'backgroundPosition', 'backgroundImage', 'transform', 'boxShadow', 'outlineColor', 'borderColor',
    'visibility', 'fill', 'stroke']);
  let moving = false;
  const running = new Set();
  for (const root of roots) {
    try {
      for (const a of (root instanceof Document ? Document.prototype : ShadowRoot.prototype).getAnimations.call(root)) running.add(a);
    } catch { moving = true; }
  }
  for (const a of running) {
    if (moving) break;
    if (stateOf.call(a) !== 'running') continue;
    const effect = effectOf.call(a);
    const target = effect && effect.target;
    if (!target || near.has(target)) { moving = true; break; }
    try {
      if (effect.getKeyframes().some((k) => Object.keys(k).some((p) => !calm.has(p)))) moving = true;
    } catch { moving = true; }
  }
  const g = globalThis;
  let changed = '';
  if (phase === 'watch') {
    if (g[KEY]) g[KEY].stop();
    const w = {changed: ''};
    const note = (why) => { if (!w.changed) w.changed = why; };
    const mo = new MutationObserver(() => note('mutation'));
    for (const root of roots) mo.observe(root, {subtree: true, childList: true, attributes: true, characterData: true});
    const on = () => note('event');
    const events = ['scroll', 'resize', 'load', 'animationstart', 'transitionrun', 'transitionstart'];
    for (const e of events) EventTarget.prototype.addEventListener.call(window, e, on, true);
    const fonts = fontsOf.call(document);
    if (fonts) EventTarget.prototype.addEventListener.call(fonts, 'loadingdone', on);
    const first = matches.map((el) => rectOf.call(el));
    const sample = () => {
      if (w.stopped) return;
      for (let i = 0; i < matches.length; i++) {
        const q = rectOf.call(matches[i]), f = first[i];
        if (!connected.call(matches[i]) || q.x !== f.x || q.y !== f.y || q.width !== f.width || q.height !== f.height) note('moved');
      }
      w.frame = requestAnimationFrame(sample);
    };
    w.frame = requestAnimationFrame(sample);
    w.timer = setTimeout(() => w.stop(), 30000);
    w.read = () => { if (mo.takeRecords().length) note('mutation'); return w.changed; };
    w.stop = () => {
      w.stopped = true;
      mo.disconnect();
      for (const e of events) EventTarget.prototype.removeEventListener.call(window, e, on, true);
      if (fonts) EventTarget.prototype.removeEventListener.call(fonts, 'loadingdone', on);
      cancelAnimationFrame(w.frame);
      clearTimeout(w.timer);
      if (g[KEY] === w) delete g[KEY];
    };
    g[KEY] = w;
  } else {
    const w = g[KEY];
    changed = w ? w.read() || '' : 'unwatched';
    if (w) w.stop();
  }
  for (const el of matches) if (!connected.call(el)) changed = changed || 'gone';
  return {view, counts, boxes, refuse, moving, changed};
  } catch { return {refuse: 'error'}; }
}";

/// Resolves with how many frames the page drew, waiting for [`DRAWN_FRAMES`] of them for at most
/// [`DRAW_TIMEOUT`]. Chrome can hand back a frame it drew before the page's current layout (seen in a
/// tab just opened in a hidden window: an earlier surface, tiled), which no measurement can tell from
/// the layout it measured; a page that drew frames since it was measured is pictured as it is.
const DRAWN: &str = r"(want, wait) => new Promise((done) => {
  let n = 0;
  const timer = setTimeout(() => done(n), wait);
  const tick = () => { if (++n >= want) { clearTimeout(timer); done(n); } else requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
})";

/// Whether a frame element, or anything above it in its document, draws it where its box is not: a
/// `filter` or `-webkit-box-reflect`.
const FRAME_COPIED: &str = r"(element) => {
  const get = (proto, key) => Object.getOwnPropertyDescriptor(proto, key).get;
  const hostOf = get(ShadowRoot.prototype, 'host'), parentOf = get(Node.prototype, 'parentNode');
  const slotOf = get(Element.prototype, 'assignedSlot');
  const read = (s, k) => CSSStyleDeclaration.prototype.getPropertyValue.call(s, k);
  const none = (s, k) => ['', 'none'].includes(read(s, k));
  for (let n = element; n;) {
    if (n instanceof Element) {
      const s = getComputedStyle(n);
      if (!none(s, 'filter') || !none(s, '-webkit-box-reflect')) return true;
    }
    n = n instanceof ShadowRoot ? hostOf.call(n) : ((n instanceof Element && slotOf.call(n)) || parentOf.call(n));
  }
  return false;
}";

/// A screenshot's `mask`: the CSS selectors whose matches are painted over.
#[derive(Clone, Debug)]
pub(crate) struct Mask {
    selectors: Vec<String>,
}

impl Mask {
    /// `args`' `mask`, checked: 1 to 20 selectors, each a non-empty string of at most 1,000 characters.
    /// A refusal names the selector by its index, never by its text.
    ///
    /// # Errors
    /// No `mask`, or one that is not that.
    pub(crate) fn of(args: &Value) -> EngineResult<Self> {
        let Some(Value::Array(given)) = args.get("mask") else {
            return Err(EngineError(format!(
                "mask: give 1 to {MOST_SELECTORS} CSS selectors as an array of strings."
            )));
        };
        if given.is_empty() || given.len() > MOST_SELECTORS {
            return Err(EngineError(format!(
                "mask: give 1 to {MOST_SELECTORS} CSS selectors; {} were given.",
                given.len()
            )));
        }
        let mut selectors = Vec::with_capacity(given.len());
        for (i, v) in given.iter().enumerate() {
            match v.as_str().filter(|s| !s.trim().is_empty() && s.chars().count() <= LONGEST_SELECTOR) {
                Some(s) => selectors.push(s.to_owned()),
                None => {
                    return Err(EngineError(format!(
                        "mask[{i}]: give a CSS selector, a non-empty string of at most {LONGEST_SELECTOR} characters."
                    )));
                }
            }
        }
        Ok(Self { selectors })
    }

    /// Takes the picture of the view as a PNG with every match painted over, base64-encoded, and how
    /// many elements each selector matched; with `crop`, an element's box in document coordinates, only
    /// that part of it. Measured, pictured and measured again up to [`TRIES`] times while the page
    /// changes in between.
    ///
    /// Always the view, never a clip Chrome captures beyond it: for that Chrome stretches the view while
    /// it captures, and what is fixed to the view or sized by it is then drawn where it was not measured.
    /// A full page is pictured as a view emulated to its height (the caller's), an element as the part of
    /// the view it is in, and one larger than the view is refused.
    ///
    /// # Errors
    /// A refusal ([`refused`]) when the matches cannot be placed on the picture for certain, or the page
    /// kept changing; Chrome's own errors. Nothing unmasked is returned with any of them.
    pub(crate) async fn picture(
        &self,
        page: &Page,
        crop: Option<BoundingBox>,
        signal: &Abort,
    ) -> Result<(String, Vec<u64>), Failed> {
        for tried in 0..TRIES {
            if aborted(Some(signal)) {
                return Err(Failed::Unsure(EngineError(
                    "mask: the page went away while it was pictured.".to_owned(),
                )));
            }
            if tried > 0 {
                tokio::time::sleep(SETTLE).await;
            }
            let before = self.survey(page, crop, Phase::Watch).await?;
            let shot = match self.drawn(page).await {
                Ok(()) => page.capture(true, 80, None).await.map(Zeroizing::new).map_err(Failed::from),
                Err(e) => Err(e),
            };
            // Measured again even when the capture failed, so the watcher is let go at once.
            let after = self.survey(page, crop, Phase::Check).await;
            let shot = shot?;
            let after = after?;
            if !before.steady() || !after.steady() || !before.same_as(&after) {
                continue;
            }
            let counts = before.counts(self.selectors.len());
            if let Some(i) = counts.iter().position(|n| *n == 0) {
                return Err(refused(&format!(
                    "mask[{i}] matches nothing on the page, or in a website frame the picture shows."
                )));
            }
            let painted = paint(&shot, &before, crop)?;
            return Ok((painted, counts));
        }
        Err(refused(&format!(
            "mask: the page kept changing while it was pictured ({TRIES} tries), so the masks could not be placed for certain. Retry when it is still."
        )))
    }

    /// Whether the main frame drew [`DRAWN_FRAMES`] frames since it was measured; refused when it did not
    /// in [`DRAW_TIMEOUT`].
    async fn drawn(&self, page: &Page) -> Result<(), Failed> {
        let main = page.main_frame().map_err(Failed::from)?;
        let wait = u64::try_from(DRAW_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let args = vec![Arg::Value(json!(DRAWN_FRAMES)), Arg::Value(json!(wait))];
        let drew = match tokio::time::timeout(PAGE_TIMEOUT, page.evaluate(&main, DRAWN, args)).await {
            Ok(Ok(v)) => v.as_u64().unwrap_or_default(),
            Ok(Err(CdpError::Evaluation { .. })) | Err(_) => 0,
            Ok(Err(e)) => return Err(Failed::from(e)),
        };
        if drew < DRAWN_FRAMES {
            return Err(refused(
                "mask: the page is not being drawn, so what a picture of it would show is not known.",
            ));
        }
        Ok(())
    }

    /// Measures the main frame, then every website frame whose element the picture shows.
    async fn survey(&self, page: &Page, crop: Option<BoundingBox>, phase: Phase) -> Result<Survey, Failed> {
        let main = page.main_frame().map_err(Failed::from)?;
        let first = match tokio::time::timeout(PAGE_TIMEOUT, self.measure(page, &main, phase)).await {
            Ok(read) => read?,
            Err(_) => return Err(refused("mask: the page did not answer its measurement in time.")),
        };
        let view = first.view.ok_or_else(|| refused("mask: the page's view could not be read."))?;
        if (view.zoom - 1.0).abs() > f64::EPSILON {
            return Err(refused(
                "mask: the page is pinch-zoomed, so its boxes cannot be placed on the picture.",
            ));
        }
        if !(view.dpr > 0.0 && view.w > 0.0 && view.h > 0.0) {
            return Err(refused("mask: the page's view has no size."));
        }
        // What the picture shows, in the main frame's view.
        let area = view.area(crop);
        if area.x < -SIZE_SLACK
            || area.y < -SIZE_SLACK
            || area.x + area.width > view.w + SIZE_SLACK
            || area.y + area.height > view.h + SIZE_SLACK
        {
            return Err(refused(
                "mask: a masked picture of an element takes one that fits in the view; picture the full page with the mask instead.",
            ));
        }
        let mut frames = vec![FrameRead {
            id: main.clone(),
            at: (0.0, 0.0),
            bounds: None,
            counts: first.counts,
            boxes: first.boxes,
            moving: first.moving,
            changed: first.changed,
        }];
        let others: Vec<_> = page.frames().into_iter().filter(|f| f.id != main && !f.detached).collect();
        if others.len() > MOST_FRAMES {
            return Err(refused(&format!("mask: the page holds more than {MOST_FRAMES} frames.")));
        }
        let reads = others.iter().map(|f| async move {
            match tokio::time::timeout(FRAME_TIMEOUT, self.frame(page, &f.id, &f.url, area, phase)).await {
                Ok(read) => read,
                Err(_) => Err(refused("mask: a frame the picture shows did not answer in time.")),
            }
        });
        for read in join_all(reads).await {
            if let Some(read) = read? {
                frames.push(read);
            }
        }
        Ok(Survey { view, frames })
    }

    /// One frame other than the main one: `None` when the picture does not show its element, refused
    /// when it shows one that is not a website, cannot be placed exactly, or is drawn copied.
    async fn frame(
        &self,
        page: &Page,
        frame: &FrameId,
        url: &str,
        area: BoundingBox,
        phase: Phase,
    ) -> Result<Option<FrameRead>, Failed> {
        let unread = || refused("mask: a frame the picture shows could not be read.");
        let Some(bounds) = page.frame_element_box(frame).await.map_err(|_| unread())? else {
            return Ok(None);
        };
        if !meets(bounds, area) {
            return Ok(None);
        }
        if !(url.starts_with("http:") || url.starts_with("https:")) {
            return Err(refused(
                "mask: the picture shows a frame that is not a website (about:blank, srcdoc, data: or the browser's own), which is not read.",
            ));
        }
        let Some(at) = page.frame_content_origin(frame).await.map_err(|_| unread())? else {
            return Err(unread());
        };
        if !at.exact {
            return Err(refused(
                "mask: a frame the picture shows is moved or turned by a transform, so its boxes cannot be placed exactly.",
            ));
        }
        let copied = page.frame_element_evaluate(frame, FRAME_COPIED).await.map_err(|_| unread())?;
        if copied != Some(Value::Bool(false)) {
            return Err(refused(
                "mask: a filter or reflection above a frame the picture shows draws it where its box is not.",
            ));
        }
        let read = self.measure(page, frame, phase).await?;
        Ok(Some(FrameRead {
            id: frame.clone(),
            at: (at.x, at.y),
            bounds: Some(bounds),
            counts: read.counts,
            boxes: read.boxes,
            moving: read.moving,
            changed: read.changed,
        }))
    }

    /// [`MEASURE`] in `frame`, its refusals turned to words that name no selector and no page text.
    async fn measure(&self, page: &Page, frame: &FrameId, phase: Phase) -> Result<Measured, Failed> {
        let args = vec![Arg::Value(json!(self.selectors)), Arg::Value(json!(phase.name()))];
        let value = page.evaluate(frame, MEASURE, args).await.map_err(|e| match e {
            // The page's own words could repeat a selector; they are not passed on.
            CdpError::Evaluation { .. } => refused("mask: the page could not be measured."),
            e => Failed::from(e),
        })?;
        let read: Measured = serde_json::from_value(value)
            .map_err(|_| refused("mask: the page's measurement could not be read."))?;
        match read.refuse.as_deref() {
            None | Some("") => Ok(read),
            Some("selector") => Err(refused(&format!(
                "mask[{}] is not a CSS selector the page can use.",
                read.index.unwrap_or_default()
            ))),
            Some("large") => {
                Err(refused("mask: the page holds too many elements (over 200,000) to measure."))
            }
            Some("filter") => Err(refused(
                "mask: a filter or reflection on a masked element, above one or in one draws it where its box is not.",
            )),
            Some("pseudo") => Err(refused(
                "mask: a ::before or ::after of a masked element is positioned, floated or transformed out of its box.",
            )),
            Some("scaled") => Err(refused(
                "mask: a shadow or outline of a masked element is drawn at a scale that cannot be known: turned in 3D, in an SVG, or on a ::before or ::after with a zoom of its own.",
            )),
            Some("marker") => Err(refused(
                "mask: a masked list item draws a marker of its own outside its box (custom text, symbols or an image).",
            )),
            Some(_) => Err(refused("mask: the page could not be measured.")),
        }
    }
}

/// A refusal of a masked picture: nothing was saved or answered.
fn refused(why: &str) -> Failed {
    Failed::Settled(EngineError(format!("{why} Nothing was saved or returned.")))
}

#[derive(Clone, Copy)]
enum Phase {
    Watch,
    Check,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Phase::Watch => "watch",
            Phase::Check => "check",
        }
    }
}

/// The view as the main frame measured it, in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
struct View {
    dpr: f64,
    sx: f64,
    sy: f64,
    w: f64,
    h: f64,
    zoom: f64,
}

impl View {
    /// What the picture shows, in this view: all of it, or `crop` (in document coordinates).
    fn area(&self, crop: Option<BoundingBox>) -> BoundingBox {
        match crop {
            None => BoundingBox { x: 0.0, y: 0.0, width: self.w, height: self.h },
            Some(c) => BoundingBox { x: c.x - self.sx, y: c.y - self.sy, ..c },
        }
    }
}

/// [`MEASURE`]'s answer.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Measured {
    view: Option<View>,
    counts: Vec<u64>,
    /// `[left, top, right, bottom]` in the frame's view, padded.
    boxes: Vec<[f64; 4]>,
    refuse: Option<String>,
    index: Option<usize>,
    moving: bool,
    changed: String,
}

/// One frame's measurement, placed in the main frame's view.
#[derive(Debug)]
struct FrameRead {
    id: FrameId,
    /// Where its content box sits in the main frame's view.
    at: (f64, f64),
    /// Its element's box in the main frame's view; `None` for the main frame. Nothing in it is drawn
    /// outside.
    bounds: Option<BoundingBox>,
    counts: Vec<u64>,
    boxes: Vec<[f64; 4]>,
    moving: bool,
    changed: String,
}

impl FrameRead {
    /// Everything but what the watcher saw: the same in two measurements of a page that held still.
    fn same_as(&self, other: &Self) -> bool {
        self.id == other.id
            && self.at == other.at
            && self.bounds == other.bounds
            && self.counts == other.counts
            && self.boxes == other.boxes
    }
}

/// The main frame's view and every frame measured, the main one first.
#[derive(Debug)]
struct Survey {
    view: View,
    frames: Vec<FrameRead>,
}

impl Survey {
    /// No watcher saw a change and no animation runs that could move the matches.
    fn steady(&self) -> bool {
        self.frames.iter().all(|f| !f.moving && f.changed.is_empty())
    }

    fn same_as(&self, other: &Self) -> bool {
        self.view == other.view
            && self.frames.len() == other.frames.len()
            && self.frames.iter().zip(&other.frames).all(|(a, b)| a.same_as(b))
    }

    /// How many elements each selector matched, over every frame measured.
    fn counts(&self, selectors: usize) -> Vec<u64> {
        let mut out = vec![0; selectors];
        for f in &self.frames {
            for (n, c) in out.iter_mut().zip(&f.counts) {
                *n += c;
            }
        }
        out
    }

    /// Every box in the main frame's view, each kept inside its frame's element.
    fn boxes(&self) -> Vec<[f64; 4]> {
        let mut out = Vec::new();
        for f in &self.frames {
            for [l, t, r, b] in &f.boxes {
                let (mut l, mut t, mut r, mut b) = (l + f.at.0, t + f.at.1, r + f.at.0, b + f.at.1);
                if let Some(k) = f.bounds {
                    l = l.max(k.x);
                    t = t.max(k.y);
                    r = r.min(k.x + k.width);
                    b = b.min(k.y + k.height);
                }
                if r > l && b > t {
                    out.push([l, t, r, b]);
                }
            }
        }
        out
    }
}

/// Whether two boxes overlap.
fn meets(a: BoundingBox, b: BoundingBox) -> bool {
    a.width > 0.0
        && a.height > 0.0
        && a.x < b.x + b.width
        && b.x < a.x + a.width
        && a.y < b.y + b.height
        && b.y < a.y + a.height
}

/// A refusal when a picture of `width` x `height` pixels is more than a mask decodes: a side over
/// [`LONGEST_SIDE`], or over [`MOST_PIXELS`] in all.
///
/// # Errors
/// That refusal.
pub(super) fn too_large(width: u32, height: u32) -> Result<(), Failed> {
    if width > LONGEST_SIDE || height > LONGEST_SIDE || u64::from(width) * u64::from(height) > MOST_PIXELS {
        return Err(refused(&format!(
            "mask: the picture is too large to mask ({width} x {height} pixels, over {} million); picture the view or one element.",
            MOST_PIXELS / 1_000_000
        )));
    }
    Ok(())
}

/// `shot`, Chrome's PNG of the view, with every box of `survey` painted opaque black, cut to `crop` (in
/// document coordinates) when given, base64-encoded again. The picture must be the measured view's size
/// at its scale, within [`SIZE_SLACK`], and at most [`MOST_PIXELS`]; both are read from its header
/// before anything is decoded. What it decodes to is wiped when it is let go.
fn paint(shot: &str, survey: &Survey, crop: Option<BoundingBox>) -> Result<String, Failed> {
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(shot)
            .map_err(|_| refused("mask: Chrome's picture did not decode."))?,
    );
    let Some((width, height)) = super::files::image_size(&bytes).filter(|_| bytes.starts_with(b"\x89PNG"))
    else {
        return Err(refused("mask: Chrome's picture is not a PNG."));
    };
    too_large(width, height)?;
    let view = survey.view;
    if (f64::from(width) - view.w * view.dpr).abs() > SIZE_SLACK
        || (f64::from(height) - view.h * view.dpr).abs() > SIZE_SLACK
    {
        return Err(refused(
            "mask: the picture is not the size of the view measured, so the boxes cannot be placed on it.",
        ));
    }
    let limits = png::Limits { bytes: usize::try_from(MOST_PIXELS * 4).unwrap_or(usize::MAX) };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(&bytes[..]), limits);
    decoder.set_transformations(png::Transformations::EXPAND);
    let unreadable = |_| refused("mask: Chrome's picture could not be read.");
    let mut reader = decoder.read_info().map_err(unreadable)?;
    let size =
        reader.output_buffer_size().ok_or_else(|| refused("mask: Chrome's picture could not be read."))?;
    let mut pixels = Zeroizing::new(vec![0u8; size]);
    let info = reader.next_frame(&mut pixels).map_err(unreadable)?;
    if info.bit_depth != png::BitDepth::Eight || info.width != width || info.height != height {
        return Err(refused("mask: Chrome's picture is not an 8-bit image."));
    }
    let samples = info.color_type.samples();
    // Opaque black in each layout: colour channels 0, alpha (the last of two or four) full.
    let black: &[u8] = match info.color_type {
        png::ColorType::Rgb => &[0, 0, 0],
        png::ColorType::Rgba => &[0, 0, 0, 255],
        png::ColorType::Grayscale => &[0],
        png::ColorType::GrayscaleAlpha => &[0, 255],
        png::ColorType::Indexed => return Err(refused("mask: Chrome's picture could not be read.")),
    };
    let line = info.line_size;
    for [l, t, r, b] in survey.boxes() {
        let (x0, x1) = (to_px(l, view.dpr, width, false), to_px(r, view.dpr, width, true));
        let (y0, y1) = (to_px(t, view.dpr, height, false), to_px(b, view.dpr, height, true));
        for y in y0..y1 {
            let row = &mut pixels[y * line..y * line + line];
            for x in x0..x1 {
                row[x * samples..x * samples + samples].copy_from_slice(black);
            }
        }
    }
    // The part an element's picture keeps: its box, rounded outwards to whole pixels. The view's
    // picture is kept whole.
    let cut: Zeroizing<Vec<u8>>;
    let (kept, width, height) = if let Some(crop) = crop {
        let area = view.area(Some(crop));
        let (x0, x1) =
            (to_px(area.x, view.dpr, width, false), to_px(area.x + area.width, view.dpr, width, true));
        let (y0, y1) =
            (to_px(area.y, view.dpr, height, false), to_px(area.y + area.height, view.dpr, height, true));
        if x1 <= x0 || y1 <= y0 {
            return Err(refused("mask: the element has no size in the view."));
        }
        let mut part = Zeroizing::new(Vec::with_capacity((x1 - x0) * (y1 - y0) * samples));
        for y in y0..y1 {
            part.extend_from_slice(&pixels[y * line + x0 * samples..y * line + x1 * samples]);
        }
        cut = part;
        (&cut[..], crop_side(x1 - x0), crop_side(y1 - y0))
    } else {
        (&pixels[..info.buffer_size()], width, height)
    };
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(info.color_type);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Balanced);
        let unwritten = |_| refused("mask: the masked picture could not be written.");
        let mut writer = encoder.write_header().map_err(unwritten)?;
        writer.write_image_data(kept).map_err(unwritten)?;
        writer.finish().map_err(unwritten)?;
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

/// A side of the cut picture, at most the picture's own ([`LONGEST_SIDE`]).
#[allow(clippy::cast_possible_truncation, reason = "at most a side of the picture, at most 32,768")]
fn crop_side(pixels: usize) -> u32 {
    pixels as u32
}

/// A CSS coordinate as a pixel index on a side of `side` pixels: rounded outwards, kept on the picture.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "clamped to 0..=side first, and side is at most 32,768"
)]
fn to_px(css: f64, dpr: f64, side: u32, end: bool) -> usize {
    let v = css * dpr;
    let v = if end { v.ceil() } else { v.floor() };
    v.clamp(0.0, f64::from(side)) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mask_takes_one_to_twenty_selectors_and_refuses_by_index_only() {
        let err = |args: Value| Mask::of(&args).err().map(|e| e.0).unwrap_or_default();
        assert_eq!(Mask::of(&json!({ "mask": ["#a", ".b c"] })).unwrap().selectors, ["#a", ".b c"]);
        assert!(err(json!({})).contains("1 to 20"));
        assert!(err(json!({ "mask": "#a" })).contains("array of strings"));
        assert!(err(json!({ "mask": [] })).contains("0 were given"));
        assert!(err(json!({ "mask": vec!["#a"; 21] })).contains("21 were given"));
        let secret = "input[value='CANARY-1234']";
        for (bad, at) in [
            (json!([secret, ""]), 1),
            (json!([secret, "  "]), 1),
            (json!([5]), 0),
            (json!([secret, secret, "x".repeat(1001)]), 2),
        ] {
            let told = err(json!({ "mask": bad }));
            assert!(told.starts_with(&format!("mask[{at}]:")), "{told}");
            assert!(!told.contains("CANARY"), "{told}");
        }
        assert!(Mask::of(&json!({ "mask": ["x".repeat(1000)] })).is_ok());
    }

    fn png_of(width: u32, height: u32, color: png::ColorType, fill: &[u8]) -> String {
        let mut out = Vec::new();
        {
            let mut e = png::Encoder::new(&mut out, width, height);
            e.set_color(color);
            e.set_depth(png::BitDepth::Eight);
            let data: Vec<u8> =
                fill.iter().copied().cycle().take(fill.len() * (width * height) as usize).collect();
            e.write_header().unwrap().write_image_data(&data).unwrap();
        }
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    fn pixels_of(data: &str) -> (png::OutputInfo, Vec<u8>) {
        let bytes = base64::engine::general_purpose::STANDARD.decode(data).unwrap();
        let mut reader = png::Decoder::new(Cursor::new(bytes)).read_info().unwrap();
        let mut buf = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        (info, buf)
    }

    fn survey(dpr: f64, sx: f64, sy: f64, frames: Vec<FrameRead>) -> Survey {
        Survey { view: View { dpr, sx, sy, w: 10.0, h: 8.0, zoom: 1.0 }, frames }
    }

    fn frame(at: (f64, f64), bounds: Option<BoundingBox>, boxes: Vec<[f64; 4]>) -> FrameRead {
        FrameRead {
            id: FrameId("f".into()),
            at,
            bounds,
            counts: vec![1],
            boxes,
            moving: false,
            changed: String::new(),
        }
    }

    #[test]
    fn boxes_are_painted_opaque_black_at_the_device_scale_and_kept_inside_their_frame() {
        // A 10 x 8 CSS view at 1.5: 15 x 12 pixels of magenta, with alpha.
        let shot = png_of(15, 12, png::ColorType::Rgba, &[255, 0, 255, 128]);
        let main = frame((0.0, 0.0), None, vec![[1.0, 1.0, 2.0, 2.0]]);
        // A frame at (6, 4) whose element is 2 x 2: its box reaches past it and is cut there.
        let inner = frame(
            (6.0, 4.0),
            Some(BoundingBox { x: 6.0, y: 4.0, width: 2.0, height: 2.0 }),
            vec![[0.0, 0.0, 9.0, 9.0]],
        );
        let painted = paint(&shot, &survey(1.5, 0.0, 0.0, vec![main, inner]), None).unwrap();
        let (info, px) = pixels_of(&painted);
        assert_eq!((info.width, info.height, info.color_type), (15, 12, png::ColorType::Rgba));
        let at = |x: usize, y: usize| &px[(y * 15 + x) * 4..(y * 15 + x) * 4 + 4];
        // CSS 1..2 is pixels 1..3 (floor 1.5, ceil 3).
        for (x, y) in [(1, 1), (2, 2), (9, 6), (11, 8)] {
            assert_eq!(at(x, y), [0, 0, 0, 255], "{x},{y}");
        }
        for (x, y) in [(0, 0), (3, 3), (8, 6), (12, 9), (9, 5)] {
            assert_eq!(at(x, y), [255, 0, 255, 128], "{x},{y}");
        }
    }

    #[test]
    fn an_element_is_cut_from_the_painted_view_at_its_place_in_the_document() {
        // A 10 x 8 view scrolled to (0, 40); an element at (2, 42) in the document, 5 x 3, is at (2, 2)
        // in the view. A box at (3, 3) to (5, 4) in the view is at (1, 1) to (3, 2) in the element.
        let shot = png_of(10, 8, png::ColorType::Rgb, &[255, 0, 255]);
        let crop = BoundingBox { x: 2.0, y: 42.0, width: 5.0, height: 3.0 };
        let s = survey(
            1.0,
            0.0,
            40.0,
            vec![frame((0.0, 0.0), None, vec![[0.0, 0.0, 1.0, 1.0], [3.0, 3.0, 5.0, 4.0]])],
        );
        let (info, px) = pixels_of(&paint(&shot, &s, Some(crop)).unwrap());
        assert_eq!((info.width, info.height), (5, 3));
        let black: Vec<usize> = (0..15).filter(|i| px[i * 3..i * 3 + 3] == [0, 0, 0]).collect();
        // Row 1 of a picture 5 wide, columns 1 and 2.
        assert_eq!(black, [6, 7]);
    }

    #[test]
    fn a_picture_of_another_size_or_too_large_is_refused_before_it_is_decoded() {
        let s = survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![])]);
        let told = |shot: &str, clip| match paint(shot, &s, clip) {
            Err(Failed::Settled(e)) => e.0,
            other => panic!("{:?}", other.map(|_| ())),
        };
        assert!(told(&png_of(14, 8, png::ColorType::Rgb, &[1, 2, 3]), None).contains("not the size"));
        assert!(paint(&png_of(12, 9, png::ColorType::Rgb, &[1, 2, 3]), &s, None).is_ok());
        // A header claiming 40,000 x 40,000 is refused from the header alone, whatever the view.
        let mut huge = base64::engine::general_purpose::STANDARD
            .decode(png_of(1, 1, png::ColorType::Rgb, &[0, 0, 0]))
            .unwrap();
        huge[16..20].copy_from_slice(&40_000u32.to_be_bytes());
        huge[20..24].copy_from_slice(&40_000u32.to_be_bytes());
        let huge = base64::engine::general_purpose::STANDARD.encode(huge);
        assert!(told(&huge, None).contains("too large to mask"));
        assert!(told("not base64!", None).contains("did not decode"));
        assert!(
            told(&base64::engine::general_purpose::STANDARD.encode([0xFF, 0xD8, 0xFF]), None)
                .contains("not a PNG")
        );
    }

    #[test]
    fn two_measurements_agree_only_when_nothing_moved_and_no_watcher_saw_a_change() {
        let a = survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![[1.0, 1.0, 2.0, 2.0]])]);
        let b = survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![[1.0, 1.0, 2.0, 2.0]])]);
        assert!(a.same_as(&b) && a.steady());
        let moved = survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![[1.0, 1.5, 2.0, 2.0]])]);
        assert!(!a.same_as(&moved));
        let scrolled = survey(1.0, 0.0, 1.0, vec![frame((0.0, 0.0), None, vec![[1.0, 1.0, 2.0, 2.0]])]);
        assert!(!a.same_as(&scrolled));
        let mut seen = survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![[1.0, 1.0, 2.0, 2.0]])]);
        seen.frames[0].changed = "mutation".into();
        assert!(a.same_as(&seen) && !seen.steady());
        seen.frames[0].changed.clear();
        seen.frames[0].moving = true;
        assert!(!seen.steady());
        let more =
            survey(1.0, 0.0, 0.0, vec![frame((0.0, 0.0), None, vec![]), frame((1.0, 1.0), None, vec![])]);
        assert!(!a.same_as(&more));
        assert_eq!(more.counts(2), [2, 0]);
    }

    #[test]
    fn boxes_overlap_only_with_area_in_common() {
        let b = |x, y, width, height| BoundingBox { x, y, width, height };
        assert!(meets(b(5.0, 5.0, 10.0, 10.0), b(0.0, 0.0, 6.0, 6.0)));
        assert!(!meets(b(5.0, 5.0, 10.0, 10.0), b(0.0, 0.0, 5.0, 5.0)));
        assert!(!meets(b(5.0, 5.0, 0.0, 0.0), b(0.0, 0.0, 100.0, 100.0)));
        assert!(!meets(b(-20.0, 0.0, 10.0, 10.0), b(0.0, 0.0, 100.0, 100.0)));
    }
}
