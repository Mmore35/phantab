//! Where the text fields of a page with its owner are (THREAT-MODEL SR-101), so that a tap on one brings up
//! a phone's keyboard as it does on any page: Safari opens it only while the tap is under way, so the view
//! has to know beforehand what lies under the finger. It reads places and kinds, never what a field holds.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use phantab_cdp::{BoundingBox, FrameId, Page};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use super::record::Rec;
use crate::page_js::{FIELDS, FRAME_AIM};
use crate::signin::challenge_frame;

/// How often a view's fields are read, and how often for [`BUSY`] after the owner's input, which is when
/// the page scrolls, moves on or puts the focus elsewhere.
const EVERY: Duration = Duration::from_millis(500);
const EVERY_BUSY: Duration = Duration::from_millis(150);
const BUSY: Duration = Duration::from_millis(2500);
/// A page that takes longer to say is asked again later.
const WAIT: Duration = Duration::from_secs(2);
/// The fields told at most, which keeps them well inside a picture's header.
const FIELDS_TOLD: usize = 120;
/// The frames asked at most, and the smallest one with room for a field.
const FRAMES: usize = 16;
const SMALLEST: (f64, f64) = (40.0, 12.0);

/// Reads `r`'s fields again and again into `found`, for as long as it is polled.
pub(super) async fn follow(r: &Arc<Rec>, found: watch::Sender<Option<Value>>) {
    loop {
        let began = Instant::now();
        if let Some(now) = read(&r.page()).await {
            found.send_if_modified(|was| {
                let changed = was.as_ref() != Some(&now);
                if changed {
                    *was = Some(now);
                }
                changed
            });
        }
        // In small steps, as input can come at any moment.
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let busy = r.lock().owner_input.is_some_and(|t| t.elapsed() < BUSY);
            if began.elapsed() >= if busy { EVERY_BUSY } else { EVERY } {
                break;
            }
        }
    }
}

/// The page's fields now: [`FIELDS`]' answer for the whole page, each box in the page's view. None when the
/// page did not say.
pub(super) async fn read(page: &Page) -> Option<Value> {
    tokio::time::timeout(WAIT, read_page(page)).await.ok().flatten()
}

async fn read_page(page: &Page) -> Option<Value> {
    let main = page.main_frame().ok()?;
    let mut told = page.evaluate(&main, FIELDS, Vec::new()).await.ok()?;
    let mut fields = match told.get_mut("fields").map(Value::take) {
        Some(Value::Array(list)) => list,
        _ => return None,
    };
    let size = |i: usize| told.get("view").and_then(|v| v.get(i)).and_then(Value::as_f64);
    let view = (size(0)?, size(1)?);
    let mut focus = told.get("focus").and_then(Value::as_str).unwrap_or_default().to_owned();
    let mut in_check = false;
    // The frames read so far, and whether the page's focus is inside each.
    let mut within = HashMap::from([(main.clone(), true)]);
    let frames = page.frames();
    for f in frames.iter().filter(|f| f.id != main).take(FRAMES) {
        let Some(&around) = f.parent.as_ref().and_then(|p| within.get(p)) else { continue };
        // A check's frame is never read, only its element in the document around it (SR-68). reCAPTCHA's
        // own picture challenge is one too, though it does not by itself make a page a check.
        let check = challenge_frame(&f.url) || f.url.contains("/recaptcha/");
        let website = f.url.starts_with("http:") || f.url.starts_with("https:");
        if !(website || check || focus == "frame") {
            continue;
        }
        let Some((bounds, x, y, active)) = aim(page, &f.id).await else { continue };
        let active = around && active;
        if check || !website {
            if check && active && focus == "frame" {
                focus.clear();
                in_check = true;
            }
            continue;
        }
        let Some(told) = page.evaluate(&f.id, FIELDS, Vec::new()).await.ok() else { continue };
        within.insert(f.id.clone(), active);
        if active && focus == "frame" {
            told.get("focus").and_then(Value::as_str).unwrap_or_default().clone_into(&mut focus);
        }
        let list = told.get("fields").and_then(Value::as_array).into_iter().flatten();
        fields.extend(list.filter_map(|field| moved(field, view, bounds, (x, y), active)));
    }
    // A frame that is not read has the focus: a field may be in there.
    if focus == "frame" {
        "field".clone_into(&mut focus);
    }
    fields.truncate(FIELDS_TOLD);
    let mut found = json!({ "list": fields, "focus": focus == "field" });
    // Some checks ask for typed words, and only their own frame knows.
    if in_check {
        found["check"] = json!(true);
    }
    Some(found)
}

/// Where a frame's element is in the page's view, where its own view starts, and whether it is the focused
/// element of the document around it. None when it is too small to hold a field, or not laid out.
async fn aim(page: &Page, frame: &FrameId) -> Option<(BoundingBox, f64, f64, bool)> {
    let b = page.frame_element_box(frame).await.ok().flatten()?;
    if b.width < SMALLEST.0 || b.height < SMALLEST.1 {
        return None;
    }
    let told = page.frame_element_evaluate(frame, FRAME_AIM).await.ok().flatten()?;
    let at = |i: usize| told.get(i).and_then(Value::as_f64);
    Some((b, b.x + at(0)?, b.y + at(1)?, told.get(2).and_then(Value::as_bool).unwrap_or(false)))
}

/// A frame's field in the page's view, which is `wide` by `high`, unless its middle is out of sight there or
/// outside the frame's element.
fn moved(
    field: &Value,
    (wide, high): (f64, f64),
    frame: BoundingBox,
    (x, y): (f64, f64),
    active: bool,
) -> Option<Value> {
    let shift = |b: &Value| -> Option<[f64; 4]> {
        let at = |i: usize| b.get(i).and_then(Value::as_f64);
        Some([(at(0)? + x).round(), (at(1)? + y).round(), at(2)?, at(3)?])
    };
    let mut field = field.clone();
    let b = shift(field.get("box")?)?;
    let (cx, cy) = (b[0] + b[2] / 2.0, b[1] + b[3] / 2.0);
    let (left, right) = (frame.x.max(0.0), (frame.x + frame.width).min(wide));
    let (top, bottom) = (frame.y.max(0.0), (frame.y + frame.height).min(high));
    if cx < left || cy < top || cx > right || cy > bottom {
        return None;
    }
    field["box"] = json!(b);
    if let Some(near) = field.get("near").and_then(Value::as_array) {
        field["near"] = json!(near.iter().filter_map(shift).collect::<Vec<_>>());
    }
    if !active && let Some(m) = field.as_object_mut() {
        m.remove("focus");
    }
    Some(field)
}
