//! The wait between a page's focus moving and the agent's next action.
//!
//! A password manager opens its menu about 30 ms after a field gets the focus, and Chrome detaches the
//! debugger from a tab as another extension's page starts to load in it. An action sent in that time is cut
//! in the middle and never sent again (SR-35), so `act` lets the menu come first: the detach then meets a
//! read, which `cdp` runs again once it has re-attached the page and the menu is gone. Only in a hidden agent
//! window: the menus of a tab the owner can see are theirs, and a re-attach leaves them alone.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use phantab_cdp::{CdpError, Focused, FrameId, Page};
use serde_json::Value;
use tokio::time::Instant;

use super::Engine;
use super::ops::{HANDED_OVER, arg, arg_str, text_to};
use super::read::poll_actionable;
use super::record::Rec;
use super::recover::Failed;
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{js_string, lock};

/// How long a menu gets to start loading. Bitwarden's takes 23 to 50 ms, the longer ones while it is locked.
const MENU_OPENS: Duration = Duration::from_millis(80);

/// How long the page gets to answer that it is still attached. One busy with what the last action started
/// is left to the action's own limits.
const ANSWERS: Duration = Duration::from_secs(1);

/// Whether an action can leave the focus in a field phantab did not put it in: a press on the page, a key
/// that moves on or sends a form (a line break in a text is an Enter), a choice from a list, and every page
/// load (an autofocus).
fn may_move_focus(action: &str, args: &Value) -> bool {
    match action {
        "click" | "click_xy" | "drag" | "drag_xy" | "select" | "navigate" | "back" | "forward" | "reload" => {
            true
        }
        "type" | "fill" => arg_str(args, "text").unwrap_or_default().contains(['\n', '\r', '\t']),
        "press" => {
            let keys = arg_str(args, "key").unwrap_or_default();
            matches!(keys.rsplit('+').next().map(str::trim), Some("Tab" | "Enter"))
        }
        _ => false,
    }
}

/// A read that fails on a page that has been cut. One too busy to answer has not been, nor one on its way to
/// another document, which the action's own look rides over.
async fn still_attached(p: &Page) -> Result<(), Failed> {
    match tokio::time::timeout(ANSWERS, p.evaluate_measure("() => true")).await {
        Ok(Err(e)) if !e.is_navigating() => Err(e.into()),
        _ => Ok(()),
    }
}

/// A fill's field on its way to the focus.
struct Aimed {
    field: Focused,
    /// When it had been given the focus. `None` while that is being tried, or was cut.
    given: Option<Instant>,
}

/// Finds the fill's field in `frame` and gives it the focus, noted in `aimed` before it is tried: a run after a
/// cut goes on from there.
async fn give_focus(
    p: &Page,
    frame: Option<&FrameId>,
    (selector, text): (&str, &str),
    aimed: &Mutex<Option<Aimed>>,
) -> Result<(), CdpError> {
    let tried = lock(aimed).as_ref().map(|a| a.field.clone());
    let again = tried.is_some();
    let found = match (tried, frame) {
        (None, Some(frame)) => p.find_field_in(frame, selector, text).await?,
        (tried, _) => tried,
    };
    let Some(mut field) = found else { return Ok(()) };
    *lock(aimed) = Some(Aimed { field: field.clone(), given: None });
    let gave = p.focus_found(&mut field, again).await;
    // Cut off by then, it may have seen where the page moved the focus, for the next try.
    *lock(aimed) = Some(Aimed { field, given: gave.is_ok().then(Instant::now) });
    gave
}

impl Engine {
    /// Notes that `action`, which has just been tried, may have moved the focus: one that failed may have too.
    pub(super) fn note_focus(r: &Rec, action: &str, args: &Value) {
        if may_move_focus(action, args) {
            r.lock().focus_moved = Some(Instant::now());
        }
    }

    /// Before any action but a fill ([`Self::focus_first`]): the rest of [`MENU_OPENS`] since the last action
    /// that may have moved the focus, then a read that re-attaches the page if a menu cut it. Nothing for an
    /// action that comes after any other, such as the next of several keys.
    pub(super) async fn let_menu_open(&self, r: &Arc<Rec>, action: &str) -> EngineResult<()> {
        // A dialog's answer is only noted here, and the page cannot answer while it shows one.
        if action == "dialog" || action == "fill" { Ok(()) } else { self.outwait_menu(r).await }
    }

    /// [`Self::let_menu_open`]'s wait and read, for whatever comes next.
    async fn outwait_menu(&self, r: &Arc<Rec>) -> EngineResult<()> {
        if !r.hidden_workspace() {
            return Ok(());
        }
        let Some(moved) = r.lock().focus_moved.take() else { return Ok(()) };
        tokio::time::sleep_until(moved + MENU_OPENS).await;
        let generation = r.lock().generation;
        let read = self.cdp(r, None, |p, _| async move { still_attached(&p).await }).await;
        Self::go_on(r, generation, read)
    }

    /// Before a fill: waits for its field, gives it the focus, and lets a menu open and go before anything is
    /// typed or set. Answers the field, for `Page::fill_focused`; `None` leaves the whole fill to the action (a
    /// checkbox, a list or an editable block opens no menu), once the last action's menu has had its time.
    ///
    /// A read that runs again after a cut gives the focus again only where nothing has moved it since,
    /// and follows a move the cut run had seen (`Page::focus_found`).
    pub(super) async fn focus_first(&self, r: &Arc<Rec>, args: &Value) -> EngineResult<Option<Focused>> {
        let Ok(text) = text_to(args, "fill") else { return Ok(None) };
        if !r.hidden_workspace() {
            return Ok(None);
        }
        let selector = js_string(arg(args, "selector"));
        let aimed: Arc<Mutex<Option<Aimed>>> = Arc::default();
        // The attach the last run began on: a field it did not find on a page attached anew is not there.
        let began = Arc::new(AtomicU64::new(0));
        let read = self
            .cdp(r, None, |p, signal| {
                let (selector, text, aimed) = (selector.clone(), text.clone(), Arc::clone(&aimed));
                let (r, began) = (Arc::clone(r), Arc::clone(&began));
                async move {
                    began.store(r.lock().generation, Ordering::Relaxed);
                    let given = || lock(&aimed).as_ref().and_then(|a| a.given);
                    if given().is_none() {
                        let frame = if lock(&aimed).is_none() {
                            let within = Duration::from_secs(10);
                            Some(poll_actionable(&p, &selector, within, Some(&signal), true).await?)
                        } else {
                            None
                        };
                        // The owner may have taken the page while it waited.
                        if !r.hidden_workspace() {
                            return Ok(());
                        }
                        match give_focus(&p, frame.as_ref(), (&selector, &text), &aimed).await {
                            Err(e) if e.is_navigating() => *lock(&aimed) = None,
                            given => given?,
                        }
                    }
                    if let Some(at) = given() {
                        tokio::time::sleep_until(at + MENU_OPENS).await;
                        still_attached(&p).await?;
                    }
                    Ok::<_, Failed>(())
                }
            })
            .await;
        Self::go_on(r, began.load(Ordering::Relaxed), read)?;
        let field = lock(&aimed).take().map(|a| a.field);
        if field.is_some() {
            r.lock().focus_moved = None;
        } else {
            self.outwait_menu(r).await?;
        }
        Ok(field)
    }

    /// Whether the action can go on after the read before it. The read's failure is the action's, with nothing
    /// done, unless the page was re-attached since: then the action can be tried all the same. Refused once the
    /// owner has the page, which they may have taken during the wait.
    fn go_on(r: &Rec, generation: u64, read: EngineResult<()>) -> EngineResult<()> {
        let s = r.lock();
        if s.paused {
            return Err(EngineError(HANDED_OVER.to_owned()));
        }
        match read {
            Err(_) if s.detached.is_none() && s.generation != generation => Ok(()),
            read => read,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::may_move_focus;

    #[test]
    fn a_click_a_page_load_and_the_keys_that_move_on_may_move_the_focus() {
        for action in ["click", "click_xy", "drag", "select", "navigate", "back", "forward", "reload"] {
            assert!(may_move_focus(action, &json!({})), "{action}");
        }
        for (key, moves) in
            [("Tab", true), ("Shift+Tab", true), ("Enter", true), ("a", false), ("Control+A", false)]
        {
            assert_eq!(may_move_focus("press", &json!({ "key": key })), moves, "{key}");
        }
        for (text, moves) in [("ann", false), ("ann\n", true), ("ann\tb", true)] {
            assert_eq!(may_move_focus("type", &json!({ "text": text })), moves, "{text:?}");
        }
        for action in ["fill", "scroll", "hover", "dialog"] {
            assert!(!may_move_focus(action, &json!({})), "{action}");
        }
    }
}
