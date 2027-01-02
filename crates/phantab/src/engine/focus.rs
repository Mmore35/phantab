//! The wait between a page's focus moving and the agent's next action.
//!
//! A password manager opens its menu about 30 ms after a field gets the focus, and Chrome detaches the
//! debugger from a tab as another extension's page starts to load in it. An action sent in that time is cut
//! in the middle and never sent again (SR-35), so `act` lets the menu come first: the detach then meets a
//! read, which `cdp` runs again once it has re-attached the page and the menu is gone. Only in a hidden agent
//! window: the menus of a tab the owner can see are theirs, and a re-attach leaves them alone.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use phantab_cdp::FrameId;
use serde_json::Value;
use tokio::time::Instant;

use super::Engine;
use super::ops::{HANDED_OVER, arg, arg_str, text_to};
use super::read::poll_actionable;
use super::record::Rec;
use super::recover::Failed;
use crate::engine_api::{EngineError, EngineResult};
use crate::util::js_string;

/// How long a menu gets to start loading. Bitwarden's takes 23 to 50 ms, the longer ones while it is locked.
const MENU_OPENS: Duration = Duration::from_millis(80);

/// How long the page gets to answer that it is still attached. One busy with what the last action started
/// is left to the action's own limits.
const ANSWERS: Duration = Duration::from_secs(1);

/// Whether an action can leave the focus in a field phantab did not put it in: a press on the page, a key
/// that moves on or sends a form, and every page load (an autofocus).
fn may_move_focus(action: &str, args: &Value) -> bool {
    match action {
        "click" | "click_xy" | "navigate" | "back" | "forward" | "reload" => true,
        "press" => {
            let keys = arg_str(args, "key").unwrap_or_default();
            matches!(keys.rsplit('+').next().map(str::trim), Some("Tab" | "Enter"))
        }
        _ => false,
    }
}

impl Engine {
    /// Notes that `action`, which has just been done, may have moved the focus.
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
        if action == "dialog" || action == "fill" || !r.hidden_workspace() {
            return Ok(());
        }
        let Some(moved) = r.lock().focus_moved.take() else { return Ok(()) };
        tokio::time::sleep_until(moved + MENU_OPENS).await;
        let generation = r.lock().generation;
        let read = self
            .cdp(r, None, |p, _| async move {
                match tokio::time::timeout(ANSWERS, p.evaluate_measure("() => true")).await {
                    Ok(answer) => answer.map(drop).map_err(Failed::from),
                    Err(_) => Ok(()),
                }
            })
            .await;
        Self::go_on(r, generation, read)
    }

    /// Before a fill: waits for its field, gives it the focus, and lets a menu open and go before anything is
    /// typed. Answers the field's frame, for `Page::fill_focused_in`; `None` leaves the whole fill to the
    /// action (a field that is not typed in opens no menu).
    ///
    /// The field gets the focus once, however often the read runs: a page that answers it by moving the focus
    /// on, as a search box that opens a dialog does, would do so again.
    pub(super) async fn focus_first(&self, r: &Arc<Rec>, args: &Value) -> EngineResult<Option<FrameId>> {
        if !r.hidden_workspace() || text_to(args, "fill").is_err() {
            return Ok(None);
        }
        r.lock().focus_moved = None;
        let selector = js_string(arg(args, "selector"));
        let focused: Arc<OnceLock<(FrameId, Instant)>> = Arc::default();
        let generation = r.lock().generation;
        let read = self
            .cdp(r, None, |p, signal| {
                let (selector, focused) = (selector.clone(), Arc::clone(&focused));
                async move {
                    if focused.get().is_none() {
                        let within = Duration::from_secs(10);
                        let frame = poll_actionable(&p, &selector, within, Some(&signal), true).await?;
                        if !p.focus_field_in(&frame, &selector).await? {
                            return Ok(());
                        }
                        let _ = focused.set((frame, Instant::now()));
                    }
                    if let Some((frame, at)) = focused.get() {
                        tokio::time::sleep_until(*at + MENU_OPENS).await;
                        p.focus_left(frame, &selector).await?;
                    }
                    Ok::<_, Failed>(())
                }
            })
            .await;
        Self::go_on(r, generation, read)?;
        Ok(focused.get().map(|(frame, _)| frame.clone()))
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
        for action in ["click", "click_xy", "navigate", "back", "forward", "reload"] {
            assert!(may_move_focus(action, &json!({})), "{action}");
        }
        for (key, moves) in
            [("Tab", true), ("Shift+Tab", true), ("Enter", true), ("a", false), ("Control+A", false)]
        {
            assert_eq!(may_move_focus("press", &json!({ "key": key })), moves, "{key}");
        }
        for action in ["type", "fill", "scroll", "hover", "select", "dialog"] {
            assert!(!may_move_focus(action, &json!({})), "{action}");
        }
    }
}
