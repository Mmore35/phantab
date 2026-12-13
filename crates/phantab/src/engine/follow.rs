//! `browser_act`'s follow (`docs/GUARDRAILS.md` § Follow): a `click_xy` that presses the exact control a
//! follow snapshot showed at that point, wherever it is now, or stops with nothing pressed.
//!
//! A snapshot with `follow: true` binds each control it shows (`read_frame.js`'s `bind`) in phantab's
//! isolated world of its frame, which the page cannot see and which ends with the frame's document, and
//! answers a `followToken`. The engine keeps, per page, which control each token showed at which x,y
//! ([`Follow`]). An act with that token and one of those points then, in one CDP call: takes the bound
//! element, checks it is still that control (`follow.js`: the same node, the same whole fingerprint,
//! inside the same item with the same whole text), runs the guardrail on that element, and presses it
//! once with the check run again after the pointer moved (`Page::press_followed`). Each point keeps
//! meaning its own token's control, so an x,y from an older follow snapshot never lands on a row a
//! newer read shows there.

use std::sync::Arc;

use phantab_cdp::{Arg, CdpError, ClickError, JsHandle, Page};
use serde_json::{Value, json};

use super::Engine;
use super::read::Bound;
use super::record::Rec;
use super::recover::Failed;
use crate::engine_api::{EngineError, EngineResult};
use crate::page_js::FOLLOW;

/// How many follow tokens a page keeps; an older one is forgotten.
pub(crate) const KEPT: usize = 8;

/// A follow snapshot's token, who took it, on which page generation, and what it bound where.
#[derive(Debug, Clone)]
pub(crate) struct Follow {
    pub(crate) token: String,
    pub(crate) owner: String,
    pub(crate) generation: u64,
    pub(crate) bound: Vec<Bound>,
}

const NOTHING: &str = "Nothing was pressed.";

/// What a token that is not this page's (unknown, forgotten, or from before a reattach) answers.
fn stale() -> EngineError {
    EngineError(format!(
        "follow: that followToken is not one of this page's last {KEPT} follow snapshots (a reattach ends them all). \
         {NOTHING} Take a new snapshot with follow true and act with its followToken."
    ))
}

/// `snapshot`'s `follow`: whether it binds.
pub(super) fn wanted(args: &Value) -> EngineResult<bool> {
    match args.get("follow") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(EngineError("snapshot: follow is true or false.".to_owned())),
    }
}

/// A new follow token: 12 hex characters, unguessable and short.
pub(super) fn new_token() -> EngineResult<String> {
    crate::util::random_hex(6).map_err(|e| EngineError(format!("snapshot: {e}")))
}

/// `follow_click`'s `follow` (`following`): the token, for a `click_xy` (a click with x and y and no
/// selector) only, refused before anything runs for any other step. `act` takes no `follow`: the
/// method is what tells a service from before follow to refuse it ([`EngineMethod::FollowClick`]).
///
/// [`EngineMethod::FollowClick`]: crate::engine_api::EngineMethod::FollowClick
pub(super) fn token_of(args: &Value, action: &str, following: bool) -> EngineResult<Option<String>> {
    let given = args.get("follow").filter(|v| !v.is_null());
    if !following {
        return match given {
            None => Ok(None),
            Some(_) => Err(EngineError("act: follow is sent as follow_click. Nothing was done.".to_owned())),
        };
    }
    match given {
        Some(Value::String(t)) if action == "click_xy" => Ok(Some(t.clone())),
        Some(Value::String(_)) => Err(EngineError(format!(
            "follow: only a click at x and y follows a control (action click with x and y, no selector), not {action}. Nothing was done."
        ))),
        None | Some(_) => Err(EngineError(
            "follow_click: follow is the followToken a snapshot with follow true answered. Nothing was done."
                .to_owned(),
        )),
    }
}

/// Why `follow.js` stopped, as the agent reads it.
fn why(reason: &str, x: i64, y: i64) -> String {
    let what = format!("follow: the control that snapshot showed at {x},{y}");
    let after = "Take a new snapshot with follow true to see the page as it is now.";
    match reason {
        "gone" => format!("{what} is gone from the page (removed or drawn again). {NOTHING} {after}"),
        "changed" => format!(
            "{what} changed (its label, name, id, type or link, a button's caption or its accessible name). {NOTHING} {after}"
        ),
        "disabled" => {
            format!("{what} is disabled, so a press would not do what the snapshot showed. {NOTHING} {after}")
        }
        "state" => format!("{what} is now disabled, or it was switched on or off. {NOTHING} {after}"),
        "item" => format!(
            "{what} is no longer in the same item: the row, card or booking around it changed or it moved into another, so it may now be another one's. {NOTHING} {after}"
        ),
        "ambiguous" => format!(
            "{what} sits beside a look-alike in one parent, so follow cannot tell them apart. {NOTHING} Use a selector."
        ),
        _ => format!(
            "follow: the frame of the control that snapshot showed at {x},{y} has a new document. {NOTHING} {after}"
        ),
    }
}

impl Engine {
    /// Keeps a follow snapshot's token and what it bound, the last [`KEPT`] per page.
    pub(super) fn keep_follow(r: &Rec, token: String, owner: &str, bound: Vec<Bound>) {
        let mut s = r.lock();
        let generation = s.generation;
        s.follows.retain(|f| f.token != token);
        s.follows.push_back(Follow { token, owner: owner.to_owned(), generation, bound });
        while s.follows.len() > KEPT {
            s.follows.pop_front();
        }
    }

    /// `act`'s `click_xy` with `follow`: the control `token`'s snapshot showed at exactly this x,y,
    /// pressed once where it is now, or nothing pressed and why.
    pub(super) async fn follow_click(
        &self,
        r: &Arc<Rec>,
        owner: &str,
        args: &Value,
        token: &str,
    ) -> EngineResult<()> {
        // A whole number past i64 saturates, so it matches no bound control and presses nothing.
        #[allow(clippy::cast_possible_truncation, reason = "only whole numbers get here")]
        let int = |k: &str| {
            args.get(k)
                .and_then(Value::as_f64)
                .filter(|n| n.is_finite() && n.fract() == 0.0)
                .map(|n| n as i64)
                .ok_or_else(|| {
                    EngineError(format!(
                        "follow: {k} is the whole number that snapshot showed. Nothing was pressed."
                    ))
                })
        };
        let (fx, fy) = (int("x")?, int("y")?);
        let at = {
            let s = r.lock();
            let follow = s
                .follows
                .iter()
                .find(|f| f.token == token && f.owner == owner && f.generation == s.generation)
                .ok_or_else(stale)?;
            follow.bound.iter().filter(|b| b.x == fx && b.y == fy).cloned().collect::<Vec<Bound>>()
        };
        let bound = match at.as_slice() {
            [one] => one.clone(),
            [] => {
                return Err(EngineError(format!(
                    "follow: that snapshot showed no control at {fx},{fy}. {NOTHING} Give x and y exactly as it shows them."
                )));
            }
            _ => {
                return Err(EngineError(format!(
                    "follow: that snapshot showed more than one control at {fx},{fy}, so follow cannot tell which. {NOTHING} Use a selector."
                )));
            }
        };
        let token = token.to_owned();
        self.cdp(r, Some("click_xy"), |p, _| {
            let (bound, token) = (bound.clone(), token.clone());
            let r = Arc::clone(r);
            async move {
                let el = p
                    .evaluate_handle(
                        &bound.frame,
                        FOLLOW,
                        vec![
                            Arg::Value(Value::Null),
                            Arg::Value("node".into()),
                            Arg::Value(json!(token)),
                            Arg::Value(json!(bound.index)),
                        ],
                    )
                    .await
                    .map_err(|e| unread(&e, &bound))?;
                if el.is_nullish() {
                    return Err(Failed::Settled(EngineError(why("unbound", bound.x, bound.y))));
                }
                let pressed = self.follow_press(&r, args, &p, &el, &token, &bound).await;
                el.dispose().await;
                pressed
            }
        })
        .await
    }

    /// Checks, guards and presses the bound element `el`.
    async fn follow_press(
        &self,
        r: &Arc<Rec>,
        args: &Value,
        p: &Page,
        el: &JsHandle,
        token: &str,
        bound: &Bound,
    ) -> Result<(), Failed> {
        let check = || async move {
            let said = el
                .evaluate(
                    FOLLOW,
                    vec![
                        Arg::Value("check".into()),
                        Arg::Value(json!(token)),
                        Arg::Value(json!(bound.index)),
                    ],
                )
                .await?;
            match said {
                Value::Null => Ok(()),
                v => Err(CdpError::Other(why(v.as_str().unwrap_or_default(), bound.x, bound.y))),
            }
        };
        if let Err(e) = check().await {
            return Err(stopped(e));
        }
        // ownerConfirmed waives this, never the check above or the one before the press.
        self.confirm_node(r, args, p, el).await.map_err(Failed::Settled)?;
        match p.press_followed(el, check).await {
            Ok(()) => Ok(()),
            Err(ClickError::NotPressed(e)) => Err(stopped(e)),
            Err(ClickError::Pressed(e)) => {
                let page = p.clone();
                super::relay::fire(async move {
                    let _ = page.mouse_reset().await;
                });
                Err(Failed::Settled(EngineError(format!(
                    "follow: the press failed ({e}), but it may still have landed. Screenshot before repeating it."
                ))))
            }
        }
    }
}

/// A failure before the press: follow's own stop as it is, a cover as the click check words it, and
/// anything else with what it means.
fn stopped(e: CdpError) -> Failed {
    match e {
        CdpError::Other(m) if m.starts_with("follow:") => Failed::Settled(EngineError(m)),
        CdpError::Other(m) if m == "the control kept moving" => Failed::Settled(EngineError(format!(
            "follow: the control kept moving. {NOTHING} Wait for the page to settle and try again."
        ))),
        CdpError::Covered(m) => Failed::Settled(EngineError(format!("{m} {NOTHING}"))),
        e => Failed::Unsure(EngineError(format!("follow: {e}. {NOTHING}"))),
    }
}

/// The bound frame could not be asked: it is gone, or the page is navigating.
fn unread(e: &CdpError, bound: &Bound) -> Failed {
    Failed::Unsure(EngineError(format!("{} ({e})", why("unbound", bound.x, bound.y))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follow_is_a_token_for_a_click_at_a_point_only() {
        assert_eq!(token_of(&json!({}), "click", false).unwrap(), None);
        assert!(
            token_of(&json!({"follow": "ab12"}), "click_xy", false).unwrap_err().0.contains("follow_click")
        );
        assert_eq!(token_of(&json!({"follow": "ab12"}), "click_xy", true).unwrap(), Some("ab12".to_owned()));
        assert!(
            token_of(&json!({"follow": "ab12"}), "click", true)
                .unwrap_err()
                .0
                .contains("only a click at x and y")
        );
        assert!(token_of(&json!({"follow": "ab12"}), "fill", true).is_err());
        assert!(token_of(&json!({"follow": true}), "click_xy", true).unwrap_err().0.contains("followToken"));
        assert!(token_of(&json!({}), "click_xy", true).unwrap_err().0.contains("followToken"));
        assert!(!wanted(&json!({})).unwrap());
        assert!(wanted(&json!({"follow": true})).unwrap());
        assert!(wanted(&json!({"follow": "yes"})).is_err());
    }

    #[test]
    fn a_new_token_is_twelve_hex_characters() {
        let (a, b) = (new_token().unwrap(), new_token().unwrap());
        assert_eq!(a.len(), 12);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn every_stop_says_nothing_was_pressed() {
        for reason in ["gone", "changed", "state", "disabled", "item", "ambiguous", "unbound"] {
            assert!(why(reason, 3, 4).contains(NOTHING), "{reason}");
            assert!(why(reason, 3, 4).starts_with("follow:"), "{reason}");
        }
    }
}
