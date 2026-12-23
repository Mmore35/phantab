//! The `guardrails` setting in `config.json` (`docs/GUARDRAILS.md`): how much Phantab itself holds an
//! agent back. Phantab acts as the owner, so by default it runs at parity: the agent gets the access
//! the owner has, and the owner's own guardrails (his agent's rules and approvals) do the holding back.
//!
//! The protections he never feels are not guardrails and hold in every mode: secrets never reach a
//! result, log or service-written file, the vault session stays tied to Phantab's own program, and the
//! service stays on loopback behind its token.

use std::sync::Arc;
use std::time::Duration;

use phantab_cdp::Arg;
use serde_json::Value;

use super::Engine;
use super::ops::shadow_point;
use super::read::poll_actionable;
use super::record::Rec;
use crate::engine_api::{EngineError, EngineResult};
use crate::runtime::Config;
use crate::signin::SignInRecord;
use crate::util::{js_string, truthy};

/// The sensitive-set check: which of the three kinds a control is, or `null`. It returns only that
/// word, never the page's text (SR-32). Its arguments are how the control is found and where: `point`
/// x, y; `focus`; a selector; or `node` and the element itself, `browser_act`'s follow
/// ([`Engine::confirm_node`]).
pub(super) const SENSITIVE: &str = include_str!("../page_js/sensitive.js");

/// `config.json`'s `guardrails`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guardrails {
    /// `"parity"`, the default when the key is absent: no Phantab guardrail at all. The agent gets the
    /// access the owner has, and the agent's own setup owns the guardrails. `"none"`, this mode's first
    /// name, still reads as parity, so a config written with it keeps working.
    Parity,
    /// `"light"`: only the sensitive-set confirmation.
    Light,
    /// `"full"`: light, plus every guardrail Phantab had before (the sign-in limits and stops, the
    /// owner's handback before `resume`, confirmation before recovering an orphaned handoff).
    Full,
}

impl Guardrails {
    /// Any other value counts as `full`, so a mistyped setting never loosens anything.
    pub(crate) fn of(config: &Config) -> Self {
        match config.other.get("guardrails") {
            None | Some(Value::Null) => Self::Parity,
            Some(Value::String(s)) if s == "parity" || s == "none" => Self::Parity,
            Some(Value::String(s)) if s == "light" => Self::Light,
            Some(_) => Self::Full,
        }
    }

    /// Whether a sensitive-set action waits for `ownerConfirmed`.
    pub(crate) fn confirms(self) -> bool {
        self != Self::Parity
    }

    pub(crate) fn full(self) -> bool {
        self == Self::Full
    }
}

/// `config.json`'s `siteLock` (`docs/GUARDRAILS.md` § Kept in every mode: not guardrails): whether one
/// agent's page on a site holds the site against every other page's writes. Not a guardrail; it is read
/// here, beside the one setting that is, so both are said and read the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SiteLock {
    /// `"shared"`, the default when the key is absent: pages on one site write side by side, whoever
    /// holds them and whether or not one is handed to the owner. Only a handed-over page refuses agent
    /// writes, and only to itself.
    Shared,
    /// `"exclusive"`: one writer per site, as before the setting. Another agent's page on the site, or any
    /// page on it handed to the owner, holds the site for changes.
    Exclusive,
}

impl SiteLock {
    /// Any other value counts as `exclusive`, so a mistyped setting never loosens anything.
    pub(crate) fn of(config: &Config) -> Self {
        match config.other.get("siteLock") {
            None | Some(Value::Null) => Self::Shared,
            Some(Value::String(s)) if s == "shared" => Self::Shared,
            Some(_) => Self::Exclusive,
        }
    }
}

/// The password kind's name, which a form `browser_sign_up` filled is never asked about.
const PASSWORD_CHANGE: &str = "a password or two-factor change";

/// What the refusal calls each kind. The agent sees only this, never the control's own text.
fn kind(word: &str) -> Option<&'static str> {
    match word {
        "payment" => Some("a payment or checkout"),
        "password" => Some(PASSWORD_CHANGE),
        "delete" => Some("deleting an account or vault items"),
        _ => None,
    }
}

/// The sensitive-set refusal for what `SENSITIVE` answered (`word`), or `None` to let the step through: a
/// step `confirm_first` cannot see ahead, such as `select`'s click on a combobox option it finds only
/// once it has typed, asks here with the same words. `signing_up` lets a password kind through, as
/// [`Engine::confirm_first`] does for a form `browser_sign_up` filled.
pub(super) fn confirm_message(word: &str, signing_up: bool) -> Option<String> {
    let what = kind(word)?;
    (!(what == PASSWORD_CHANGE && signing_up)).then(|| {
        format!(
            "Confirm first: this looks like {what}. Ask the owner, and only once they approve it, repeat the same act with ownerConfirmed true."
        )
    })
}

/// The steps asked about whatever the page holds: an upload sends a file from this computer to the site,
/// and accepting a dialog answers yes to what the page asks (a deletion, a payment, leaving unsaved work).
/// Dismissing one is free: it is what phantab does with a confirm or prompt anyway.
fn asks_always(action: &str, args: &Value) -> Option<&'static str> {
    match action {
        "upload" => Some("this sends a file from this computer to the site"),
        "dialog" if args.get("answer").and_then(Value::as_str) == Some("accept") => Some(
            "this accepts the page's next dialog, which says yes to what it asks (a deletion, a payment, leaving unsaved work)",
        ),
        _ => None,
    }
}

/// Each ask of the sensitive-set check a step makes, or `None` for a step it does not check.
fn hows(action: &str, args: &Value) -> Option<Vec<Vec<Value>>> {
    let num = |k: &str| args.get(k).and_then(Value::as_f64).filter(|n| n.is_finite());
    let string = |k: &str| js_string(args.get(k).filter(|v| !v.is_null()));
    let point = |x: &str, y: &str| Some(vec![vec!["point".into(), num(x)?.into(), num(y)?.into()]]);
    match action {
        "click" => Some(vec![vec!["selector".into(), string("selector").into()]]),
        "drag" => Some(vec![vec!["selector".into(), string("to").into()]]),
        "click_xy" => point("x", "y"),
        "drag_xy" => point("toX", "toY"),
        // The page must see the same key value for every spelling of Enter or Space.
        "press" => {
            let key = phantab_cdp::combo_key_value(&string("key"))?;
            matches!(key.as_str(), "Enter" | " ").then(|| vec![vec!["focus".into(), key.into()]])
        }
        // Typed text presses Enter for each line break in it and Space for each space, as `press`
        // would, so it is checked as a press of each it holds.
        "type" => {
            let text = string("text");
            let mut keys = Vec::new();
            if text.contains(['\n', '\r']) {
                keys.push(vec!["focus".into(), "Enter".into()]);
            }
            if text.contains(' ') {
                keys.push(vec!["focus".into(), " ".into()]);
            }
            (!keys.is_empty()).then_some(keys)
        }
        _ => None,
    }
}

/// The refusal for going back, forward or reloading onto a page a form sent: loading it again can
/// send the form again (an order, a payment). Phantab reads the tab's history to tell.
const RESEND: &str = "Confirm first: this loads a page a form sent, and loading it again may send the form again. Ask the owner, and only once they approve it, repeat the same act with ownerConfirmed true.";

impl Engine {
    pub(crate) fn guardrails(&self) -> Guardrails {
        Guardrails::of(&self.setup.config)
    }

    pub(crate) fn site_lock(&self) -> SiteLock {
        SiteLock::of(&self.setup.config)
    }

    /// The sensitive-set confirmation, in `light` and `full`: a click, `click_xy` or press of Enter or
    /// Space (or `type` of text with a line break or a space, which press Enter or Space) on a control
    /// that reads as a payment or checkout, a password or two-factor change, or deleting an account or
    /// vault items is refused until the agent repeats it with `ownerConfirmed` true, which it sets only
    /// once the owner has approved that step in chat. It is the same `ownerConfirmed` that `resume` takes.
    /// A drop is checked at its target (`drag`'s `to`, `drag_xy`'s drop point) and a key combination by
    /// its last key. Every `upload` and every `dialog` accept is asked about whatever the page reads as
    /// ([`asks_always`]), and so is a `back`, `forward` or `reload` onto a `form_submit` entry
    /// ([`Self::confirm_resend`]).
    ///
    /// It reads only, and runs before the act. A page that cannot be read lets the act through: this is
    /// the light check by design, a prompt for the owner's word, not a wall (a cross-origin frame's own
    /// buttons are not read either; see `docs/GUARDRAILS.md` § Gaps). A click by selector is checked in
    /// the frame its element was found in (`read::poll_actionable`), which may be a website frame; the
    /// act's own wait answers that frame again and the act presses the element there.
    ///
    /// # Errors
    /// The refusal; or, for `click` and `drag`, the selector's wait failing exactly as the act's own would.
    pub(crate) async fn confirm_first(&self, r: &Arc<Rec>, args: &Value, action: &str) -> EngineResult<()> {
        if !self.guardrails().confirms() || args.get("ownerConfirmed").is_some_and(truthy) {
            return Ok(());
        }
        if let Some(what) = asks_always(action, args) {
            return Err(EngineError(format!(
                "Confirm first: {what}. Ask the owner, and only once they approve it, repeat the same act with ownerConfirmed true."
            )));
        }
        if ["back", "forward", "reload"].contains(&action) {
            return self.confirm_resend(r, action).await;
        }
        let selector = js_string(args.get("selector").filter(|v| !v.is_null()));
        let Some(hows) = hows(action, args) else { return Ok(()) };
        // A drag is checked where it drops: the element under `to` in the frame `selector` was found in.
        let waits = matches!(action, "click" | "drag");
        let asked = self
            .cdp(r, None, |p, signal| {
                let (mut hows, selector) = (hows.clone(), selector.clone());
                async move {
                    let Ok(mut frame) = p.main_frame() else { return Ok(None) };
                    if waits {
                        let waited =
                            poll_actionable(&p, &selector, Duration::from_secs(10), Some(&signal), false)
                                .await;
                        match waited.map_err(EngineError::from) {
                            // The element's own frame, the one the act's own wait answers and acts in.
                            Ok(found) => frame = found,
                            // The act clicks an element only an open shadow root has at its point, so that
                            // point is what is checked.
                            Err(e) => {
                                let Some((x, y)) = shadow_point(&e.0).filter(|_| action == "click") else {
                                    return Err(e);
                                };
                                hows = vec![vec!["point".into(), x.into(), y.into()]];
                            }
                        }
                    }
                    for how in hows {
                        let said =
                            p.evaluate(&frame, SENSITIVE, how.into_iter().map(Arg::Value).collect()).await;
                        if let Some(what) = said.ok().and_then(|v| v.as_str().and_then(kind)) {
                            return Ok(Some(what));
                        }
                    }
                    // `cdp` takes any error that becomes a `Failed`; the waits here answer `EngineError`.
                    Ok::<_, EngineError>(None)
                }
            })
            .await?;
        confirmed(r, asked)
    }

    /// `browser_act`'s follow: [`Self::confirm_first`] for a `click_xy` that presses the element a follow
    /// snapshot bound, asked of that element itself in its own frame, then of each `<iframe>` around it
    /// (a frame titled `PayPal` is a payment, as a plain `click_xy` onto it is), inside the same CDP call
    /// that then presses it, so the check and the press are about one element. `ownerConfirmed` waives
    /// only this check, never follow's own that the element is still the control the agent saw. A page
    /// that cannot answer lets the act through, as `confirm_first` does.
    ///
    /// # Errors
    /// The refusal.
    pub(super) async fn confirm_node(
        &self,
        r: &Arc<Rec>,
        args: &Value,
        page: &phantab_cdp::Page,
        el: &phantab_cdp::JsHandle,
    ) -> EngineResult<()> {
        if !self.guardrails().confirms() || args.get("ownerConfirmed").is_some_and(truthy) {
            return Ok(());
        }
        let said =
            page.evaluate(el.frame(), SENSITIVE, vec![Arg::Value("node".into()), Arg::Handle(el)]).await;
        let mut asked = said.ok().and_then(|v| v.as_str().and_then(kind));
        if asked.is_none() {
            // Each frame element is the first argument of its own call.
            let around = format!("(el) => ({SENSITIVE})('node', el)");
            let said = page.frame_elements_first(el.frame(), &around).await;
            asked = said.ok().flatten().and_then(|v| v.as_str().and_then(kind));
        }
        confirmed(r, asked)
    }

    /// `back`, `forward` or `reload` onto an entry Chrome marks `form_submit` is refused ([`RESEND`]). A
    /// history that cannot be read lets the step through, as the sensitive-set check does; the step
    /// itself then says what is wrong.
    async fn confirm_resend(&self, r: &Arc<Rec>, action: &str) -> EngineResult<()> {
        let history = self.cdp(r, None, |p, _| async move { p.history().await }).await.ok();
        let Some(h) = history else { return Ok(()) };
        let target = match action {
            "back" => h.current.checked_sub(1),
            "forward" => Some(h.current + 1),
            _ => Some(h.current),
        };
        match target.and_then(|i| h.entries.get(i)) {
            Some(e) if e.transition == "form_submit" => Err(EngineError(RESEND.to_owned())),
            _ => Ok(()),
        }
    }
}

/// The sensitive-set check's answer as an act's: the refusal for a sensitive kind. A form
/// `browser_sign_up` filled (its new password is still on the page) is the sign-up the owner asked for,
/// not a password change: that request was the owner's word for this step.
fn confirmed(r: &Rec, asked: Option<&str>) -> EngineResult<()> {
    match asked {
        Some(what) if what == PASSWORD_CHANGE && r.on_page().is_some() => Ok(()),
        Some(what) => Err(EngineError(format!(
            "Confirm first: this looks like {what}. Ask the owner, and only once they approve it, repeat the same act with ownerConfirmed true."
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn with(value: Option<Value>) -> Config {
        let mut c = Config::default();
        if let Some(v) = value {
            c.other.insert("guardrails".to_owned(), v);
        }
        c
    }

    #[test]
    fn parity_by_default_and_full_for_anything_unknown() {
        assert_eq!(Guardrails::of(&with(None)), Guardrails::Parity);
        assert_eq!(Guardrails::of(&with(Some(Value::Null))), Guardrails::Parity);
        assert_eq!(Guardrails::of(&with(Some(json!("parity")))), Guardrails::Parity);
        assert_eq!(Guardrails::of(&with(Some(json!("light")))), Guardrails::Light);
        assert_eq!(Guardrails::of(&with(Some(json!("full")))), Guardrails::Full);
        for odd in
            [json!("Parity"), json!("None"), json!("off"), json!(""), json!(false), json!(0), json!({})]
        {
            assert_eq!(Guardrails::of(&with(Some(odd.clone()))), Guardrails::Full, "{odd}");
        }
    }

    /// `"none"` was parity's first name; a config already written with it keeps meaning parity.
    #[test]
    fn none_still_means_parity() {
        assert_eq!(Guardrails::of(&with(Some(json!("none")))), Guardrails::Parity);
    }

    #[test]
    fn a_config_file_carries_the_setting() {
        for mode in ["parity", "none"] {
            let c: Config =
                serde_json::from_value(json!({ "profileDirectory": "Default", "guardrails": mode })).unwrap();
            assert_eq!(Guardrails::of(&c), Guardrails::Parity, "{mode}");
            // An older service keeps the key it does not know when the installer rewrites the file.
            assert_eq!(serde_json::to_value(&c).unwrap()["guardrails"], json!(mode));
        }
    }

    /// `siteLock`: agents share a site unless the config says `exclusive`; anything unknown counts as
    /// `exclusive`, as an unknown `guardrails` counts as `full`.
    #[test]
    fn site_lock_is_shared_by_default_and_exclusive_for_anything_unknown() {
        let lock = |v: Option<Value>| {
            let mut c = Config::default();
            if let Some(v) = v {
                c.other.insert("siteLock".to_owned(), v);
            }
            SiteLock::of(&c)
        };
        assert_eq!(lock(None), SiteLock::Shared);
        assert_eq!(lock(Some(Value::Null)), SiteLock::Shared);
        assert_eq!(lock(Some(json!("shared"))), SiteLock::Shared);
        assert_eq!(lock(Some(json!("exclusive"))), SiteLock::Exclusive);
        for odd in [json!("Shared"), json!("off"), json!(""), json!(false), json!(0), json!({})] {
            assert_eq!(lock(Some(odd.clone())), SiteLock::Exclusive, "{odd}");
        }
        let c: Config =
            serde_json::from_value(json!({ "profileDirectory": "Default", "siteLock": "exclusive" }))
                .unwrap();
        assert_eq!(SiteLock::of(&c), SiteLock::Exclusive);
        assert_eq!(serde_json::to_value(&c).unwrap()["siteLock"], json!("exclusive"));
    }

    #[test]
    fn modes() {
        assert!(!Guardrails::Parity.confirms() && !Guardrails::Parity.full());
        assert!(Guardrails::Light.confirms() && !Guardrails::Light.full());
        assert!(Guardrails::Full.confirms() && Guardrails::Full.full());
    }

    #[test]
    fn equivalent_enter_presses_ask_the_same_question_as_typed_line_breaks() {
        let expected = hows("type", &json!({"text": "\n"}));
        assert_eq!(expected, Some(vec![vec![json!("focus"), json!("Enter")]]));
        for name in ["Enter", "\r", "\n", "NumpadEnter"] {
            for prefix in ["", "Shift+", "Control+Shift+"] {
                let key = format!("{prefix}{name}");
                assert_eq!(hows("press", &json!({"key": key})), expected, "{key:?}");
            }
        }
    }

    #[test]
    fn space_presses_still_check_the_focused_control() {
        for key in [" ", "Space", "Shift+Space"] {
            assert_eq!(hows("press", &json!({"key": key})), Some(vec![vec![json!("focus"), json!(" ")]]));
        }
    }

    #[test]
    fn ordinary_editing_keys_do_not_request_confirmation() {
        for key in ["a", "Control+A", "Shift+Tab", "Backspace", "EnterSomething", "a+Enter"] {
            assert_eq!(hows("press", &json!({"key": key})), None, "{key:?}");
        }
    }

    #[test]
    fn only_the_three_kinds_name_themselves() {
        assert_eq!(kind("payment"), Some("a payment or checkout"));
        assert_eq!(kind("password"), Some("a password or two-factor change"));
        assert_eq!(kind("delete"), Some("deleting an account or vault items"));
        assert_eq!(kind("Pay $40 now"), None);
    }

    /// SR-77: the check asks a page object for nothing a page's markup can shadow. Every property a
    /// document or a form lets an element's `name` or `id` replace is read off a prototype instead
    /// (`E.querySelector.call(f, …)`), so the only member looked up on a page object is a list's `length`.
    /// The real-Chrome lane runs the script on such a page (`engine_chrome.rs`); this keeps a later
    /// edit from adding a direct read where that lane does not run.
    #[test]
    fn the_sensitive_check_asks_page_objects_for_nothing_markup_can_shadow() {
        // The script's own names for page objects, as arrow parameters and locals.
        const PAGE_OBJECTS: &[&str] = &["document", "el", "c", "f", "s"];
        let code = SENSITIVE.as_bytes();
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
        let mut direct = Vec::new();
        for holder in PAGE_OBJECTS {
            let read = format!("{holder}.");
            for (at, _) in SENSITIVE.match_indices(&read) {
                if at > 0 && (word(code[at - 1]) || code[at - 1] == b'.') {
                    continue; // The tail of a longer name, such as `tagOf.call`.
                }
                let member: String =
                    SENSITIVE[at + read.len()..].chars().take_while(char::is_ascii_alphanumeric).collect();
                direct.push(format!("{holder}.{member}"));
            }
        }
        assert_eq!(direct, Vec::<String>::new(), "read these through a prototype");
        // What it reads instead.
        for through in [
            "D.querySelector.call(document,",
            "D.elementFromPoint.call(document,",
            "get(D,'activeElement').call(document)",
            "E.getAttribute.call(",
            "E.closest.call(",
            "E.matches.call(",
            "E.querySelector.call(",
            "E.querySelectorAll.call(",
        ] {
            assert!(SENSITIVE.contains(through), "{through}");
        }
    }
}
