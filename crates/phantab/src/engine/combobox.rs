//! `act`'s `select` on a searchable combobox (React Select and its kind), where the selector names no
//! `<select>`: the step a person takes, done so that it picks exactly the option named or nothing.
//!
//! It takes one editable `<input role=combobox>` that is empty, clicks it, and types the label one key at
//! a time, each only while that field still has the focus. It reads options only from the list the field
//! names as its own (`aria-controls`, else `aria-owns`), waits for that list to settle, and clicks the one
//! option whose name is the label (Unicode-normalised, spaces collapsed, case aside), checked again just
//! before the click. A link or form submit button as the option is refused. It never presses Enter, Escape
//! or a shortcut. Chosen means the field let go of the typed text and shows the label in its own part of the
//! page once more than just before the click; anything else is an error. On a refusal before the option
//! click, it removes what it typed with Backspace, only while the field still has the focus and holds a
//! prefix of that text, so it never deletes what was there before, then takes the focus off the field (by
//! script, no key) so its menu closes; after the click, which may have landed, it touches nothing more. A
//! refusal before select clicked the field (an unfit field, a guardrails question) touches nothing at all:
//! the focus stays where the page had it, so no blur fires the page's validation or autosave.
//! With guardrails on, the field and the option are asked about as a click would be.

use std::time::Duration;

use phantab_cdp::{Arg, FrameId, JsHandle, Page};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::guardrails::{SENSITIVE, confirm_message};
use super::ops::{abortable, unconfirmed};
use super::read::Abort;
use super::recover::Failed;
use super::{PAGE_TEXT_LIMIT, cut};
use crate::engine_api::EngineError;
use crate::page_js::COMBOBOX;

/// The sensitive-set confirmation's part in a combobox select: whether it asks (`light` or `full`, without
/// `ownerConfirmed`), and whether a password kind is the sign-up the owner asked for.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Guard {
    pub asks: bool,
    pub signing_up: bool,
}

/// How often the list is read while it settles, and how long it must stay the same: a single exact match
/// briefly, a list with several or none longer (an async list may still be on its way), and no list at
/// all longest. Past `SETTLE_CAP` it is refused as still changing.
const POLL: Duration = Duration::from_millis(100);
const ONE_STABLE: Duration = Duration::from_millis(300);
const SOME_STABLE: Duration = Duration::from_secs(1);
const NONE_STABLE: Duration = Duration::from_secs(2);
const SETTLE_CAP: Duration = Duration::from_secs(10);
/// How long the click on the field has to put the focus in it, and the click on the option to show.
const FOCUS_WAIT: Duration = Duration::from_millis(300);
const SHOWN_WAIT: Duration = Duration::from_secs(1);

/// What the page said about the field's own list (`combobox.js` `state`).
#[derive(Debug, Default, Clone, PartialEq)]
struct ListState {
    /// `owned`, or `none` (no list tied to the field) or `many` (it names several).
    list: String,
    busy: bool,
    count: u64,
    hits: u64,
    submit: bool,
    names: Vec<String>,
    fp: String,
}

impl ListState {
    fn of(v: &Value) -> Self {
        let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_owned();
        let names = v
            .get("names")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect());
        Self {
            list: s("list"),
            busy: b("busy"),
            count: n("count"),
            hits: n("hits"),
            submit: b("submit"),
            names,
            fp: s("fp"),
        }
    }
}

/// What a settling list says to do next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    Wait,
    Pick,
    Refuse(Why),
}

#[derive(Debug, PartialEq, Eq)]
enum Why {
    NoList(String),
    NoMatch,
    Several(u64),
    Submits,
}

/// The decision on a list that has looked the same for `stable`.
fn settle(s: &ListState, stable: Duration) -> Next {
    if s.list != "owned" {
        return if stable >= NONE_STABLE { Next::Refuse(Why::NoList(s.list.clone())) } else { Next::Wait };
    }
    if s.busy {
        return Next::Wait;
    }
    match s.hits {
        1 if stable >= ONE_STABLE => {
            if s.submit {
                Next::Refuse(Why::Submits)
            } else {
                Next::Pick
            }
        }
        0 if stable >= if s.count > 0 { SOME_STABLE } else { NONE_STABLE } => Next::Refuse(Why::NoMatch),
        n if n > 1 && stable >= SOME_STABLE => Next::Refuse(Why::Several(n)),
        _ => Next::Wait,
    }
}

/// What the field showed after the click (`combobox.js` `evidence`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Shown {
    stale: bool,
    empty: bool,
    count: u64,
}

impl Shown {
    fn of(v: &Value) -> Self {
        let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        Self {
            // An answer that is not the field's own reads as a field that went away.
            stale: v.get("stale").and_then(Value::as_bool).unwrap_or(true),
            empty: b("empty"),
            count: v.get("count").and_then(Value::as_u64).unwrap_or(0),
        }
    }
}

/// Whether the click chose the option: the same field let go of the typed text and shows the label as a
/// line of its own part of the page once more than just before the click. Only that rise is the choice: a
/// hint or an earlier value already showing the label proves nothing, so a widget that ignored the click
/// but cleared the query and closed is unconfirmed, and so is a widget that kept showing its value while
/// the query was typed and was given the same value again. Typed text left in the field is never a choice.
fn chosen(before: Shown, after: Shown) -> bool {
    !after.stale && after.empty && after.count > before.count
}

/// The text typed for `label`: one line, its spaces collapsed. A label with a line break, tab or other
/// control character is refused, as typing it would press Enter or Tab.
fn typed_for(label: &str) -> Result<String, &'static str> {
    if label.chars().any(char::is_control) {
        return Err(
            "a combobox option is named on one line; this label holds a line break or other control character",
        );
    }
    let typed = label.split_whitespace().collect::<Vec<_>>().join(" ");
    if typed.is_empty() {
        return Err("give the name of the option to choose");
    }
    Ok(typed)
}

/// Whether one Backspace removes only what phantab typed: the field holds a non-empty prefix of it.
fn may_erase(value: &str, typed: &str) -> bool {
    !value.is_empty() && typed.starts_with(value)
}

/// What a `check` word means, in the refusal.
fn unfit(word: &str) -> &'static str {
    match word {
        "shadow" => "a combobox inside a shadow root is not supported; click and type it instead",
        "sensitive" => {
            "it reads as a password, payment card or one-time code field, which select does not type into"
        }
        "not-text" => "its input is not a text or search field",
        "disabled" => "it is disabled",
        "read-only" => "it is read-only",
        "hidden" => "it is not shown",
        "not-empty" => {
            "it already holds typed text, which select would not delete; clear it first, or choose with click and type"
        }
        _ => {
            "it is not a <select>, nor an <input role=combobox> to type in (select a combobox by its text input; any other widget is chosen with click and type)"
        }
    }
}

/// `select` of `label` on `selector`'s element in `frame`, which is not a `<select>`.
pub(super) async fn choose(
    p: &Page,
    frame: &FrameId,
    selector: &str,
    label: &str,
    guard: Guard,
    signal: &Abort,
    what: &str,
) -> Result<(), Failed> {
    let refuse = |why: &str| Failed::Settled(EngineError(format!("{selector}: {why}")));
    let typed = typed_for(label).map_err(refuse)?;
    let said = |e: EngineError| Failed::from(unconfirmed(e, what));
    let count =
        abortable(signal, p.evaluate(frame, COMBOBOX, vals(&[Value::Null, json!("count"), json!(selector)])))
            .await
            .map_err(said)?;
    match count.as_u64() {
        Some(1) => {}
        // The wait found it, so it is in an open shadow root, which the page's own selectors never reach.
        Some(0) | None => return Err(refuse(unfit("shadow"))),
        Some(n) => {
            return Err(refuse(&format!(
                "the selector matches {n} elements; name the one combobox to choose in"
            )));
        }
    }
    let Some(field) = abortable(signal, p.query_selector_in(frame, selector)).await.map_err(said)? else {
        return Err(refuse("the combobox was removed before select could use it"));
    };
    let mut run = Run {
        p,
        frame,
        field: &field,
        selector,
        label,
        typed: &typed,
        guard,
        signal,
        what,
        sent: 0,
        clicked: false,
    };
    let done = run.go().await;
    let done = match done {
        Err(Stop::Refused(why)) => {
            let tail = run.clean_up().await;
            Err(Failed::Settled(EngineError(format!("{selector}: {why}.{tail}"))))
        }
        // The guardrails' question stands as `confirm_first` words it, so it reads as every other one does.
        Err(Stop::Ask(ask)) => Err(Failed::Settled(EngineError(format!("{ask}{}", run.clean_up().await)))),
        Err(Stop::Failed(f)) => Err(f),
        Ok(()) => Ok(()),
    };
    field.dispose().await;
    done
}

fn vals(v: &[Value]) -> Vec<Arg<'static>> {
    v.iter().cloned().map(Arg::Value).collect()
}

/// How a run stopped: a refusal or the guardrails' question, after either of which what was typed is
/// removed, or a failure of the page call.
enum Stop {
    Refused(String),
    Ask(String),
    Failed(Failed),
}

impl From<Failed> for Stop {
    fn from(f: Failed) -> Self {
        Stop::Failed(f)
    }
}

struct Run<'a> {
    p: &'a Page,
    frame: &'a FrameId,
    field: &'a JsHandle,
    selector: &'a str,
    label: &'a str,
    typed: &'a str,
    guard: Guard,
    signal: &'a Abort,
    what: &'a str,
    /// The characters typed so far, the most Backspace may remove.
    sent: usize,
    /// Whether select has clicked the field: before that, a refusal leaves the page as it was.
    clicked: bool,
}

impl Run<'_> {
    fn said(&self, e: EngineError) -> Failed {
        Failed::from(unconfirmed(e, self.what))
    }

    async fn ask(&self, args: &[Value]) -> Result<Value, Failed> {
        abortable(self.signal, self.field.evaluate(COMBOBOX, vals(args))).await.map_err(|e| self.said(e))
    }

    async fn focused(&self) -> bool {
        self.ask(&[json!("focus")]).await.ok().and_then(|v| v.as_bool()) == Some(true)
    }

    /// The sensitive-set check of `how` (`["selector", s]` or `["point", x, y]`): the refusal, if any. A page
    /// that cannot be read lets the step through, as `confirm_first` does.
    async fn sensitive(&self, how: Vec<Value>) -> Option<String> {
        if !self.guard.asks {
            return None;
        }
        let said = self.p.evaluate(self.frame, SENSITIVE, how.into_iter().map(Arg::Value).collect()).await;
        said.ok().and_then(|v| v.as_str().and_then(|w| confirm_message(w, self.guard.signing_up)))
    }

    async fn go(&mut self) -> Result<(), Stop> {
        let check = self.ask(&[json!("check")]).await?;
        if let Some(word) = check.as_str() {
            return Err(Stop::Refused(unfit(word).to_owned()));
        }
        if let Some(ask) = self.sensitive(vec![json!("selector"), json!(self.selector)]).await {
            return Err(Stop::Ask(ask));
        }
        self.clicked = true;
        abortable(self.signal, self.p.click_element(self.field)).await.map_err(|e| self.said(e))?;
        let start = Instant::now();
        while !self.focused().await {
            if start.elapsed() >= FOCUS_WAIT {
                return Err(Stop::Refused(
                    "clicking the combobox did not put the focus in it, so nothing was typed".to_owned(),
                ));
            }
            tokio::time::sleep(POLL / 2).await;
        }
        let mut buf = [0u8; 4];
        for c in self.typed.chars() {
            if !self.focused().await {
                return Err(Stop::Refused(format!(
                    "the focus left the combobox while select typed its label, so it stopped after {} of {} characters",
                    self.sent,
                    self.typed.chars().count()
                )));
            }
            self.sent += 1;
            abortable(self.signal, self.p.type_text(c.encode_utf8(&mut buf)))
                .await
                .map_err(|e| self.said(e))?;
        }
        self.settle().await?;
        let option = abortable(
            self.signal,
            self.field.evaluate_handle(COMBOBOX, vals(&[json!("option"), json!(self.label)])),
        )
        .await
        .map_err(|e| self.said(e))?;
        let picked = self.pick(&option).await;
        option.dispose().await;
        picked
    }

    /// Reads the field's list until it settles on one option named the label, or refuses.
    async fn settle(&self) -> Result<(), Stop> {
        let start = Instant::now();
        let (mut last, mut since) = (String::new(), Instant::now());
        loop {
            let state = ListState::of(&self.ask(&[json!("state"), json!(self.label)]).await?);
            if state.fp != last {
                (last, since) = (state.fp.clone(), Instant::now());
            }
            match settle(&state, since.elapsed()) {
                Next::Pick => return Ok(()),
                Next::Refuse(why) => return Err(Stop::Refused(self.why(&why, &state))),
                Next::Wait if start.elapsed() >= SETTLE_CAP => {
                    return Err(Stop::Refused(
                        "its options were still changing or loading after 10 s".to_owned(),
                    ));
                }
                Next::Wait => tokio::time::sleep(POLL).await,
            }
        }
    }

    fn why(&self, why: &Why, s: &ListState) -> String {
        let label = cut(self.label, PAGE_TEXT_LIMIT);
        match why {
            Why::NoList(how) => format!(
                "its options are not tied to it ({}), so select cannot tell its list from any other; choose with click and type",
                if how == "many" {
                    "it names several lists, or an id more than one element has"
                } else {
                    "no aria-controls or aria-owns names a role=listbox"
                }
            ),
            Why::NoMatch => {
                let named: Vec<String> = s.names.iter().map(|n| format!("{n:?}")).collect();
                if named.is_empty() {
                    format!("no option is named {label:?}; typing it showed no options")
                } else {
                    format!(
                        "no option is named {label:?}; typing it showed {}",
                        cut(&named.join(", "), PAGE_TEXT_LIMIT)
                    )
                }
            }
            Why::Several(n) => format!(
                "{n} options are named {label:?}, so select cannot tell which is meant; choose with click instead"
            ),
            Why::Submits => format!(
                "the option named {label:?} is a link or a form's submit button, which may leave or send the page; click it if that is meant"
            ),
        }
    }

    async fn pick(&self, option: &JsHandle) -> Result<(), Stop> {
        if option.is_nullish() {
            return Err(Stop::Refused(
                "its options changed as select was about to choose; nothing was chosen".to_owned(),
            ));
        }
        self.recheck(option).await?;
        let point = abortable(
            self.signal,
            self.field.evaluate(
                COMBOBOX,
                vec![Arg::Value(json!("point")), Arg::Value(Value::Null), Arg::Handle(option)],
            ),
        )
        .await
        .map_err(|e| self.said(e))?;
        if let (Some(x), Some(y)) =
            (point.get(0).and_then(Value::as_f64), point.get(1).and_then(Value::as_f64))
            && let Some(ask) = self.sensitive(vec![json!("point"), json!(x), json!(y)]).await
        {
            return Err(Stop::Ask(ask));
        }
        let before = Shown::of(&self.ask(&[json!("evidence"), json!(self.label)]).await?);
        self.recheck(option).await?;
        abortable(self.signal, self.p.click_element(option)).await.map_err(|e| self.said(e))?;
        let start = Instant::now();
        loop {
            let after = Shown::of(&self.ask(&[json!("evidence"), json!(self.label)]).await?);
            if chosen(before, after) {
                return Ok(());
            }
            if after.stale {
                return Err(Stop::Failed(Failed::Settled(EngineError(format!(
                    "{}: the combobox was replaced after select clicked the option named {:?}; snapshot to see what it shows before repeating it",
                    self.selector,
                    cut(self.label, PAGE_TEXT_LIMIT)
                )))));
            }
            if start.elapsed() >= SHOWN_WAIT {
                // The click may have landed, so nothing is erased: the refusal says what the field holds.
                let tail = if after.empty {
                    ""
                } else {
                    " What select typed is still in the field; clear it before choosing again."
                };
                return Err(Stop::Failed(Failed::Settled(EngineError(format!(
                    "{}: select clicked the option named {:?}, but the combobox does not show it as chosen (it may not have taken the click); snapshot before repeating it.{tail}",
                    self.selector,
                    cut(self.label, PAGE_TEXT_LIMIT)
                )))));
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The option is still the one exact, enabled match in the field's own list, nothing that sends a form,
    /// and the field still has the focus.
    async fn recheck(&self, option: &JsHandle) -> Result<(), Stop> {
        let v = abortable(
            self.signal,
            self.field.evaluate(
                COMBOBOX,
                vec![Arg::Value(json!("recheck")), Arg::Value(json!(self.label)), Arg::Handle(option)],
            ),
        )
        .await
        .map_err(|e| self.said(e))?;
        match v.as_str() {
            None => Ok(()),
            Some("submit") => Err(Stop::Refused(self.why(&Why::Submits, &ListState::default()))),
            Some("focus") => Err(Stop::Refused(
                "the focus left the combobox before select clicked the option; nothing was chosen".to_owned(),
            )),
            Some(_) => Err(Stop::Refused(
                "its options changed as select was about to choose; nothing was chosen".to_owned(),
            )),
        }
    }

    /// Removes what was typed, and says how that went (a sentence led by a space, or nothing if nothing was
    /// typed): one Backspace per character sent at most, each only while the field has the focus and holds
    /// a prefix of the typed text, so nothing that was there before, and no chosen value or chip (Backspace
    /// in an empty field removes one), is deleted. Then the focus is taken off the field if it is still there.
    /// Before select clicked the field it does nothing: the page's focus and the field are as they were.
    async fn clean_up(&self) -> &'static str {
        if !self.clicked {
            return "";
        }
        let mut left = self.sent;
        while left > 0 {
            if !self.focused().await {
                break;
            }
            let value = self.ask(&[json!("value")]).await.ok();
            let Some(value) = value.as_ref().and_then(Value::as_str) else { break };
            if !may_erase(value, self.typed) {
                break;
            }
            if abortable(self.signal, self.p.key_press("Backspace")).await.is_err() {
                break;
            }
            left -= 1;
        }
        // Leave the field as a person who gives up would: the focus taken off it (no key pressed), which
        // closes its menu, so the menu covers no field the next step clicks.
        let _ = self.ask(&[json!("blur")]).await;
        let rest = self.ask(&[json!("value")]).await.ok();
        let typed_left = self.sent > 0
            && rest
                .as_ref()
                .and_then(Value::as_str)
                .is_none_or(|v| !v.is_empty() && self.typed.starts_with(v));
        if self.sent == 0 {
            ""
        } else if typed_left {
            " Some of the text select typed may still be in the field."
        } else {
            " What select typed was removed."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(hits: u64, count: u64) -> ListState {
        ListState { list: "owned".to_owned(), hits, count, ..ListState::default() }
    }

    /// One exact match is chosen once the list has held still briefly; several, or none, only after
    /// longer, as an async list may still be on its way; a list not tied to the field, longest; a busy list
    /// never.
    #[test]
    fn a_list_settles_on_one_exact_match_or_is_refused() {
        let ms = Duration::from_millis;
        assert_eq!(settle(&list(1, 3), ms(200)), Next::Wait);
        assert_eq!(settle(&list(1, 3), ms(300)), Next::Pick);
        assert_eq!(settle(&ListState { submit: true, ..list(1, 1) }, ms(300)), Next::Refuse(Why::Submits));
        assert_eq!(settle(&list(2, 3), ms(900)), Next::Wait);
        assert_eq!(settle(&list(2, 3), ms(1000)), Next::Refuse(Why::Several(2)));
        assert_eq!(settle(&list(0, 3), ms(1000)), Next::Refuse(Why::NoMatch));
        assert_eq!(settle(&list(0, 0), ms(1000)), Next::Wait);
        assert_eq!(settle(&list(0, 0), ms(2000)), Next::Refuse(Why::NoMatch));
        assert_eq!(settle(&ListState { busy: true, ..list(1, 1) }, ms(5000)), Next::Wait);
        let none = ListState { list: "none".to_owned(), ..ListState::default() };
        assert_eq!(settle(&none, ms(1500)), Next::Wait);
        assert_eq!(settle(&none, ms(2000)), Next::Refuse(Why::NoList("none".to_owned())));
    }

    /// Chosen is the field emptied of the typed text and showing the label once more than just before the
    /// click. Typed text left in the field, or a list that merely closed, is never a choice.
    #[test]
    fn chosen_needs_the_query_gone_and_the_label_shown_once_more() {
        let shown = |empty, count| Shown { stale: false, empty, count };
        assert!(chosen(shown(false, 0), shown(true, 1)));
        assert!(chosen(shown(false, 1), shown(true, 2)), "a further value, or the label beside a hint");
        assert!(
            !chosen(shown(false, 1), shown(true, 1)),
            "a hint already showed it: the click proves nothing"
        );
        assert!(!chosen(shown(false, 0), shown(false, 1)), "the query is still typed");
        assert!(!chosen(shown(false, 0), shown(true, 0)), "the label is not shown");
        assert!(!chosen(shown(false, 0), Shown { stale: true, ..shown(true, 1) }));
        assert!(Shown::of(&json!(null)).stale);
    }

    #[test]
    fn a_label_is_typed_on_one_line() {
        assert_eq!(typed_for("  New   York ").unwrap(), "New York");
        assert!(typed_for("Yes\n").is_err());
        assert!(typed_for("a\tb").is_err());
        assert!(typed_for("   ").is_err());
    }

    /// Backspace only removes the typed text: never in an empty field (where it deletes a chosen value), and
    /// never once the field holds anything that is not a prefix of what was typed.
    #[test]
    fn only_a_prefix_of_the_typed_text_is_erased() {
        assert!(may_erase("New Yo", "New York"));
        assert!(may_erase("New York", "New York"));
        assert!(!may_erase("", "New York"));
        assert!(!may_erase("Old New Yo", "New York"));
        assert!(!may_erase("New York City", "New York"));
    }

    /// SR-34: `combobox.js` asks a page object for nothing its markup can shadow (`<input name=form>`, `<img
    /// name=getElementById>`): every element, list and document is read through a prototype's method or
    /// getter (`E.getAttribute.call(el, …)`), as `sensitive.js` is (`guardrails` tests).
    #[test]
    fn the_combobox_script_asks_page_objects_for_nothing_markup_can_shadow() {
        // The script's own names for page objects, as arrow parameters and locals. Its lists (`all`, `os`,
        // `hit`, `h`) are arrays it made itself (`qsa` spreads each into one), which markup cannot touch.
        const PAGE_OBJECTS: &[&str] = &["el", "doc", "document", "l", "o", "b", "e", "p", "r", "x"];
        let code = COMBOBOX.as_bytes();
        let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
        let mut direct = Vec::new();
        for holder in PAGE_OBJECTS {
            let read = format!("{holder}.");
            for (at, _) in COMBOBOX.match_indices(&read) {
                if at > 0 && (word(code[at - 1]) || code[at - 1] == b'.') {
                    continue; // The tail of a longer name.
                }
                let member: String =
                    COMBOBOX[at + read.len()..].chars().take_while(char::is_ascii_alphanumeric).collect();
                direct.push(format!("{holder}.{member}"));
            }
        }
        assert_eq!(direct, Vec::<String>::new(), "read these through a prototype");
        for through in [
            "E.getAttribute.call(",
            ".querySelectorAll.call(r,s)",
            "get(D,'activeElement')",
            "get(I,'value')",
            "get(B,'form')",
        ] {
            assert!(COMBOBOX.contains(through), "{through}");
        }
    }
}
