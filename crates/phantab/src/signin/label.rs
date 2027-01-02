//! What a sign-in answers: only literal labels leave the call (THREAT-MODEL SR-39).

use serde_json::{Map, Value};

use super::provider::WALL_REASONS;

/// Every status a call may answer.
pub(crate) const STATUS: &[&str] = &[
    "submitted",
    "next-step",
    "still-asking",
    "unknown",
    "wall",
    "not-a-sign-in",
    "not-ready",
    "none",
    "ambiguous",
    "refused",
    "ask-first",
    "locked",
    "provider-failed",
    "busy",
    "stopped",
    "owner-has-page",
    "failed",
    "no-provider",
    // The old answer to a site that shows a value back. phantab no longer gives it: the call goes
    // on and says `echoed`. Kept, so a reader of the old answers still parses it.
    "leak-stopped",
];

/// The `note` beside `echoed: true`. Literals: they name no value, page or site.
const ECHOED_PASSWORD: &str = "The site showed the password back on the page after it was typed. phantab redacts it from everything it returns, and refuses screenshots of that tab until the tab closes. The site's page and anything running on it could read the password: if this password is in use, a reset is advisable.";
const ECHOED_CODE: &str = "The site showed the one-time code back on the page after it was typed. phantab redacts it from everything it returns, and refuses screenshots of that tab until the tab closes.";

/// Why a passkey wall's saved passkey was not used (`passkey` beside `wall` / `passkey`): a fixed word,
/// never page text or a value from the vault, though some state a fact about the login. README § When a site wants your passkey lists them.
pub(crate) const PASSKEY_WHY: &[&str] = &[
    // The page or the browser.
    "passkeys-off",
    "no-watch",
    "asked-late",
    "no-control",
    "passkey-only-login",
    "not-https",
    "page-moved",
    "no-time",
    "guard",
    "extension-refused",
    "webauthn-refused",
    "authenticator-refused",
    "key-refused",
    "on-load-refused",
    "direct-refused",
    "reopen-failed",
    "not-asked",
    "not-accepted",
    "asked-again",
    // The vault.
    "no-login",
    "none-saved",
    "several-saved",
    "key-counts",
    "key-type",
    "key-shape-counter",
    "key-shape-site",
    "key-shape-id",
    "key-shape-user",
    "key-shape-user-long",
    "key-shape-key",
    "several-logins",
    "other-site",
    "other-account",
    "vault-cannot-release",
    "vault-locked",
    "vault-busy",
    "vault-refused",
    "ask-first",
    "vault-failed",
];

/// Which value a site showed back on its page after the submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Echoed {
    Password,
    Code,
}

/// The reasons besides [`WALL_REASONS`] (`REASONS` is both).
const OTHER_REASONS: &[&str] = &[
    "new-password",
    "two-passwords",
    "card-fields",
    "pay-button",
    "sign-up",
    "not-sign-in-step",
    "no-field",
    "rejected",
    "limit",
    "guard-file",
    "debug-logging",
    "page-ended",
    "detached",
    "blank-unconfirmed",
    "error",
    // A code step on a site the call opted in for (SR-97). The email may contain only a link.
    "emailed-code",
    // `next-step`: a code field, and a passkey request that waits beside it.
    "code-or-passkey",
    // `submitted`: a saved passkey was given to the site, and its page still shows the form.
    "form-still-shown",
    // `busy`: another session has the site's sign-in or check, or has just ended it (`Host::take_turn`).
    "another-sign-in",
];

/// A reason the label keeps (`REASONS`, or `unknown`), as a literal; `None` for any other text, which
/// the label would drop. The page's own `refuse` and `wall` words pass through this.
pub(crate) fn reason(text: &str) -> Option<&'static str> {
    WALL_REASONS.iter().chain(OTHER_REASONS).chain(&["unknown"]).copied().find(|r| *r == text)
}

/// Every status `browser_sign_up` may answer (phantab's own).
pub(crate) const SIGN_UP_STATUS: &[&str] = &[
    "filled",
    "filled-existing",
    "not-a-sign-up",
    "not-ready",
    "no-provider",
    "no-provider-create",
    "ask-first",
    "locked",
    "provider-failed",
    "refused",
    "ambiguous",
    "busy",
    "stopped",
    "owner-has-page",
    "failed",
    "leak-stopped",
];

/// The reasons a sign-up answer keeps.
const SIGN_UP_REASONS: &[&str] = &[
    "no-field",
    "sign-in-form",
    "change-password",
    "pay-button",
    "card-fields",
    "get-form",
    "not-https",
    "third-party-frame",
    "form-posts-elsewhere",
    "password-too-short",
    "password-rules",
    "page-moved",
    "not-taken",
    "page-ended",
    "detached",
    "debug-logging",
    "blank-unconfirmed",
    "rejected",
    "guard-file",
    "error",
    "unknown",
];

/// A sign-up reason as a literal; `None` for any other text, which the label drops.
pub(crate) fn sign_up_reason(text: &str) -> Option<&'static str> {
    SIGN_UP_REASONS.iter().copied().find(|r| *r == text)
}

/// Every status `browser_save_authenticator` may answer (phantab's own).
pub(crate) const SAVE_KEY_STATUS: &[&str] = &[
    "saved",
    "key-exists",
    "not-a-setup",
    "not-ready",
    "no-provider",
    "no-provider-update",
    "none",
    "ambiguous",
    "ask-first",
    "locked",
    "provider-failed",
    "refused",
    "busy",
    "stopped",
    "owner-has-page",
    "failed",
];

/// The reasons its answer keeps.
const SAVE_KEY_REASONS: &[&str] = &[
    "no-key",
    "several-keys",
    "not-time-based",
    "key-shape",
    "not-https",
    "page-moved",
    "page-ended",
    "detached",
    "debug-logging",
    "blank-unconfirmed",
    "guard-file",
    "error",
];

/// A saved login as an answer names it, for the agent to pick one with `account`: never a password, a
/// code or a key, and only a login that fits the page the call is on (THREAT-MODEL SR-67).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Login {
    /// Its username, where it has one.
    pub(crate) username: Option<String>,
    /// Its name in the vault, only where the username does not pick it out.
    pub(crate) name: Option<String>,
    /// Whether a passkey is saved in it.
    pub(crate) passkey: bool,
}

/// One answer before it is labelled. Every field but `logins` is a literal: nothing a page or provider
/// wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) status: &'static str,
    pub(crate) reason: Option<&'static str>,
    pub(crate) count: Option<i64>,
    /// The site showed a value back.
    pub(crate) echoed: Option<Echoed>,
    /// On a passkey wall: why the saved passkey was not used ([`PASSKEY_WHY`]).
    pub(crate) why: Option<&'static str>,
    /// The logins saved for this page, where the call named none or more than one of them.
    pub(crate) logins: Vec<Login>,
}

impl Outcome {
    pub(crate) const fn of(status: &'static str) -> Self {
        Outcome { status, reason: None, count: None, echoed: None, why: None, logins: Vec::new() }
    }

    pub(crate) const fn with(status: &'static str, reason: &'static str) -> Self {
        Outcome { status, reason: Some(reason), count: None, echoed: None, why: None, logins: Vec::new() }
    }

    pub(crate) fn echoed(self, echoed: Echoed) -> Self {
        Outcome { echoed: Some(echoed), ..self }
    }

    /// This answer, saying that the site showed a value back where `earlier`, the same call's, says so.
    pub(crate) fn keeping_echo(self, earlier: &Outcome) -> Self {
        if self.echoed.is_some() { self } else { Outcome { echoed: earlier.echoed, ..self } }
    }

    /// The same answer, saying why a saved passkey was not used ([`PASSKEY_WHY`]).
    pub(crate) fn why(self, why: &'static str) -> Self {
        Outcome { why: Some(why), ..self }
    }

    /// The same answer, naming the logins the agent can pick from.
    pub(crate) fn naming(self, logins: Vec<Login>) -> Self {
        Outcome { logins, ..self }
    }

    pub(crate) const FAILED: Outcome = Outcome::with("failed", "error");
}

/// The `next` of a call whose page is detached and was not attached again. A literal: what the page
/// or the other extension said is in `browser_snapshot`'s own error, which tells an agent what to do.
pub(crate) const DETACHED: &str = "phantab lost its connection to this page and was not reconnected during this call. Another extension's menu, such as a password manager's, may be open in the tab. Call browser_snapshot on this page: it reads the page if the connection is back, or says what is in the way. Then make this call again.";

/// The `next` of a `submitted` / `form-still-shown`: pressed or called again now, a site that is still
/// signing in is asked twice (`PayPal`, 2026-12-26).
pub(crate) const FORM_STILL_SHOWN: &str = "The passkey was given to the site, and its page still shows the sign-in form. The site may still be signing in. Do not press its passkey button or call browser_sign_in again yet: wait a few seconds and read the page again. If the form is still there, open the page the task needs in this site: it shows whether the owner is signed in. Call again only if it does not: once, with passkeyOnly true, never with a password instead.";

/// The `next` of a `next-step` / `code-or-passkey`. phantab cannot tell an emailed code's field from any other
/// (an authenticator's, a shop's discount code), so the agent goes by what the page says.
const CODE_OR_PASSKEY: &str = "The page shows a code field and also waits for a passkey. Do not call browser_sign_in on this page again: it cannot answer either one. Read the page. Only if it says it emailed a sign-in code, and the owner already authorized your client to read mail and use codes for this sign-in, enter the newest code for this attempt in that field with browser_act and press the site's own button. Keep the code out of chat, logs and files. For any other field or code, or if unsure, use browser_show so the owner can finish sign-in. Do not guess or retry.";

/// Adds the `next` of an answer whose reason needs one of its own.
fn form_next(v: &Outcome, out: &mut Map<String, Value>) {
    if v.status == "submitted" && v.reason == Some("form-still-shown") {
        out.insert("next".into(), FORM_STILL_SHOWN.into());
    } else if v.reason == Some("code-or-passkey") {
        out.insert("next".into(), CODE_OR_PASSKEY.into());
    }
}

/// The `next` of a `busy` / `another-sign-in` while the other session has the site's turn.
pub(crate) const ANOTHER_HAS_IT: &str = "Another chat is signing in to this site, or has its human check, and that serves this page too. Nothing was typed. Call browser_wait {pageId, verification: true}: it returns when the other chat's ends. Then open the page the task needs in this page again: it shows whether the owner is signed in. Call browser_sign_in again only if it does not. Don't open the site in more pages meanwhile.";

/// The `next` of a `busy` / `another-sign-in` once the other session's turn has ended.
pub(crate) const ANOTHER_ENDED: &str = "Another chat's sign-in or human check on this site has just ended, and this page still shows what it showed before. Nothing was typed. Open the page the task needs in this page again (browser_act navigate, or reload when only the part of its address after # would change): it shows whether the owner is signed in. Call browser_sign_in again only if it does not.";

/// The answer of a call that did not start because another session had the site's turn. `ended`: it has
/// just ended.
pub(crate) fn another_sign_in(ended: bool) -> Value {
    let mut out = label(&Outcome::with("busy", "another-sign-in"));
    out["next"] = (if ended { ANOTHER_ENDED } else { ANOTHER_HAS_IT }).into();
    out
}

/// Adds [`DETACHED`] to a `failed` / `detached` answer.
fn detached_next(v: &Outcome, out: &mut Map<String, Value>) {
    if v.status == "failed" && v.reason == Some("detached") {
        out.insert("next".into(), DETACHED.into());
    }
}

/// Adds the logins to pick from, to an answer that did not find the one login.
fn name_logins(v: &Outcome, out: &mut Map<String, Value>) {
    if v.logins.is_empty() || !["ambiguous", "none", "wall"].contains(&v.status) {
        return;
    }
    let one = |l: &Login| {
        let mut m = Map::new();
        if let Some(u) = &l.username {
            m.insert("username".into(), u.as_str().into());
        }
        if let Some(n) = &l.name {
            m.insert("name".into(), n.as_str().into());
        }
        m.insert("passkey".into(), l.passkey.into());
        Value::Object(m)
    };
    out.insert("logins".into(), v.logins.iter().map(one).collect());
}

/// `label(v)`: the status when it is one, the reason when it is one, the count of an `ambiguous`, the
/// logins to pick from; then `echoed: true` and its note when the site showed a value back.
pub(crate) fn label(v: &Outcome) -> Value {
    if !STATUS.contains(&v.status) {
        return label(&Outcome { echoed: v.echoed, ..Outcome::FAILED });
    }
    let mut out = Map::new();
    out.insert("status".into(), v.status.into());
    if let Some(r) = v.reason.and_then(reason) {
        out.insert("reason".into(), r.into());
    }
    if v.status == "ambiguous"
        && let Some(n) = v.count
    {
        out.insert("count".into(), n.into());
    }
    detached_next(v, &mut out);
    form_next(v, &mut out);
    if v.status == "not-a-sign-in" && v.reason.is_some_and(|r| SIGN_UP_SHAPED.contains(&r)) {
        out.insert("next".into(), "browser_sign_up".into());
    }
    if v.status == "wall"
        && v.reason == Some("passkey")
        && let Some(why) = v.why.and_then(|w| PASSKEY_WHY.iter().copied().find(|p| *p == w))
    {
        out.insert("passkey".into(), why.into());
    }
    name_logins(v, &mut out);
    if let Some(echoed) = v.echoed {
        out.insert("echoed".into(), true.into());
        let note = match echoed {
            Echoed::Password => ECHOED_PASSWORD,
            Echoed::Code => ECHOED_CODE,
        };
        out.insert("note".into(), note.into());
    }
    Value::Object(out)
}

/// The not-a-sign-in reasons that mean the page asks for a new password: the answer names the tool that
/// makes one (`next`), so the agent need not guess.
const SIGN_UP_SHAPED: &[&str] = &["new-password", "two-passwords", "sign-up"];

/// `browser_sign_up`'s label: the status when it is one, the reason when it is one, the count of an
/// `ambiguous`; anything else is `failed/error`.
pub(crate) fn label_sign_up(v: &Outcome) -> Value {
    if !SIGN_UP_STATUS.contains(&v.status) {
        return label_sign_up(&Outcome::FAILED);
    }
    let mut out = Map::new();
    out.insert("status".into(), v.status.into());
    if let Some(r) = v.reason.and_then(sign_up_reason) {
        out.insert("reason".into(), r.into());
    }
    if v.status == "ambiguous"
        && let Some(n) = v.count
    {
        out.insert("count".into(), n.into());
    }
    detached_next(v, &mut out);
    Value::Object(out)
}

/// `browser_save_authenticator`'s label, as [`label_sign_up`] makes a sign-up's. A stop keeps the guard
/// file's own reason ([`reason`]).
pub(crate) fn label_save_key(v: &Outcome) -> Value {
    if !SAVE_KEY_STATUS.contains(&v.status) {
        return label_save_key(&Outcome::FAILED);
    }
    let mut out = Map::new();
    out.insert("status".into(), v.status.into());
    let known =
        |r: &'static str| SAVE_KEY_REASONS.contains(&r) || (v.status == "stopped" && reason(r).is_some());
    if let Some(r) = v.reason.filter(|r| known(r)) {
        out.insert("reason".into(), r.into());
    }
    if v.status == "ambiguous"
        && let Some(n) = v.count
    {
        out.insert("count".into(), n.into());
    }
    name_logins(v, &mut out);
    detached_next(v, &mut out);
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Only an answer that did not find the one login lists logins, and never for a sign-up.
    #[test]
    fn logins_are_listed_where_the_agent_must_pick_one() {
        let logins = vec![
            Login { username: Some("a@mail.test".into()), name: None, passkey: true },
            Login { username: None, name: Some("Work".into()), passkey: false },
        ];
        let listed =
            json!([{"username": "a@mail.test", "passkey": true}, {"name": "Work", "passkey": false}]);
        let many = Outcome { count: Some(2), ..Outcome::of("ambiguous") }.naming(logins.clone());
        let answer = json!({"status": "ambiguous", "count": 2, "logins": listed});
        assert_eq!(label(&many), answer);
        assert_eq!(label_save_key(&many), answer);
        assert_eq!(label_sign_up(&many), json!({"status": "ambiguous", "count": 2}));
        let none = Outcome::of("none").why("no-login").naming(logins.clone());
        assert_eq!(label(&none), json!({"status": "none", "logins": listed}));
        let wall = Outcome::with("wall", "passkey").why("several-logins").naming(logins.clone());
        assert_eq!(label(&wall)["logins"], listed);
        for status in STATUS.iter().filter(|s| !["ambiguous", "none", "wall"].contains(s)) {
            assert_eq!(label(&Outcome::of(status).naming(logins.clone())).get("logins"), None, "{status}");
        }
        assert_eq!(label(&Outcome::of("none")).get("logins"), None);
    }

    #[test]
    fn only_literals_leave() {
        assert_eq!(label(&Outcome::of("submitted")), json!({"status": "submitted"}));
        assert_eq!(label(&Outcome::with("wall", "captcha")), json!({"status": "wall", "reason": "captcha"}));
        assert_eq!(
            label(&Outcome::with("stopped", "unknown")),
            json!({"status": "stopped", "reason": "unknown"})
        );
        assert_eq!(
            label(&Outcome::with("stopped", "limit")),
            json!({"status": "stopped", "reason": "limit"})
        );
        assert_eq!(label(&Outcome::with("wall", "made-up")), json!({"status": "wall"}));
        // A passkey wall says why its saved passkey was not used, as one of the fixed words only.
        let wall = || Outcome::with("wall", "passkey");
        assert_eq!(
            label(&wall().why("none-saved")).to_string(),
            r#"{"status":"wall","reason":"passkey","passkey":"none-saved"}"#
        );
        assert_eq!(label(&wall().why("made-up")), json!({"status": "wall", "reason": "passkey"}));
        assert_eq!(
            label(&Outcome::with("wall", "captcha").why("none-saved")),
            json!({"status": "wall", "reason": "captcha"})
        );
        assert_eq!(label(&Outcome::of("ok")), json!({"status": "failed", "reason": "error"}));
        assert_eq!(label(&Outcome::of("")), json!({"status": "failed", "reason": "error"}));
        let many = Outcome { count: Some(4), ..Outcome::of("ambiguous") };
        assert_eq!(label(&many), json!({"status": "ambiguous", "count": 4}));
        let stray = Outcome { count: Some(4), ..Outcome::of("none") };
        assert_eq!(label(&stray), json!({"status": "none"}));
        // Key order: status, reason, count.
        let both = Outcome {
            status: "ambiguous",
            reason: Some("error"),
            count: Some(2),
            ..Outcome::of("ambiguous")
        };
        assert_eq!(label(&both).to_string(), r#"{"status":"ambiguous","reason":"error","count":2}"#);
        // An echo adds `echoed` and its note, after the rest; the status stays the call's own.
        let shown = label(&Outcome::of("submitted").echoed(Echoed::Password));
        assert_eq!(shown["status"], json!("submitted"));
        assert_eq!(shown["echoed"], json!(true));
        assert!(shown["note"].as_str().is_some_and(|n| n.contains("reset")), "{shown}");
        let keys: Vec<&String> = shown.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["status", "echoed", "note"]);
        // A later answer of the same call keeps the notice, and its own where it has one.
        let shown = Outcome::with("wall", "passkey").echoed(Echoed::Password);
        assert_eq!(Outcome::FAILED.keeping_echo(&shown).echoed, Some(Echoed::Password));
        assert_eq!(Outcome::FAILED.echoed(Echoed::Code).keeping_echo(&shown).echoed, Some(Echoed::Code));
        assert_eq!(Outcome::FAILED.keeping_echo(&Outcome::FAILED), Outcome::FAILED);
        let code = label(&Outcome::with("stopped", "rejected").echoed(Echoed::Code));
        assert_eq!((&code["reason"], &code["echoed"]), (&json!("rejected"), &json!(true)));
        assert!(code["note"].as_str().is_some_and(|n| n.contains("code") && !n.contains("reset")));
        assert_eq!(label(&Outcome::of("ok").echoed(Echoed::Code))["echoed"], json!(true));
        for s in STATUS {
            assert_eq!(label(&Outcome::of(s))["status"], json!(s));
        }
        assert_eq!(reason("rejected"), Some("rejected"));
        assert_eq!(reason("Rejected"), None);
        assert_eq!(reason("pay-button"), Some("pay-button"));
        assert_eq!(reason("code-boxes"), Some("code-boxes"));
        // A sign-up-shaped refusal names the tool that makes a new password.
        assert_eq!(
            label(&Outcome::with("not-a-sign-in", "two-passwords")).to_string(),
            r#"{"status":"not-a-sign-in","reason":"two-passwords","next":"browser_sign_up"}"#
        );
        assert_eq!(label(&Outcome::with("not-a-sign-in", "card-fields"))["next"], Value::Null);
    }

    /// A page Chrome detached is told apart from any other failure in all three calls, with what to do.
    #[test]
    fn a_detached_page_is_named_with_what_to_do() {
        let detached = Outcome::with("failed", "detached");
        for out in [label(&detached), label_sign_up(&detached), label_save_key(&detached)] {
            assert_eq!(out, json!({"status": "failed", "reason": "detached", "next": DETACHED}));
        }
        for out in
            [label(&Outcome::FAILED), label_sign_up(&Outcome::FAILED), label_save_key(&Outcome::FAILED)]
        {
            assert_eq!(out, json!({"status": "failed", "reason": "error"}));
        }
    }

    /// `browser_sign_in`'s description sends an agent to the README for what a status means: every
    /// status and reason is named there. It does not check which table a word stands in.
    #[test]
    fn the_readme_names_every_status_and_reason() {
        let readme = include_str!("../../../../README.md");
        let start = readme.find("## What a sign-in answers").expect("the README's section");
        let section = &readme[start..];
        let end = section[2..].find("\n## ").map_or(section.len(), |end| end + 2);
        let section = &section[..end];
        let words = STATUS
            .iter()
            .chain(SIGN_UP_STATUS)
            .chain(WALL_REASONS)
            .chain(OTHER_REASONS)
            .chain(SIGN_UP_REASONS)
            .chain(SAVE_KEY_STATUS)
            .chain(SAVE_KEY_REASONS);
        for word in words {
            assert!(section.contains(&format!("`{word}`")), "README.md, What a sign-in answers: no `{word}`");
        }
    }

    #[test]
    fn saving_a_setup_key_answers_only_literals() {
        let own = Outcome::with("not-a-setup", "several-keys");
        assert_eq!(label_save_key(&own), json!({"status": "not-a-setup", "reason": "several-keys"}));
        assert_eq!(label_save_key(&Outcome::with("saved", "made-up")), json!({"status": "saved"}));
        assert_eq!(label_save_key(&Outcome::of("filled")), json!({"status": "failed", "reason": "error"}));
        let many = Outcome { count: Some(2), ..Outcome::of("ambiguous") };
        assert_eq!(label_save_key(&many), json!({"status": "ambiguous", "count": 2}));
        for s in SAVE_KEY_STATUS {
            assert_eq!(label_save_key(&Outcome::of(s))["status"], json!(s));
        }
    }

    #[test]
    fn sign_up_answers_only_literals() {
        assert_eq!(label_sign_up(&Outcome::of("filled")), json!({"status": "filled"}));
        assert_eq!(
            label_sign_up(&Outcome::with("not-a-sign-up", "password-too-short")),
            json!({"status": "not-a-sign-up", "reason": "password-too-short"})
        );
        assert_eq!(label_sign_up(&Outcome::with("filled", "made-up")), json!({"status": "filled"}));
        assert_eq!(label_sign_up(&Outcome::of("submitted")), json!({"status": "failed", "reason": "error"}));
        let many = Outcome { count: Some(2), ..Outcome::of("ambiguous") };
        assert_eq!(label_sign_up(&many), json!({"status": "ambiguous", "count": 2}));
        for s in SIGN_UP_STATUS {
            assert_eq!(label_sign_up(&Outcome::of(s))["status"], json!(s));
        }
    }

    /// Every reason word the code gives is one the label keeps (any other would vanish from the
    /// answer without a word), every listed word is given somewhere, and README § When a site wants
    /// your passkey names each.
    #[test]
    fn every_passkey_reason_is_listed_and_documented() {
        let with_passkey = include_str!("pipeline/with_passkey.rs");
        let sources = [
            with_passkey,
            include_str!("pipeline.rs"),
            include_str!("bitwarden/mod.rs"),
            include_str!("bitwarden/matching.rs"),
            include_str!("source.rs"),
            include_str!("chain.rs"),
            include_str!("provider.rs"),
        ];
        let words = |text: &'static str, open: &str| -> Vec<&'static str> {
            text.match_indices(open)
                .map(|(at, _)| {
                    let rest = &text[at + open.len()..];
                    &rest[..rest.find('"').unwrap()]
                })
                .collect()
        };
        let mut used = std::collections::BTreeSet::new();
        for text in sources {
            used.extend(words(text, ".why(\""));
            used.extend(words(text, "wall(\""));
        }
        used.extend(words(with_passkey, "Ok(Err(\""));
        // The right-hand side of every arm of `vault_why`.
        let from = with_passkey.find("fn vault_why").unwrap();
        let body = &with_passkey[from..from + with_passkey[from..].find("\n}\n").unwrap()];
        used.extend(words(body, "=> \""));
        // Every word of `arm_refused`.
        let from = with_passkey.find("fn arm_refused").unwrap();
        let body = &with_passkey[from..from + with_passkey[from..].find("\n}\n").unwrap()];
        used.extend(words(body, "=> \""));
        used.extend(words(body, "return \""));
        // Why a user handle is left out, which a sign-in that then fails says.
        let secret = include_str!("secret.rs");
        let from = secret.find("fn handle(").unwrap();
        let body = &secret[from..from + secret[from..].find("\n}\n").unwrap()];
        used.extend(words(body, "ok_or(\""));
        used.extend(words(body, "Err(\""));
        used.remove("made-up");
        let listed: std::collections::BTreeSet<_> = PASSKEY_WHY.iter().copied().collect();
        assert_eq!(used, listed, "the words the code gives, and PASSKEY_WHY");
        let readme = include_str!("../../../../README.md");
        for word in PASSKEY_WHY {
            assert!(readme.contains(&format!("`{word}`")), "README does not name `{word}`");
        }
    }
}
