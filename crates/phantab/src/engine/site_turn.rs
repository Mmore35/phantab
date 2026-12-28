//! One session at a time gets a site's human check or sign-in; the others wait and share the result.
//!
//! Every agent page of a Chrome profile shares its cookies, so one passed check or one finished sign-in
//! serves every session's pages. Asking the owner once per page brings him the same question again and
//! again, and each unfinished check or sign-in page is one more visitor the site counts. So while a
//! session's page has the site's check or sign-in, another session's page on the same site waits: no
//! pop-up of its own, no saved login typed, and `browser_wait {verification: true}` returns when the other
//! one ends. Then the page is opened again, since the one it shows was made before.
//!
//! This coordinates, as `siteLock` does; it is no guardrail (docs/GUARDRAILS.md). It holds only another
//! session's page, in the same profile, on the same site ([`same_site`]), and only for a check in front of
//! the whole page, a passkey, a check on a page that asks for a sign-in, or a `browser_sign_in`. A
//! session's own pages, an isolated page, a check inside an ordinary form and a page the owner already has
//! are never held. Every hold ends: with the check, the sign-in or the page that has it, at latest at
//! [`EXPIRY`]. What a held page is told names its own site and never the other session's page, link or
//! chat (THREAT-MODEL SR-29, SR-71).

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use super::record::{CheckKind, CheckState, Rec, RecState};
use super::verify::{EXPIRY, PAGE_WINDOW};
use super::{Engine, State};
use crate::bridge::Profile;
use crate::engine_api::EngineError;
use crate::signin::{Phase, Turn as Answer, same_site};

/// Between taking the turn for a check and the hand-off that then holds it.
const CHECK_TURN: Duration = Duration::from_secs(2);
/// After a sign-in step that leads to another (`next-step`, `wall`): time for its session to take it.
const STEP_TURN: Duration = Duration::from_mins(2);
/// A live hand-off ends by [`EXPIRY`]. One that somehow did not stops holding others this much later.
const LATE: Duration = Duration::from_mins(1);
/// How often a waiting page looks whether the other one has ended.
pub(super) const TURN_POLL: Duration = Duration::from_millis(500);
/// How long, and how many, pages closed with their unanswered check are remembered for the call that
/// still names them.
const CLOSED_KEEP: Duration = Duration::from_mins(60);
const CLOSED_MOST: usize = 64;

/// A page's turn at its site: a sign-in runs on it, or has just had a step.
#[derive(Debug, Clone)]
pub(crate) struct Turn {
    host: String,
    pub(super) until: Instant,
    /// Taken by a sign-in, which holds it however long it runs.
    pub(super) sign_in: bool,
}

/// A page waiting for another session's turn.
#[derive(Debug, Clone)]
pub(crate) struct SiteWait {
    host: String,
    /// The document it showed when it was last held, or when the other session's turn ended: still the one
    /// shown means it was made before that end.
    document: String,
    /// Its address then: a page that signs in by a `#` route goes on without a new document.
    url: String,
    since: Instant,
    /// The page shows the check itself, so nothing is written to it meanwhile.
    check: bool,
}

/// What a session may do about its site's check or sign-in now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nobody else has it. From [`Engine::take_site`]: this page has the turn.
    Free,
    /// Another session's page has it.
    Held,
    /// The other session's turn has ended, and this page still shows what it showed before that.
    Ended,
    /// The owner did not answer the other session's check: not asked again by itself for a while.
    Unanswered,
}

/// Who asks for the turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker {
    /// A page showing a check, unasked: its pop-up would come by itself.
    Page,
    /// The agent, for the check the page shows.
    Agent,
    /// The agent, for the passkey the page waits for or for a sign-in.
    SignIn,
}

/// A check the owner did not answer.
#[derive(Debug)]
pub(crate) struct Unanswered {
    profile: Profile,
    host: String,
    at: Instant,
}

/// A page closed with its unanswered check.
#[derive(Debug)]
pub(crate) struct ClosedCheck {
    page: String,
    owner: String,
    at: Instant,
    kind: CheckKind,
}

fn host_of(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    if !matches!(u.scheme(), "http" | "https") {
        return None;
    }
    u.host_str().map(str::to_owned)
}

/// Whether the page in `s` has the check or sign-in of `host`'s site.
fn has_turn(s: &RecState, host: &str) -> bool {
    if s.closed || s.isolated.is_some() {
        return false;
    }
    let check = s.verification.as_ref().is_some_and(|v| {
        v.holds
            && v.current().live()
            && v.started.elapsed() < EXPIRY + LATE
            && host_of(&v.origin).is_some_and(|h| same_site(&h, host))
    });
    let turn = s.site_turn.as_ref().is_some_and(|t| {
        (t.until > Instant::now() || (t.sign_in && s.sign_in == Some(Phase::Running)))
            && same_site(&t.host, host)
    });
    check || turn
}

/// Whether another session's page in `r`'s profile has the turn. Takes each record's lock briefly, under
/// the engine's (`st`), so nobody can take it meanwhile.
fn held(st: &State, r: &Rec, owner: &str, host: &str) -> bool {
    st.records.iter().filter(|x| x.id != r.id && x.profile == r.profile).any(|x| {
        let s = x.lock();
        s.owner != owner && has_turn(&s, host)
    })
}

/// Where `r`, which waits, stands. [`Standing::Free`] too when it waits for nothing. A page that has moved
/// on since the other session's turn stops waiting here, so a later turn does not mark it again.
fn standing(st: &State, r: &Rec) -> Standing {
    let (owner, wait, url, document) = {
        let s = r.lock();
        let Some(wait) = s.site_wait.clone() else { return Standing::Free };
        (s.owner.clone(), wait, s.page.url(), s.page.document())
    };
    // It went to another site: it waits for nothing there.
    let on = host_of(&url);
    if !on.as_deref().is_some_and(|h| same_site(h, &wait.host)) {
        // An address not known yet is no other site.
        if on.is_some() {
            Engine::stop_waiting(r);
        }
        return Standing::Free;
    }
    if held(st, r, &owner, &wait.host) {
        return Standing::Held;
    }
    let unanswered = st.unanswered.iter().any(|u| {
        u.profile == r.profile
            && u.at >= wait.since
            && u.at.elapsed() < PAGE_WINDOW
            && same_site(&u.host, &wait.host)
    });
    // A check page may rewrite its own address while it runs, so for a check only a new document counts.
    let same = document == wait.document && (wait.check || url == wait.url);
    if unanswered {
        Standing::Unanswered
    } else if document.is_empty() {
        Standing::Free
    } else if same {
        Standing::Ended
    } else {
        Engine::stop_waiting(r);
        Standing::Free
    }
}

/// The other session's turn at `host` ends: what each waiting page shows now was made before that.
fn mark_waiting(st: &State, profile: &Profile, host: &str) {
    for r in st.records.iter().filter(|r| r.profile == *profile) {
        let mut s = r.lock();
        let (document, url) = (s.page.document(), s.page.url());
        if let Some(w) = s.site_wait.as_mut().filter(|w| same_site(&w.host, host)) {
            (w.document, w.url) = (document, url);
        }
    }
}

impl Engine {
    /// Asks for `r`'s turn at the check or sign-in of the site it is on, and takes it when free. Asked and
    /// taken under one lock: of two pages that ask at once, one waits.
    pub(super) fn take_site(&self, r: &Rec, asker: Asker) -> Standing {
        let st = self.st();
        let (owner, host, url, document, before) = {
            let s = r.lock();
            let url = s.page.url();
            let Some(host) = host_of(&url).filter(|_| s.isolated.is_none()) else {
                return Standing::Free;
            };
            let before = s.site_wait.clone().filter(|w| same_site(&w.host, &host));
            (s.owner.clone(), host, url, s.page.document(), before)
        };
        if held(&st, r, &owner, &host) {
            let since = before.as_ref().map_or_else(Instant::now, |w| w.since);
            // A sign-in asked for on a page that shows the check leaves it a page that shows the check.
            let shows = before.is_some_and(|w| w.check && w.document == document);
            let check = asker != Asker::SignIn || shows;
            r.lock().site_wait = Some(SiteWait { host, document, url, since, check });
            return Standing::Held;
        }
        match standing(&st, r) {
            Standing::Unanswered if asker == Asker::Page => {
                // One that waited to sign in shows the check itself now, and says so.
                if let Some(w) = r.lock().site_wait.as_mut() {
                    w.check = true;
                }
                return Standing::Unanswered;
            }
            Standing::Ended => return Standing::Ended,
            _ => {}
        }
        // A new turn starts: a page that has moved on since the last one is done waiting, and this one's end
        // is not its business.
        for x in st.records.iter().filter(|x| x.id != r.id && x.profile == r.profile) {
            let _ = standing(&st, x);
        }
        let sign_in = asker == Asker::SignIn;
        let until = Instant::now() + if sign_in { STEP_TURN } else { CHECK_TURN };
        let mut s = r.lock();
        s.site_wait = None;
        // A sign-in's turn that this check interrupts goes on after it.
        if s.site_turn.as_ref().is_none_or(|t| sign_in || t.until < until) {
            s.site_turn = Some(Turn { host, until, sign_in });
        }
        Standing::Free
    }

    /// Ends `r`'s turn, or keeps it [`STEP_TURN`] for its session's next step (`keep`).
    pub(super) fn end_turn_of(&self, r: &Rec, keep: bool) {
        let st = self.st();
        let host = {
            let mut s = r.lock();
            if keep {
                if let Some(t) = s.site_turn.as_mut() {
                    t.until = Instant::now() + STEP_TURN;
                }
                return;
            }
            s.site_turn.take().map(|t| t.host)
        };
        if let Some(host) = host {
            mark_waiting(&st, &r.profile, &host);
        }
    }

    /// The end of `r`'s check on `origin`, just before it is told: the pages that wait show what they
    /// showed before it, and one the owner did not answer is not asked again by a waiting page.
    pub(super) fn end_site_check(&self, r: &Rec, origin: &str, outcome: CheckState) {
        // An isolated page's check served nobody else.
        let Some(host) = host_of(origin).filter(|_| r.lock().isolated.is_none()) else { return };
        let mut st = self.st();
        mark_waiting(&st, &r.profile, &host);
        st.unanswered.retain(|u| u.at.elapsed() < PAGE_WINDOW);
        if matches!(outcome, CheckState::Declined | CheckState::Expired | CheckState::Rejected) {
            st.unanswered.push(Unanswered { profile: r.profile.clone(), host, at: Instant::now() });
        }
    }

    /// The page shows no check now: one it waited for is over for it.
    pub(super) fn no_check_shows(r: &Rec) {
        let mut s = r.lock();
        if s.site_wait.as_ref().is_some_and(|w| w.check) {
            s.site_wait = None;
        }
    }

    /// Whether `r` waits and another session still has the turn.
    pub(super) fn waits_for_site(&self, r: &Rec) -> bool {
        standing(&self.st(), r) == Standing::Held
    }

    /// The `verification` a waiting page reports; `None` when it waits for nothing.
    pub(super) fn site_report(&self, r: &Rec) -> Option<Value> {
        let standing = standing(&self.st(), r);
        let (check, moved) = {
            let s = r.lock();
            s.site_wait.as_ref().map_or((false, false), |w| {
                let (document, url) = (s.page.document(), s.page.url());
                (w.check, !document.is_empty() && (document != w.document || url != w.url))
            })
        };
        let (state, next) = match standing {
            Standing::Free => return None,
            // It waited to sign in and has gone on to a page that shows no check: that one is its agent's to
            // use, whatever became of the other session's.
            Standing::Unanswered if !check && moved => return None,
            Standing::Held => (
                "with-another-chat",
                "Another chat has this site's check or sign-in, and what it gets serves this page too. Don't try it here, don't open the site in more pages and don't ask the owner. browser_wait {pageId, verification: true} returns when the other chat's ends; carry on with other sites meanwhile, in other pages.",
            ),
            Standing::Ended => (
                "another-chat-done",
                "Another chat's check or sign-in on this site has ended, and this page still shows what it showed before. Open the page the task needs in it again (browser_act navigate, or reload when only the part of its address after # would change): it is likely past the check, or signed in, now.",
            ),
            Standing::Unanswered => (
                "another-chat-unanswered",
                "The owner did not answer another chat's check on this site, or the site rejected it, so nothing popped up for this page. Close this page and tell the owner what is waiting on the site. Only if they want to do it now, call browser_show {pageId, verification: true}.",
            ),
        };
        Some(json!({ "state": state, "kind": if check { "wall" } else { "sign-in" }, "next": next }))
    }

    /// The refusal a write gets on a page whose check waits for another session's: the page can do nothing
    /// behind it, and a press there would be a second try at the same check. Only while the other one has
    /// it and this page still shows the check, and never the page's close.
    pub(super) fn site_refusal(&self, r: &Rec) -> Option<EngineError> {
        let host = {
            let s = r.lock();
            let w = s.site_wait.as_ref()?;
            if !w.check || s.paused || s.page.document() != w.document {
                return None;
            }
            w.host.clone()
        };
        self.waits_for_site(r).then(|| {
            EngineError(format!(
                "Another chat has the verification check on {host}, and once it passes this page can pass too. browser_wait {{pageId: \"{}\", verification: true}} returns when it ends. Carry on with other sites in other pages, or close this one.",
                r.id
            ))
        })
    }

    /// The page waits for nothing any more: its session closes it.
    pub(super) fn stop_waiting(r: &Rec) {
        r.lock().site_wait = None;
    }

    /// Remembers a page closed with its unanswered check, for its session's next call on it.
    pub(super) fn note_closed(&self, r: &Rec, kind: CheckKind) {
        let owner = r.lock().owner.clone();
        let mut st = self.st();
        st.closed_checks.retain(|c| c.at.elapsed() < CLOSED_KEEP);
        while st.closed_checks.len() >= CLOSED_MOST {
            st.closed_checks.pop_front();
        }
        st.closed_checks.push_back(ClosedCheck { page: r.id.clone(), owner, at: Instant::now(), kind });
    }

    /// Why a page this session names is gone, when Phantab closed it with its unanswered check. Another
    /// session's page stays unknown to it (SR-29).
    pub(super) fn closed_check(&self, id: &str, owner: &str) -> Option<EngineError> {
        let kind = self.closed_kind(id, owner)?;
        let what = if kind == CheckKind::Passkey { "gave the passkey" } else { "solved the check" };
        Some(EngineError(format!(
            "Phantab closed this page: nobody {what} in 15 minutes. Tell the owner what is waiting on it, and open the site again only once they can answer."
        )))
    }

    /// The kind of the unanswered check that page of `owner`'s was closed with.
    pub(super) fn closed_kind(&self, id: &str, owner: &str) -> Option<CheckKind> {
        find_closed(&self.st().closed_checks, id, owner).map(|c| c.kind)
    }

    /// [`Host::take_turn`](crate::signin::Host::take_turn) for a sign-in on `r`.
    pub(super) fn sign_in_turn(&self, r: &Arc<Rec>) -> Answer {
        match self.take_site(r, Asker::SignIn) {
            Standing::Held => Answer::Wait,
            Standing::Ended => Answer::Reopen,
            Standing::Free | Standing::Unanswered => Answer::Taken,
        }
    }
}

fn find_closed<'a>(list: &'a VecDeque<ClosedCheck>, id: &str, owner: &str) -> Option<&'a ClosedCheck> {
    list.iter().find(|c| c.page == id && c.owner == owner && c.at.elapsed() < CLOSED_KEEP)
}
