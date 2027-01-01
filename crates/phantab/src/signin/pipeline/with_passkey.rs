//! A passkey wall signed in with a saved passkey (THREAT-MODEL SR-93), where the host
//! allows it ([`Host::passkeys`]: `guardrails: parity`). `Err(why)` from [`sign_in`] is the wall as
//! before, the tab the owner's, with a fixed word for why the saved passkey was not used
//! ([`super::super::label::PASSKEY_WHY`]): the answer's `passkey`.
//!
//! One call: the page's passkey watch running in its main frame → a request the main document is
//! waiting on, or else, with no request waiting, the one passkey control in the main document
//! ([`PASSKEY_CONTROL`]) → the top URL secure and Chrome's frame tree on it → the guard → the provider,
//! for `want: ["passkey"]` and that URL alone → the key's `rpId` the page's site or above it → in the
//! queue, the page unchanged, the send recorded, then one of three:
//! - no request waiting: the key armed on this tab ([`Page::arm_passkey`]) and the control pressed;
//! - a request the page made on its own as it loaded (as GitHub's two-factor page does), on a page a GET
//!   shows again: the key armed for the page's next documents too ([`Page::arm_passkey_on_load`]), and
//!   after the queue the page opened again at its address with a GET, which has to land there. The
//!   new document asks again;
//! - any other request the main document is waiting on (one made after it loaded, as a page asks once
//!   its button is pressed or a step is sent, or on a page a form's POST showed): the key armed and the
//!   request asked again where it is ([`Page::passkey_reask`]), which closes whatever pop-up was
//!   answering it. A waiting request cannot move to a key armed after it; asked again, it is new.
//!
//! → until the page's request settles or the page moves on, then the key taken down whatever happened
//! → what the page asks next.
//!
//! Anything that stops it before the key is armed or the request asked again (no watch, a request a frame
//! is waiting on, one the watch did not relay, no key, two, a key for another site, another account's, a
//! page not on HTTPS, the guard, no time left) leaves the wall to the owner, as before: never a refusal
//! the hand-off would not have been. So does a reload that fails or lands elsewhere. A page that ended
//! meanwhile, or one the owner took (`browser_show`), says so instead, as a fill's queue does: there is
//! no wall left to hand over.
//!
//! The key goes only to Chrome, as the `WebAuthn` commands' parameters, never into the page, a result
//! or a log. Every way out of the press removes it; a call dropped mid-way removes it from a spawned
//! task ([`phantab_cdp::VirtualKey`]).

use phantab_cdp::{
    ArmError, ArmStep, ClickError, FrameId, JsHandle, Page, PasskeyAsks, Reasked, VirtualKey, VirtualPasskey,
};
use serde_json::Value;
use tokio::time::{Instant, sleep, timeout};

use super::super::host::{Host, SignInRecord};
use super::super::label::{Login, Outcome};
use super::super::options::ms;
use super::super::page::PASSKEY_CONTROL;
use super::super::passkey;
use super::super::passwordless;
use super::super::provider::Answer;
use super::super::seal::Request;
use super::super::secret::{Passkey, Secret};
use super::super::source;
use super::super::web::{host_of, same_document, secure, strip};
use super::{HELD, Scan, Thrown, is_passkey_wall, passkey_wall, refusal, scan, top_href, unpressed};
use crate::sign_in_guard::{
    account_stopped, host_stopped, now_millis, read_guard, record_send, stop_account,
};

/// A passkey wall's answer, or `Err` with why the wall stays the owner's.
type Tried = Result<Outcome, &'static str>;

/// Why the vault gave no passkey, from its answer: its own word if it said one.
fn vault_why(o: &Outcome) -> &'static str {
    if let Some(why) = o.why {
        return why;
    }
    match o.status {
        "none" => "none-saved",
        "ambiguous" => "several-logins",
        "locked" => "vault-locked",
        "busy" => "vault-busy",
        "ask-first" => "ask-first",
        "refused" | "wall" => "vault-refused",
        _ => "vault-failed",
    }
}

/// How the armed key is asked for: the page's one passkey control pressed, the page opened again
/// because it asked as it loaded, or the request it is waiting on asked again.
enum Press<'a> {
    Control(&'a JsHandle),
    Reopen,
    Reask,
}

/// The navigation's redirects, read in phantab's isolated world, where the page's scripts cannot
/// change `performance`. Same-origin ones only: Chrome counts none across origins.
const REDIRECTS: &str =
    "() => { const n = performance.getEntriesByType('navigation')[0]; return n ? n.redirectCount : 0; }";

/// The tab's main document: the same number however often phantab re-attaches to it, and new for every
/// document the tab loads, one on the same path included. `None` where it did not say within a second.
async fn document_of(page: &Page, main: &FrameId) -> Option<u64> {
    let read = page.evaluate(main, "() => performance.timeOrigin", vec![]);
    timeout(ms(1000), read).await.ok()?.ok()?.as_f64().map(f64::to_bits)
}

/// Whether the tab shows another document than `given`, one on the same path included. Not where either
/// is unknown.
async fn replaced(page: &Page, main: &FrameId, given: Option<u64>) -> bool {
    matches!((given, document_of(page, main).await), (Some(given), Some(now)) if given != now)
}

/// Whether the tab's main frame is still `main`, on the document `top` names.
fn on(page: &Page, main: &FrameId, top: &str) -> bool {
    page.main_frame().ok().as_ref() == Some(main)
        && page.frame_info(main).is_some_and(|f| !f.detached && same_document(top, &f.url))
}

/// Whether the reload landed on `top` itself, its query included: a redirect to the same path with
/// another query (a flow the server restarted) shows another page.
fn landed(page: &Page, main: &FrameId, top: &str) -> bool {
    page.main_frame().ok().as_ref() == Some(main)
        && page.frame_info(main).is_some_and(|f| !f.detached && f.url == top)
}

/// Whether a GET of the page's address shows it again: not the answer to a form's POST, which a GET
/// may not show (or may spend). A page a redirect brought after the POST, as most sign-in forms do
/// (302 or 303), was itself a GET. Neither the history nor the navigation's timing says which
/// redirect it was: a 307 or 308, which carries the POST on, reads the same, and its page is opened
/// again with a GET too (THREAT-MODEL SR-93).
async fn reloadable(page: &Page, main: &FrameId) -> bool {
    let Ok(history) = page.history().await else { return false };
    let Some(entry) = history.entries.get(history.current) else { return false };
    if entry.transition != "form_submit" {
        return true;
    }
    let redirects = timeout(ms(1000), page.evaluate(main, REDIRECTS, vec![])).await;
    matches!(redirects, Ok(Ok(n)) if n.as_u64().is_some_and(|n| n > 0))
}

/// Signs in on a passkey wall with the provider's saved passkey for the page's site, or `Err(why)` to
/// hand the wall to the owner: passkeys off, no watch in the main frame, a request a frame is waiting
/// on, no request waiting and no single passkey control, or no passkey the provider would release.
/// `logins` gets the ones the vault named to pick from, where it did not find the one login.
pub(super) async fn sign_in(
    host: &dyn Host,
    r: &dyn SignInRecord,
    args: &Value,
    start: Instant,
    logins: &mut Vec<Login>,
) -> Result<Tried, Thrown> {
    if !host.passkeys() {
        return Ok(Err("passkeys-off"));
    }
    let page = r.page();
    let Ok(main) = page.main_frame() else { return Ok(Err("no-watch")) };
    // The whole page's counts first, then the main frame's: a main-frame request that settles between
    // the two reads leaves the main frame fewer waiting than the page, which is refused below.
    let asks = passkey::asks(&page).await;
    // No watch in the main frame (an owner's tab runs none): nothing to send the request to the key,
    // so nothing is asked for or armed.
    let Ok(Ok(Some(own))) = timeout(ms(1000), page.passkey_asks(&main)).await else {
        return Ok(Err("no-watch"));
    };
    if asks.pending > 0 {
        // A frame's request stays the owner's: only the main frame's is asked again, and a frame's own
        // load may follow a step the agent took in it.
        if own.pending < asks.pending {
            return Ok(Err("asked-late"));
        }
        // A request the main document made on its own as it loaded, on a page a GET shows again, is made
        // again by opening the page again, as the page would on any visit. Any other is asked again where
        // it is: opening the page again would throw away its state (a press, a later step) or post a form
        // again.
        let press = if own.loading == own.pending && reloadable(&page, &main).await {
            Press::Reopen
        } else {
            Press::Reask
        };
        return Box::pin(with_control(host, r, args, start, &main, press, logins)).await;
    }
    let found = timeout(ms(3000), page.evaluate_handle(&main, PASSKEY_CONTROL, vec![])).await;
    let Some(control) = found.ok().and_then(Result::ok) else { return Ok(Err("no-control")) };
    let out = if control.is_nullish() {
        Ok(Err("no-control"))
    } else {
        Box::pin(with_control(host, r, args, start, &main, Press::Control(&control), logins)).await
    };
    control.dispose().await;
    out
}

async fn with_control(
    host: &dyn Host,
    r: &dyn SignInRecord,
    args: &Value,
    start: Instant,
    main: &FrameId,
    press: Press<'_>,
    logins: &mut Vec<Login>,
) -> Result<Tried, Thrown> {
    let options = host.options();
    let (t, allow_loopback) = (options.times(), options.allow_loopback());
    let guard_file = host.guard_file();
    let Some(top) = top_href(r).await.and_then(|v| v.as_str().map(str::to_owned)) else {
        return Ok(Err("page-moved"));
    };
    if !matches!(secure(&top, allow_loopback), Ok(true)) {
        return Ok(Err("not-https"));
    }
    // A GET of an address with a fragment may only move within the document, which asks nothing again:
    // its request is asked again where it is.
    let press = match press {
        Press::Reopen if top.contains('#') => Press::Reask,
        press => press,
    };
    // Nothing the watch could ask again (a `create`, two at once, a page without `AbortSignal.any`):
    // the owner's, before the vault is asked for anything.
    if matches!(press, Press::Reask)
        && !matches!(timeout(ms(1000), r.page().passkey_can_reask(main)).await, Ok(Ok(true)))
    {
        return Ok(Err("asked-late"));
    }
    let reopen = matches!(press, Press::Reopen);
    let Some((url, site)) = strip(&top).ok().and_then(|url| host_of(&url).ok().map(|h| (url, h))) else {
        return Ok(Err("not-https"));
    };
    let hosts = vec![site];
    if !on(&r.page(), main, &top) {
        return Ok(Err("page-moved"));
    }
    if start.elapsed() >= ms(t.fill_by_ms) {
        return Ok(Err("no-time"));
    }
    let Ok(guard) = read_guard(&guard_file) else { return Ok(Err("guard")) };
    if !matches!(host_stopped(&guard, &hosts), Ok(None)) {
        return Ok(Err("guard"));
    }
    let held = r.account().filter(|(_, at)| at.elapsed() < HELD).map(|(key, _)| key);
    let account = args.get("account").and_then(Value::as_str).filter(|a| !a.is_empty()).map(str::to_owned);
    // A key a typed address holds the page under is no vault's, and goes to none (SR-97).
    let theirs = held.clone().filter(|h| !passwordless::ours(h));
    let request = Request { urls: vec![url], account, account_key: theirs, want: vec!["passkey"] };
    let left = (start + ms(t.fill_by_ms)).saturating_duration_since(Instant::now());
    let source = source::open_for(
        host.provider().as_ref(),
        &host.bitwarden_dir(),
        source::vault_arg(args).ok().flatten(),
    );
    // No passkey the provider would release, whatever the reason, leaves the wall the owner's.
    let (values, key) = match source.ask(&request, ms(t.provider_ms).min(left)).await {
        // A vault's key never reads as one a typed address holds the page under (SR-97).
        Answer::Ok { account_key, .. } if passwordless::ours(&account_key) => return Ok(Err("vault-failed")),
        Answer::Ok { values, account_key } => (values, account_key),
        Answer::Not(o) => {
            let why = vault_why(&o);
            *logins = o.logins;
            return Ok(Err(why));
        }
    };
    let Some(saved) = values.passkey.as_ref() else { return Ok(Err("none-saved")) };
    // Another account's key, or a key for another site, never loads (SR-93), even one Chrome would
    // refuse to use here anyway: the owner chooses.
    if held.as_ref().is_some_and(|h| *h != key) {
        return Ok(Err("other-account"));
    }
    if !saved.fits(&hosts[0]) {
        return Ok(Err("other-site"));
    }
    let Ok(guard) = read_guard(&guard_file) else { return Ok(Err("guard")) };
    if !matches!(account_stopped(&guard, &key), Ok(None)) {
        return Ok(Err("guard"));
    }
    r.set_account(key.clone());
    let queued = Box::pin(arm_and_press(host, r, main, press, &top, saved, &key, &hosts, start));
    let (armed, before, mut document) = match host.serializer().run(queued).await {
        Ok(Ok(armed)) => armed,
        Ok(Err(why)) => return Ok(Err(why)),
        Err(out) => return Ok(Ok(out)),
    };
    // Opened again after the queue, as an agent's `navigate` would be, so other calls are not held for
    // the load. A GET of the address the page shows, never a reload that could post a form again; the
    // new document's counts start at none. It has to land on that address: a failed load, or one sent
    // elsewhere (a step that expired), is the owner's wall.
    if reopen {
        let page = r.page();
        let left = (start + ms(t.call_ms)).saturating_duration_since(Instant::now());
        let loaded = tokio::select! {
            biased;
            loaded = page.goto(&top, ms(t.observe_ms).min(left)) => loaded.is_ok(),
            () = host.keep_used(r) => unreachable!("it never ends"),
        };
        let arrived = loaded && !r.detached() && landed(&page, main, &top);
        if !arrived {
            armed.remove().await;
            if r.is_current() {
                return Ok(Err("reopen-failed"));
            }
            return Ok(Ok(Outcome::with("failed", "page-ended")));
        }
        document = document_of(&page, main).await;
    }
    let outcome = observe(host, r, main, &top, document, armed, before, saved.no_handle, start).await;
    if outcome.status == "unknown" {
        drop(stop_account(&guard_file, &key, &hosts, "unknown").await);
    }
    Ok(Ok(outcome))
}

/// The armed key, and from before the press the page's passkey counts and its document ([`document_of`]).
type Given = (VirtualKey, PasskeyAsks, Option<u64>);

/// The queued part, as a fill and click are: the page unchanged since it was read, the send recorded
/// (a passkey is no password, so it does not count towards the limit), the key armed, the control
/// pressed or the waiting request asked again. What it gave once the press may have gone; `Err(why)` for
/// the owner's wall, nothing armed.
#[expect(clippy::too_many_arguments, reason = "what the call learned, as `Asked` carries for a fill")]
async fn arm_and_press(
    host: &dyn Host,
    r: &dyn SignInRecord,
    main: &FrameId,
    press: Press<'_>,
    top: &str,
    saved: &Passkey,
    key: &str,
    hosts: &[String],
    start: Instant,
) -> Result<Result<Given, &'static str>, Outcome> {
    if !r.is_current() {
        return Err(Outcome::with("failed", "page-ended"));
    }
    if r.paused() {
        return Err(Outcome::of("owner-has-page"));
    }
    if start.elapsed() > ms(host.options().times().fill_by_ms) {
        return Ok(Err("no-time"));
    }
    let page = r.page();
    if r.detached()
        || top_href(r).await.as_ref().and_then(Value::as_str) != Some(top)
        || !on(&page, main, top)
    {
        return Ok(Err("page-moved"));
    }
    if !matches!(record_send(&host.guard_file(), key, hosts, false, now_millis()).await, Ok(None)) {
        return Ok(Err("guard"));
    }
    let document = document_of(&page, main).await;
    let Some(before) = passkey::read(&page).await else { return Ok(Err("no-watch")) };
    let loaded = VirtualPasskey {
        credential_id: saved.credential_id.expose(),
        rp_id: &saved.rp_id,
        user_handle: saved.user_handle.as_ref().map(Secret::expose),
        private_key: saved.private_key.expose(),
    };
    // Chrome refused a step: the owner gives the passkey, as before, and the wall names the step.
    let control = match press {
        Press::Control(control) => control,
        Press::Reopen => {
            return Ok(match page.arm_passkey_on_load(main, &loaded).await {
                Ok(armed) => Ok((armed, PasskeyAsks::default(), document)),
                Err(e) => Err(arm_refused(&e)),
            });
        }
        Press::Reask => {
            // Only the main document's request is asked again, so only its counts say how that went.
            let Some(own) = own_asks(&page, main).await else { return Ok(Err("no-watch")) };
            let armed = match page.arm_passkey(main, &loaded).await {
                Ok(armed) => armed,
                Err(e) => return Ok(Err(arm_refused(&e))),
            };
            // The page gives up the request it waits on, and asks the browser's own `get` again only
            // inside this call's last step, with the key armed: nothing left in the page reaches Chrome's
            // own WebAuthn later, so never the OS's own dialog.
            let reasked = page.passkey_reask(main).await;
            // `Unsure`: the page did not say, and can no longer ask; whatever it asked has had the key.
            // `No` with the page's request answered meanwhile (the first call gave it a credential): the
            // page is signing in, and handing it over would be a wall it is not. Each time the page's
            // request settles, and what it shows next is the answer. A page that took the credential has
            // usually left the document by now, whose counts went with it; `observe` then reports it as
            // moved, with the key taken down first.
            let given = reasked != Reasked::No || answered_meanwhile(r, main, top, document, own).await;
            if reasked != Reasked::Asked && (r.paused() || !r.is_current()) {
                // The owner took the page, or it ended, while it was asked again: say so, as before the
                // press, rather than read a page that is no longer the sign-in's.
                armed.remove().await;
                return Err(if r.paused() {
                    Outcome::of("owner-has-page")
                } else {
                    Outcome::with("failed", "page-ended")
                });
            }
            if given {
                return Ok(Ok((armed, before, document)));
            }
            // Not asked again: the wall is the owner's.
            armed.remove().await;
            return Ok(Err("asked-late"));
        }
    };
    let armed = match page.arm_passkey(main, &loaded).await {
        Ok(armed) => armed,
        Err(e) => return Ok(Err(arm_refused(&e))),
    };
    match page.press_element(control).await {
        Ok(()) => {}
        Err(ClickError::NotPressed(e)) => {
            armed.remove().await;
            return Err(unpressed(&e));
        }
        Err(ClickError::Pressed(_)) => {
            let _ = page.mouse_reset().await;
        }
    }
    Ok(Ok((armed, before, document)))
}

/// The main document's own passkey counts, or `None` where it did not say within a second.
async fn own_asks(page: &Page, main: &FrameId) -> Option<PasskeyAsks> {
    timeout(ms(1000), page.passkey_asks(main)).await.ok()?.ok()?
}

/// Whether the page's request was answered while it was asked again: by the main document's counts, or by
/// having left that document. A page between two documents answers no read, so silence is asked again
/// rather than taken for a no.
async fn answered_meanwhile(
    r: &dyn SignInRecord,
    main: &FrameId,
    top: &str,
    document: Option<u64>,
    before: PasskeyAsks,
) -> bool {
    let until = Instant::now() + ms(2000);
    while r.is_current() && !r.paused() {
        // A lost link says nothing of the request: only the page, attached again, does.
        if r.detached() {
            let _ = timeout(ms(4000), r.recover()).await;
            if r.detached() {
                return false;
            }
        }
        let page = r.page();
        // Read before the document is looked at: counts of a new one are never taken for the old one's.
        let now = own_asks(&page, main).await;
        let left = !on(&page, main, top) || replaced(&page, main, document).await;
        if !r.detached() {
            if left {
                return true;
            }
            if let Some(now) = now {
                return now.answered > before.answered;
            }
        }
        if Instant::now() >= until {
            return false;
        }
        sleep(ms(100)).await;
    }
    false
}

/// The wall's word for a step of arming the key that failed: `extension-refused` only for a method the
/// bridge code Chrome runs does not relay (code older than 0.6.3: status says `staleBridge`), otherwise
/// the step that failed. The trace (`tracing`, read only where a subscriber runs, as in tests; the
/// service installs none) keeps Chrome's or the bridge's own answer, which names a method and never the
/// key (SR-93); for direct mode, which runs in the page and so could answer with the page's text, only
/// the step (SR-41).
fn arm_refused(e: &ArmError) -> &'static str {
    if e.step == ArmStep::Direct {
        tracing::warn!("a saved passkey was not armed: the frame's direct mode did not turn on");
        return "direct-refused";
    }
    tracing::warn!("a saved passkey was not armed: {e}");
    if e.error.to_string().contains("CDP method not allowed: ") {
        return "extension-refused";
    }
    match e.step {
        ArmStep::Environment => "webauthn-refused",
        ArmStep::Authenticator => "authenticator-refused",
        ArmStep::Key => "key-refused",
        ArmStep::OnLoad => "on-load-refused",
        ArmStep::Direct => "direct-refused",
    }
}

/// Until the page's request settles or the page moves on, then the key comes down, then what the page
/// asks for next, as `observe` reads it after a send. The counts are the page's main world's, so it can
/// forge them; that only changes what this page's own sign-in reports. `no_handle` is why the key was
/// loaded without its user handle: where the page asked and still shows a passkey wall, that is the
/// word, as the likeliest cause and the one that can be mended. A page that moved on and asks again most
/// likely took the key and wants another, so it keeps its own word. `document` is the one the key was
/// given on ([`document_of`]): a site can bring its next step on the same path.
#[expect(clippy::too_many_arguments, reason = "what the call learned, as `arm_and_press` takes")]
async fn observe(
    host: &dyn Host,
    r: &dyn SignInRecord,
    main: &FrameId,
    top: &str,
    mut document: Option<u64>,
    armed: VirtualKey,
    mut before: PasskeyAsks,
    no_handle: Option<&'static str>,
    start: Instant,
) -> Outcome {
    let t = host.options().times();
    let page = r.page();
    let or_no_handle = |wall: Outcome| match no_handle {
        Some(why) => wall.why(why),
        None => wall,
    };
    let end = (Instant::now() + ms(t.observe_ms)).min(start + ms(t.call_ms));
    let (mut moved, mut renewed, mut asked, mut answered) = (false, false, false, None);
    let (mut seen, mut until) = (document, end);
    while Instant::now() < until && r.is_current() {
        if r.detached() || !on(&page, main, top) {
            moved = true;
            break;
        }
        if let Some(now) = passkey::read(&page).await
            && now.asked > before.asked
        {
            asked = true;
            until = end;
            if now.pending == 0 {
                answered = Some(now.answered > before.answered);
                // The document that took the key, where the button opened its page again to ask.
                document = seen;
                break;
            }
        } else if replaced(&page, main, seen).await {
            // Another document on the same path, whose counts start at none: the old one's are gone. It may
            // be the next step, or ask for the key itself as it loads, so the key stays a little longer.
            (renewed, asked, before) = (true, false, PasskeyAsks::default());
            seen = document_of(&page, main).await;
            until = (Instant::now() + ms(2000)).min(end);
        }
        sleep(ms(200)).await;
    }
    armed.remove().await;
    if !r.is_current() {
        return Outcome::of("unknown");
    }
    // Never asked in time, or asked and not answered with the key: the owner's to give.
    if !moved && answered.is_none() && (asked || !renewed) {
        let wall = passkey_wall().why("not-asked");
        return if asked { or_no_handle(wall) } else { wall };
    }
    if !moved && answered == Some(false) {
        return or_no_handle(passkey_wall().why("not-accepted"));
    }
    let mut next = None;
    // The document the key was given on, still showing how it asked: a site that signs in on its server
    // leaves it up meanwhile (PayPal, for several seconds), so it is no step to go on with, and no refusal,
    // until it has stayed for as long as a password's form may. Another document gets the settle time.
    let mut same = false;
    let last = (Instant::now() + ms(t.observe_ms)).min(start + ms(t.call_ms));
    let mut stop = (Instant::now() + ms(t.settle_ms)).min(last);
    loop {
        if r.detached() {
            let _ = timeout(ms(4000), r.recover()).await;
        }
        // Fresh each time, as a link lost and made again is another `Page`; and asked before the read, so
        // a page that moves on during it is read once more.
        let page = r.page();
        let here = on(&page, main, top) && !replaced(&page, main, document).await;
        // Still not attached: `page` is the lost link's, which cannot say what document a read would find.
        let read = if r.detached() {
            None
        } else {
            timeout(ms(4000), scan(r)).await.ok().flatten().filter(|s| s.main_read)
        };
        let unread = read.is_none();
        if let Some(read) = read {
            same = here && !passkey::waiting(&page).await && still_asks(&read, host.refuses_pay());
            next = Some(read);
            if same {
                stop = (Instant::now() + ms(t.settle_ms)).min(last);
            }
        }
        let moved_on = !same && next.as_ref().is_some_and(|n| n.chosen.is_some());
        // One look without an answer does not end the wait for a form that was still up before it.
        let until = if same { last } else { stop };
        if moved_on || Instant::now() >= until || !r.is_current() {
            // The last look got no answer: what the page shows now is not known to be that form.
            if same && unread {
                return Outcome::of("submitted");
            }
            break;
        }
        sleep(ms(400)).await;
    }
    let page = r.page();
    let Some(next) = next else { return Outcome::of("unknown") };
    let refused = refusal(&next, host.refuses_pay());
    // After navigation the destination can be a feed linking to a discussion of passkeys.
    // On the original page keep recognizing a rejection, even a text-only one.
    let another = refused.as_ref().is_some_and(is_passkey_wall)
        && (on(&page, main, top) || next.reports.iter().any(|f| super::flag(&f.report, "passkeyPrompt")));
    if another || passkey::waiting(&page).await {
        let wall = passkey_wall().why("asked-again");
        // Looked at again here: a site opens its next page only after its request settled.
        let moved = moved || r.detached() || !on(&page, main, top);
        return if moved { wall } else { or_no_handle(wall) };
    }
    match (&next.chosen, refused) {
        (Some(_), _) if same => Outcome::with("submitted", "form-still-shown"),
        (Some(_), None) => Outcome::of("next-step"),
        _ => Outcome::of("submitted"),
    }
}

/// Whether the document the key was given on still shows what it may have shown before: a passkey button,
/// or a login form, one phantab could not send included (`passkeyOnly` presses the passkey button beside
/// it) or one the site locks meanwhile. A form that asks for a code is the next step, on the same document.
fn still_asks(read: &Scan, refuses_pay: bool) -> bool {
    let form = read.chosen.as_ref().is_some_and(|c| !super::flag(&c.report, "code"));
    match refusal(read, refuses_pay) {
        None => form,
        Some(refused) => {
            is_passkey_wall(&refused)
                || form
                    && matches!(
                        refused.reason,
                        Some("no-clear-submit" | "not-sign-in-step" | "field-not-editable")
                    )
        }
    }
}

#[cfg(test)]
mod tests {
    use phantab_cdp::{ArmError, ArmStep, CdpError};

    use super::arm_refused;

    fn refused(step: ArmStep, error: CdpError) -> &'static str {
        arm_refused(&ArmError { step, error: Box::new(error) })
    }

    #[test]
    fn a_refused_arm_names_its_step_and_only_an_off_list_method_names_the_extension() {
        let chrome = || CdpError::Other("Invalid parameters".into());
        assert_eq!(refused(ArmStep::Environment, chrome()), "webauthn-refused");
        assert_eq!(refused(ArmStep::Authenticator, chrome()), "authenticator-refused");
        assert_eq!(refused(ArmStep::Key, chrome()), "key-refused");
        assert_eq!(refused(ArmStep::OnLoad, chrome()), "on-load-refused");
        assert_eq!(refused(ArmStep::Direct, chrome()), "direct-refused");
        // Direct mode runs in the page, so what it throws is the page's: it names nothing.
        let thrown =
            CdpError::Evaluation { name: None, message: "CDP method not allowed: x".into(), value: None };
        assert_eq!(refused(ArmStep::Direct, thrown), "direct-refused");
        let timed_out = CdpError::Timeout { method: "WebAuthn.addCredential".into() };
        assert_eq!(refused(ArmStep::Key, timed_out), "key-refused");
        // What the bridge says of a method off its list, as the service passes it on.
        let off_list = |m: &str| {
            CdpError::Other(format!(
                "CDP method not allowed: {m}. The phantab bridge extension is older than this phantab: reload it at chrome://extensions."
            ))
        };
        assert_eq!(refused(ArmStep::Key, off_list("WebAuthn.addCredential")), "extension-refused");
        assert_eq!(refused(ArmStep::Environment, off_list("WebAuthn.enable")), "extension-refused");
        let protocol = CdpError::Protocol {
            method: "WebAuthn.enable".into(),
            code: None,
            message: "CDP method not allowed: WebAuthn.enable".into(),
            data: None,
        };
        assert_eq!(refused(ArmStep::Environment, protocol), "extension-refused");
    }
}
