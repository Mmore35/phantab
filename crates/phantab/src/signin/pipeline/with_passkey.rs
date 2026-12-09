//! A passkey wall signed in with a saved passkey (THREAT-MODEL SR-93), where the host
//! allows it ([`Host::passkeys`]: `guardrails: parity`). `None` from [`sign_in`] is the wall as before:
//! the tab goes to the owner.
//!
//! One call: a request the page already made and is waiting on (it asked on load, as GitHub's
//! two-factor page does), or else the one passkey control in the main document ([`PASSKEY_CONTROL`]) →
//! the top URL secure and Chrome's frame tree on it → the guard → the provider, for `want: ["passkey"]`
//! and that URL alone → the key's `rpId` the page's site or above it → in the queue, the page unchanged,
//! the send recorded, the key armed on this tab ([`Page::arm_passkey`]) and the control pressed, or, for
//! a waiting request, the key armed for the page's next documents too ([`Page::arm_passkey_on_load`])
//! and the page opened again at its address: the waiting request cannot move to a key armed after it,
//! and the new document asks again → until the page's request settles or the page moves on, then the
//! key taken down whatever happened → what the page asks next.
//!
//! Anything that stops it before the key is armed (no key, two, a key for another site, another
//! account's, a page not on HTTPS) leaves the wall to the owner, as before: never a refusal the
//! hand-off would not have been.
//!
//! The key goes only to Chrome, as the `WebAuthn` commands' parameters, never into the page, a result
//! or a log. Every way out of the press removes it; a call dropped mid-way removes it from a spawned
//! task ([`phantab_cdp::VirtualKey`]).

use phantab_cdp::{ClickError, FrameId, JsHandle, Page, PasskeyAsks, VirtualKey, VirtualPasskey};

/// How the armed key is asked for: the page's one passkey control pressed, or the page opened again
/// because it asks on load.
enum Press<'a> {
    Control(&'a JsHandle),
    Reopen,
}
use serde_json::Value;
use tokio::time::{Instant, sleep, timeout};

use super::super::host::{Host, SignInRecord};
use super::super::label::Outcome;
use super::super::options::ms;
use super::super::page::PASSKEY_CONTROL;
use super::super::passkey;
use super::super::provider::Answer;
use super::super::seal::Request;
use super::super::secret::{Passkey, Secret};
use super::super::source;
use super::super::web::{host_of, same_document, secure, strip};
use super::{HELD, Thrown, is_passkey_wall, passkey_wall, refusal, scan, top_href, unpressed};
use crate::sign_in_guard::{
    account_stopped, host_stopped, now_millis, read_guard, record_send, stop_account,
};

/// Whether the tab's main frame is still `main`, on the document `top` names.
fn on(page: &Page, main: &FrameId, top: &str) -> bool {
    page.main_frame().ok().as_ref() == Some(main)
        && page.frame_info(main).is_some_and(|f| !f.detached && same_document(top, &f.url))
}

/// Signs in on a passkey wall with the provider's saved passkey for the page's site, or `None` to hand
/// the wall to the owner: passkeys off, no request waiting and no single passkey control, or no
/// passkey the provider would release.
pub(super) async fn sign_in(
    host: &dyn Host,
    r: &dyn SignInRecord,
    args: &Value,
    start: Instant,
) -> Result<Option<Outcome>, Thrown> {
    if !host.passkeys() {
        return Ok(None);
    }
    let page = r.page();
    let Ok(main) = page.main_frame() else { return Ok(None) };
    if passkey::waiting(&page).await {
        return Box::pin(with_control(host, r, args, start, &main, Press::Reopen)).await;
    }
    let found = timeout(ms(3000), page.evaluate_handle(&main, PASSKEY_CONTROL, vec![])).await;
    let Some(control) = found.ok().and_then(Result::ok) else { return Ok(None) };
    let out = if control.is_nullish() {
        Ok(None)
    } else {
        Box::pin(with_control(host, r, args, start, &main, Press::Control(&control))).await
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
) -> Result<Option<Outcome>, Thrown> {
    let options = host.options();
    let (t, allow_loopback) = (options.times(), options.allow_loopback());
    let guard_file = host.guard_file();
    let Some(top) = top_href(r).await else { return Ok(Some(Outcome::of("not-ready"))) };
    let Some(top) = top.as_str().map(str::to_owned) else { return Ok(Some(Outcome::of("not-ready"))) };
    if !secure(&top, allow_loopback)? {
        return Ok(None);
    }
    let url = strip(&top)?;
    let hosts = vec![host_of(&url)?];
    if !on(&r.page(), main, &top) {
        return Ok(Some(Outcome::of("not-ready")));
    }
    let Ok(guard) = read_guard(&guard_file) else { return Ok(Some(Outcome::with("stopped", "guard-file"))) };
    if let Some(why) = host_stopped(&guard, &hosts)? {
        return Ok(Some(Outcome::with("stopped", why)));
    }
    if start.elapsed() >= ms(t.fill_by_ms) {
        return Ok(Some(Outcome::of("busy")));
    }
    let held = r.account().filter(|(_, at)| at.elapsed() < HELD).map(|(key, _)| key);
    let account = args.get("account").and_then(Value::as_str).filter(|a| !a.is_empty()).map(str::to_owned);
    let request = Request { urls: vec![url], account, account_key: held.clone(), want: vec!["passkey"] };
    let left = (start + ms(t.fill_by_ms)).saturating_duration_since(Instant::now());
    let source = source::open_for(
        host.provider().as_ref(),
        &host.bitwarden_dir(),
        source::vault_arg(args).ok().flatten(),
    );
    // No passkey the provider would release, whatever the reason, leaves the wall the owner's.
    let Answer::Ok { values, account_key: key } = source.ask(&request, ms(t.provider_ms).min(left)).await
    else {
        return Ok(None);
    };
    let Some(saved) = values.passkey.as_ref() else { return Ok(None) };
    // Another account's key, or a key for another site, never loads (SR-93), even one Chrome would
    // refuse to use here anyway: the owner chooses.
    if held.as_ref().is_some_and(|h| *h != key) || !saved.fits(&hosts[0]) {
        return Ok(None);
    }
    let Ok(guard) = read_guard(&guard_file) else { return Ok(Some(Outcome::with("stopped", "guard-file"))) };
    if let Some(why) = account_stopped(&guard, &key)? {
        return Ok(Some(Outcome::with("stopped", why)));
    }
    r.set_account(key.clone());
    let queued = Box::pin(arm_and_press(host, r, main, press, &top, saved, &key, &hosts, start));
    let (armed, before) = match host.serializer().run(queued).await {
        Ok(armed) => armed,
        Err(out) => return Ok(Some(out)),
    };
    let outcome = observe(host, r, main, &top, armed, before, start).await;
    if outcome.status == "unknown" {
        drop(stop_account(&guard_file, &key, &hosts, "unknown").await);
    }
    Ok(Some(outcome))
}

/// The queued part, as a fill and click are: the page unchanged since it was read, the send recorded
/// (a passkey is no password, so it does not count towards the limit), the key armed, the control
/// pressed. The armed key and the page's passkey counts before the press, once the press may have gone.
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
) -> Result<(VirtualKey, PasskeyAsks), Outcome> {
    if !r.is_current() {
        return Err(Outcome::with("failed", "page-ended"));
    }
    if r.paused() {
        return Err(Outcome::of("owner-has-page"));
    }
    if start.elapsed() > ms(host.options().times().fill_by_ms) {
        return Err(Outcome::of("busy"));
    }
    let page = r.page();
    if r.detached()
        || top_href(r).await.as_ref().and_then(Value::as_str) != Some(top)
        || !on(&page, main, top)
    {
        return Err(Outcome::of("not-ready"));
    }
    match record_send(&host.guard_file(), key, hosts, false, now_millis()).await {
        Ok(None) => {}
        Ok(Some(why)) => return Err(Outcome::with("stopped", why)),
        Err(_) => return Err(Outcome::with("stopped", "guard-file")),
    }
    let Some(before) = passkey::read(&page).await else { return Err(Outcome::of("not-ready")) };
    let loaded = VirtualPasskey {
        credential_id: saved.credential_id.expose(),
        rp_id: &saved.rp_id,
        user_handle: saved.user_handle.as_ref().map(Secret::expose),
        private_key: saved.private_key.expose(),
    };
    // Chrome refused a step (an extension too old to allow the `WebAuthn` commands among them): the
    // owner gives the passkey, as before.
    let control = match press {
        Press::Control(control) => control,
        Press::Reopen => {
            let Ok(armed) = page.arm_passkey_on_load(main, &loaded).await else { return Err(passkey_wall()) };
            // A GET of the address the page shows, never a reload that could post a form again. The new
            // document's counts start at none.
            let t = host.options().times();
            let left = (start + ms(t.call_ms)).saturating_duration_since(Instant::now());
            if page.goto(top, ms(t.observe_ms).min(left)).await.is_err() && !r.is_current() {
                armed.remove().await;
                return Err(Outcome::with("failed", "page-ended"));
            }
            return Ok((armed, PasskeyAsks::default()));
        }
    };
    let Ok(armed) = page.arm_passkey(main, &loaded).await else { return Err(passkey_wall()) };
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
    Ok((armed, before))
}

/// Until the page's request settles or the page moves on, then the key comes down, then what the page
/// asks for next, as `observe` reads it after a send. The counts are the page's main world's, so it can
/// forge them; that only changes what this page's own sign-in reports.
async fn observe(
    host: &dyn Host,
    r: &dyn SignInRecord,
    main: &FrameId,
    top: &str,
    armed: VirtualKey,
    before: PasskeyAsks,
    start: Instant,
) -> Outcome {
    let t = host.options().times();
    let page = r.page();
    let end = (Instant::now() + ms(t.observe_ms)).min(start + ms(t.call_ms));
    let (mut moved, mut answered) = (false, None);
    while Instant::now() < end && r.is_current() {
        if r.detached() || !on(&page, main, top) {
            moved = true;
            break;
        }
        if let Some(now) = passkey::read(&page).await
            && now.asked > before.asked
            && now.pending == 0
        {
            answered = Some(now.answered > before.answered);
            break;
        }
        sleep(ms(200)).await;
    }
    armed.remove().await;
    if !r.is_current() {
        return Outcome::of("unknown");
    }
    // Never asked in time, or asked and not answered with the key: the owner's to give.
    if !moved && answered != Some(true) {
        return passkey_wall();
    }
    let mut next = None;
    let stop = (Instant::now() + ms(t.settle_ms)).min(start + ms(t.call_ms));
    loop {
        if let Some(read) = timeout(ms(4000), scan(r)).await.ok().flatten().filter(|s| s.main_read) {
            next = Some(read);
        }
        if next.as_ref().is_some_and(|n| n.chosen.is_some()) || Instant::now() >= stop || !r.is_current() {
            break;
        }
        sleep(ms(400)).await;
    }
    let Some(next) = next else { return Outcome::of("unknown") };
    let refused = refusal(&next);
    if refused.as_ref().is_some_and(is_passkey_wall) || passkey::waiting(&r.page()).await {
        return passkey_wall();
    }
    match (&next.chosen, refused) {
        (Some(_), None) => Outcome::of("next-step"),
        _ => Outcome::of("submitted"),
    }
}
