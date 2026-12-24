//! `browser_save_authenticator` (phantab's own: THREAT-MODEL T106, SR-99): on a site's two-factor setup page,
//! reads the setup key the site shows as a QR code, and saves it in the one-time-code field of the login a
//! sign-in there uses. From then on `browser_sign_in` fills that site's codes, so no one has to hold a
//! phone. The agent never sees the key: it is redacted from everything phantab returns, and screenshots of
//! the tab are refused, from before it is saved. Only an [`Outcome`] literal leaves.
//!
//! The key is read from an `otpauth://` link in the page, or else from a picture of it: first what the
//! window shows, then the whole page. A key written out as text is not taken, since nothing on the page
//! says what such a text is for. Two different keys are refused rather than chosen between.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use phantab_cdp::{BoundingBox, Page};
use serde_json::{Value, json};
use tokio::time::{Instant, timeout};
use zeroize::Zeroizing;

use super::host::{Host, Phase, SignInRecord};
use super::label::{Outcome, label_save_key};
use super::options::{debug_logging_on, ms};
use super::page::AUTHENTICATOR_LINKS;
use super::passwordless;
use super::pipeline::{HELD, Running, start_reblank, top_href, unattached, unread};
use super::seal::Request;
use super::secret::{Echo, Scrubbed};
use super::setup_key::{NotAKey, SetupKey};
use super::source::{self, CredentialSource, SaveKeyRequest};
use super::web::{host_of, secure, strip};
use crate::engine_api::{EngineError, EngineResult};
use crate::sign_in_guard::{host_stopped, read_guard};

/// The most of a page that is pictured whole, in CSS pixels a side and in all: the part of a longer one a
/// person scrolls to is pictured as the window shows it.
const LONGEST_SIDE: f64 = 16_000.0;
const MOST_AREA: f64 = 16_000_000.0;

/// What the call was asked, checked before anything starts.
struct Asks {
    account: Option<String>,
    vault: Option<String>,
    replace: bool,
}

/// What a page holds: its keys, and the first reason a link was not one.
#[derive(Default)]
struct Seen {
    keys: Vec<SetupKey>,
    not: Option<NotAKey>,
}

impl Seen {
    fn add(&mut self, link: &str) {
        match SetupKey::read(link) {
            Ok(key) if self.keys.iter().any(|k| k.same(&key)) => {}
            Ok(key) => self.keys.push(key),
            Err(why) => self.not = self.not.or(Some(why)),
        }
    }

    /// The page's one key, or why there is none.
    fn one(mut self) -> Result<SetupKey, Outcome> {
        let not = |why| Err(Outcome::with("not-a-setup", why));
        match (self.keys.len(), self.not) {
            (1, _) => self.keys.pop().ok_or(Outcome::FAILED),
            (0, Some(NotAKey::NotTimeBased)) => not("not-time-based"),
            (0, Some(NotAKey::Shape)) => not("key-shape"),
            (0, _) => not("no-key"),
            _ => not("several-keys"),
        }
    }
}

/// The links of the page's own document. Frames are not read: a setup link in one is another site's.
async fn links(page: &Page, seen: &mut Seen) {
    let Ok(main) = page.main_frame() else { return };
    let Ok(Ok(found)) = timeout(ms(3000), page.evaluate(&main, AUTHENTICATOR_LINKS, vec![])).await else {
        return;
    };
    let found = Scrubbed(found);
    for link in found.0.as_array().into_iter().flatten().filter_map(Value::as_str) {
        seen.add(link);
    }
}

/// One picture of the page, as a PNG: of what the window shows, or of `clip`.
async fn picture(page: &Page, clip: Option<BoundingBox>) -> Option<Zeroizing<Vec<u8>>> {
    let shot = Zeroizing::new(timeout(ms(10_000), page.capture(true, 0, clip)).await.ok()?.ok()?);
    base64::engine::general_purpose::STANDARD.decode(shot.as_bytes()).map(Zeroizing::new).ok()
}

/// The whole page in one picture: the code may be below what the window shows.
async fn whole_picture(page: &Page) -> Option<Zeroizing<Vec<u8>>> {
    let b = timeout(ms(3000), page.full_page()).await.ok()?.ok()?;
    let fits = b.width <= LONGEST_SIDE && b.height <= LONGEST_SIDE && b.width * b.height <= MOST_AREA;
    if fits { picture(page, Some(b)).await } else { None }
}

/// Adds a picture's QR codes. `false` when no picture came or the decoder gave up on it.
async fn codes(png: Option<Zeroizing<Vec<u8>>>, wait: Duration, seen: &mut Seen) -> bool {
    let Some(png) = png else { return false };
    let Some(found) = crate::qr::read(&png, Instant::now() + wait).await else { return false };
    for link in &found {
        seen.add(link.expose());
    }
    true
}

/// The page's one key. Only what asks Chrome runs in the engine's turn: a picture is decoded after the
/// turn is given back, so a slow one holds up no other page. A link that is no key does not end the
/// search: the QR code beside it may be one.
async fn look(host: &dyn Host, page: &Page) -> Result<SetupKey, Outcome> {
    let wait = ms(host.options().times().decode_ms);
    let mine = page.clone();
    let (mut seen, shown) = host
        .serializer()
        .run(Box::pin(async move {
            let mut seen = Seen::default();
            links(&mine, &mut seen).await;
            let shown = if seen.keys.is_empty() { picture(&mine, None).await } else { None };
            (seen, shown)
        }))
        .await;
    if !seen.keys.is_empty() {
        return seen.one();
    }
    let mut pictured = codes(shown, wait, &mut seen).await;
    if !seen.keys.is_empty() {
        return seen.one();
    }
    let mine = page.clone();
    let whole = host.serializer().run(Box::pin(async move { whole_picture(&mine).await })).await;
    pictured |= codes(whole, wait, &mut seen).await;
    if seen.keys.is_empty() && seen.not.is_none() && !pictured {
        return Err(Outcome::of("not-ready"));
    }
    seen.one()
}

async fn run(
    host: &dyn Host,
    r: &Arc<dyn SignInRecord>,
    asks: &Asks,
    given: Option<&dyn CredentialSource>,
    start: Instant,
) -> Result<Outcome, Outcome> {
    let options = host.options();
    let t = options.times();
    let href = async || top_href(r.as_ref()).await.and_then(|v| v.as_str().map(str::to_owned));
    let top = href().await.ok_or(Outcome::of("not-ready"))?;
    if !secure(&top, options.allow_loopback()).map_err(|_| Outcome::FAILED)? {
        return Err(Outcome::with("not-a-setup", "not-https"));
    }
    let site = host_of(&top).map_err(|_| Outcome::FAILED)?;
    let guard = read_guard(&host.guard_file()).map_err(|_| Outcome::with("stopped", "guard-file"))?;
    if let Some(why) = host_stopped(&guard, std::slice::from_ref(&site)).map_err(|_| Outcome::FAILED)? {
        return Err(Outcome::with("stopped", why));
    }
    // SR-90: no agent script runs on a document whose key phantab is about to keep.
    if !host.mark_fill(r.as_ref()).await {
        return Err(Outcome::with("failed", "page-moved"));
    }
    let page = r.page();
    let key = look(host, &page).await?;
    // Hidden from the agent before anything else happens with it, so no later failure leaves it shown.
    let hidden = Echo::new(&key.forms(), None, true).ok_or(Outcome::FAILED)?;
    host.echoed(r.as_ref(), Arc::new(hidden));
    if !r.is_current() {
        return Err(Outcome::with("failed", "page-ended"));
    }
    // The site may have loaded the page anew at the same address while a picture was decoded: the document
    // that shows the key now is marked too.
    if !host.mark_fill(r.as_ref()).await {
        return Err(Outcome::with("failed", "page-moved"));
    }
    if r.paused() {
        return Err(Outcome::of("owner-has-page"));
    }
    // The page is still the one the key was read from, and no script has run on it since.
    if host.scripted(r.as_ref(), SCRIPTED).is_some() {
        return Err(Outcome::of("refused"));
    }
    if href().await.as_deref() != Some(top.as_str()) {
        return Err(Outcome::with("failed", "page-moved"));
    }
    let held = r.account().filter(|(_, at)| at.elapsed() < HELD).map(|(key, _)| key);
    let request = SaveKeyRequest {
        login: Request {
            urls: vec![strip(&top).map_err(|_| Outcome::FAILED)?],
            account: asks.account.clone(),
            account_key: held.filter(|h| !passwordless::ours(h)),
            want: Vec::new(),
        },
        key,
        replace: asks.replace,
    };
    let opened;
    let source: &dyn CredentialSource = if let Some(s) = given {
        s
    } else {
        opened = source::open_for(host.provider().as_ref(), &host.bitwarden_dir(), asks.vault.as_deref());
        opened.as_ref()
    };
    let left = (start + ms(t.call_ms)).saturating_duration_since(Instant::now());
    Ok(source.save_key(&request, ms(t.provider_ms).min(left)).await)
}

/// What the call is named in a refusal for a page a script ran on.
pub(crate) const SCRIPTED: &str = "authenticator setup";

/// The `browser_save_authenticator` call. Answers a label, or the errors the prologue throws (an unknown
/// page, a bad argument, a held site).
///
/// # Errors
/// `Unknown page or page belongs to another agent session.`, a bad argument, a page a script ran on, or
/// the engine's lock error.
pub async fn save_authenticator(host: &dyn Host, client: &str, args: &Value) -> EngineResult {
    save_from(host, client, args, None).await
}

/// Test builds only: [`save_authenticator`] with a source held in memory instead of the configured one.
///
/// # Errors
/// As [`save_authenticator`].
#[cfg(feature = "test-seams")]
pub async fn save_authenticator_with_source_for_test(
    host: &dyn Host,
    client: &str,
    args: &Value,
    source: &source::MemorySource,
) -> EngineResult {
    save_from(host, client, args, Some(source as &dyn CredentialSource)).await
}

async fn save_from(
    host: &dyn Host,
    client: &str,
    args: &Value,
    given: Option<&dyn CredentialSource>,
) -> EngineResult {
    let page_id = args.get("pageId").unwrap_or(&Value::Null);
    let Some(r) = host.record(page_id, client) else {
        return Err(EngineError("Unknown page or page belongs to another agent session.".into()));
    };
    // A key a script may have drawn is not the site's (THREAT-MODEL SR-90).
    if let Some(refused) = host.scripted(r.as_ref(), SCRIPTED) {
        return Err(refused);
    }
    let answer = |o: Outcome| Ok(label_save_key(&o));
    if r.paused() {
        return answer(Outcome::of("owner-has-page"));
    }
    match r.sign_in() {
        Some(Phase::Running) => return answer(Outcome::of("busy")),
        Some(Phase::Unblanked) => {
            start_reblank(&r);
            return answer(Outcome::with("failed", "blank-unconfirmed"));
        }
        None => {}
    }
    let account = args.get("account").and_then(Value::as_str).filter(|a| !a.is_empty()).map(str::to_owned);
    let vault = source::vault_arg(args).map_err(EngineError)?.map(str::to_owned);
    let asks = Asks { account, vault, replace: args.get("replace") == Some(&json!(true)) };
    if given.is_none() && !source::has_source(host.provider().as_ref()) {
        return answer(Outcome::of("no-provider"));
    }
    // A log above `info` could carry what the CDP layer sends and receives (SR-42).
    if debug_logging_on() && !host.options().ignore_debug_logging() {
        return answer(Outcome::with("failed", "debug-logging"));
    }
    host.lock(r.as_ref())?;
    let start = Instant::now();
    r.touch();
    r.set_sign_in(Some(Phase::Running));
    let _running = Running(Arc::clone(&r));
    let outcome = match r.recover().await {
        Ok(()) => {
            let out = Box::pin(run(host, &r, &asks, given, start)).await.unwrap_or_else(|why| why);
            unread(r.as_ref(), out).await
        }
        Err(_) => unattached(r.as_ref()),
    };
    answer(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_key_is_taken_and_two_are_not_chosen_between() {
        let see = |links: &[&str]| {
            let mut seen = Seen::default();
            for link in links {
                seen.add(link);
            }
            seen.one().map(|_| ()).map_err(|o| (o.status, o.reason))
        };
        let a = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ";
        let a_again = "otpauth://totp/other?secret=gezdgnbvgy3tqojq&digits=6";
        let b = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJA";
        let hotp = "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=0";
        let not = |why| Err(("not-a-setup", Some(why)));
        assert_eq!(see(&[a]), Ok(()));
        assert_eq!(see(&[a, a_again]), Ok(()), "the same key twice is one key");
        assert_eq!(see(&[a, b]), not("several-keys"));
        assert_eq!(see(&[]), not("no-key"));
        assert_eq!(see(&[hotp]), not("not-time-based"));
        assert_eq!(see(&["otpauth://totp/x"]), not("key-shape"));
    }
}
