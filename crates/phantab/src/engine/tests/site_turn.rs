//! One session at a time gets a site's check or sign-in (`engine/site_turn.rs`), with the real engine: what
//! waits, what never does, and what an unanswered check leaves.

use super::super::record::{CheckKind, CheckState};
use super::super::site_turn::{Asker, Standing};
use super::super::verify::EXPIRY;
use super::*;

const SHOP: &str = "https://admin.shop.example/";
const LOGIN: &str = "https://accounts.shop.example/login";
const ELSEWHERE: &str = "https://news.example.org/";

/// What a [`site_page`] shows.
#[derive(Default)]
struct Shows {
    url: String,
    loader: u32,
    /// `VERIFY_STATE`'s answer has a wall's title.
    wall: bool,
    /// ... or a form's own "I am human" box.
    widget: bool,
    /// The sign-in finder reports an account field.
    sign_in: bool,
    /// ... in a form with this many other fields to fill.
    other_fields: u32,
    /// ... in one sign-in would refuse, and why.
    refuse: Option<&'static str>,
}

/// A page of a real site's shape: its documents have ids, and what it shows can change.
#[derive(Clone)]
struct SitePage {
    shows: Arc<Mutex<Shows>>,
    events: mpsc::UnboundedSender<TransportEvent>,
}

impl SitePage {
    fn set(&self, f: impl FnOnce(&mut Shows)) {
        f(&mut self.shows.lock().unwrap());
    }

    /// The page goes to `url` without a new document, as a `#` route does; resolves once `r` has it.
    async fn route(&self, r: &Rec, url: &str) {
        self.set(|s| url.clone_into(&mut s.url));
        let params = json!({ "frameId": "F", "url": url });
        let method = "Page.navigatedWithinDocument".into();
        self.events.send(TransportEvent::Event { session: None, method, params }).unwrap();
        assert!(until_true(Duration::from_secs(5), || r.page().url() == url).await);
    }

    /// The page loads a new document at `url`; resolves once `r` has it.
    async fn load(&self, r: &Rec, url: &str) {
        let loader = {
            let mut s = self.shows.lock().unwrap();
            s.loader += 1;
            url.clone_into(&mut s.url);
            format!("L{}", s.loader)
        };
        let event = |method: &str, params: Value| {
            self.events.send(TransportEvent::Event { session: None, method: method.into(), params }).unwrap();
        };
        event("Page.lifecycleEvent", json!({ "frameId": "F", "loaderId": loader, "name": "init" }));
        event("Page.frameNavigated", json!({ "frame": { "id": "F", "url": url, "loaderId": loader } }));
        assert!(
            until_true(Duration::from_secs(5), || {
                let page = r.page();
                page.document() == loader && page.url() == url
            })
            .await
        );
    }
}

async fn site_page(url: &str, set: impl FnOnce(&mut Shows)) -> (Page, SitePage) {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut first = Shows { url: url.to_owned(), loader: 1, ..Shows::default() };
    set(&mut first);
    let site = SitePage { shows: Arc::new(Mutex::new(first)), events: tx };
    let s = site.clone();
    let transport = RelayTransport::from_fn(move |_session, method: String, params: Value| {
        let s = s.clone();
        async move {
            let event = |method: &str, params: Value| {
                let _ = s.events.send(TransportEvent::Event { session: None, method: method.into(), params });
            };
            let shows = s.shows.lock().unwrap();
            Ok(match method.as_str() {
                "Page.getFrameTree" => {
                    let loader = format!("L{}", shows.loader);
                    json!({ "frameTree": { "frame": { "id": "F", "url": shows.url, "loaderId": loader } } })
                }
                // Chrome repeats the events of the document that is there already.
                "Page.setLifecycleEventsEnabled" => {
                    let loader = format!("L{}", shows.loader);
                    event(
                        "Page.lifecycleEvent",
                        json!({ "frameId": "F", "loaderId": loader, "name": "init" }),
                    );
                    json!({})
                }
                "Runtime.enable" => {
                    let main = json!({ "id": 1, "auxData": { "frameId": "F", "isDefault": true } });
                    event("Runtime.executionContextCreated", json!({ "context": main }));
                    json!({})
                }
                "Page.createIsolatedWorld" => {
                    let world = json!({ "id": 2, "name": "phantab", "uniqueId": "w2", "auxData": { "frameId": "F", "isDefault": false, "type": "isolated" } });
                    event("Runtime.executionContextCreated", json!({ "context": world }));
                    json!({ "executionContextId": 2 })
                }
                "Runtime.callFunctionOn" => {
                    let script = params["functionDeclaration"].as_str().unwrap_or("");
                    let value = |v: Value| json!({ "result": { "type": "object", "value": v } });
                    if script == crate::page_js::VERIFY_STATE {
                        value(json!({
                            "wallTitle": shows.wall, "usable": 6, "fields": { "total": 0, "empty": 0 },
                            "humanCheck": shows.widget.then_some("widget"),
                        }))
                    } else if params["returnByValue"] == json!(false) {
                        json!({ "result": { "type": "object", "objectId": "found" } })
                    } else if script.contains("o.report") {
                        value(
                            json!({ "username": shows.sign_in, "passwordCount": 0, "refuse": shows.refuse }),
                        )
                    } else if script == crate::signin::OTHER_FIELD {
                        value(json!(shows.other_fields > 0))
                    } else {
                        json!({ "result": { "type": "boolean", "value": false } })
                    }
                }
                "Page.close" => {
                    let _ = s.events.send(TransportEvent::Closed("Page closed".into()));
                    json!({})
                }
                _ => json!({}),
            })
        }
    });
    let page = Page::attach(Arc::new(transport), None, rx, PageOptions::default()).await.unwrap();
    assert!(until_true(Duration::from_secs(5), || !page.document().is_empty()).await);
    (page, site)
}

/// `owner`'s page on `url`, showing the site's human check in front of everything.
async fn walled(e: &Engine, owner: &str, url: &str) -> (Arc<Rec>, SitePage) {
    let (page, site) = site_page(url, |s| s.wall = true).await;
    (e.record(page, owner, Fields::default()).unwrap(), site)
}

/// `owner`'s page on `url`, asking for a sign-in.
async fn sign_in_page(e: &Engine, owner: &str, url: &str) -> (Arc<Rec>, SitePage) {
    let (page, site) = site_page(url, |s| s.sign_in = true).await;
    (e.record(page, owner, Fields::default()).unwrap(), site)
}

/// An isolated page's own browser: a `DevTools` socket that answers nothing.
async fn own_browser() -> Arc<phantab_cdp::Browser> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/devtools/browser/x", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        std::future::pending::<()>().await;
    });
    Arc::new(phantab_cdp::Browser::connect(&url).await.unwrap())
}

fn state(v: Option<&Value>) -> &str {
    v.and_then(|v| v["state"].as_str()).unwrap_or("none")
}

async fn close(e: &Arc<Engine>, r: &Rec, owner: &str) {
    PageService::call(e.as_ref(), EngineMethod::Close, json!({ "pageId": r.id }), owner).await.unwrap();
}

/// Whether a hand-off of `r`'s own is live.
fn asks_owner(r: &Rec) -> bool {
    r.lock().verification.as_ref().is_some_and(|v| v.current().live())
}

/// Ends `r`'s hand-off as `how` does, and waits for its end.
async fn end(r: &Arc<Rec>, how: impl FnOnce(&Arc<Rec>)) -> CheckState {
    let mut rx = r.lock().verification.as_ref().unwrap().state.subscribe();
    how(r);
    let ended = tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|s| !s.live())).await;
    *ended.expect("the check ends").unwrap()
}

fn expire(r: &Arc<Rec>) {
    let long_ago = tokio::time::Instant::now().checked_sub(EXPIRY).unwrap();
    r.lock().verification.as_mut().unwrap().started = long_ago;
}

fn sign_in_fixture() -> Fixture {
    fixture_profiles_with(Recording::new(), None, None, &[], None, |_, config| {
        config.sign_in_provider = Some(json!({ "command": ["never-started"] }));
    })
}

async fn sign_in(e: &Arc<Engine>, r: &Rec, owner: &str) -> Value {
    PageService::call(e.as_ref(), EngineMethod::SignIn, json!({ "pageId": r.id }), owner).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn an_explicit_show_during_grace_hands_the_same_check_to_the_owner() {
    let f = fixture_at(Recording::new(), Some("https://viewer.invalid".into()));
    let e = &f.engine;
    let (r, _site) = walled(e, "a", SHOP).await;
    r.lock().verify_history.push_back(tokio::time::Instant::now());
    let limited = e.wait_check(&r, Duration::from_secs(15)).await;
    assert_eq!(limited["verification"]["state"], "suspected");
    assert!(limited["verification"].get("link").is_none());

    // A snapshot before following the advice starts another automatic check.
    assert_eq!(state(e.look(&r).await.as_ref()), "checking");
    let id = r.lock().verification.as_ref().unwrap().id;
    let shown = e.show_check(&r).await.unwrap();
    assert_eq!(shown["verification"]["state"], "with-owner");
    assert!(shown["verification"]["link"].is_string());
    assert_eq!(r.lock().verification.as_ref().unwrap().id, id);
    let again = e.show_check(&r).await.unwrap();
    assert_eq!(again["verification"]["link"], shown["verification"]["link"]);
    assert_eq!(r.lock().verify_history.len(), 1);
    assert_eq!(
        limited["verification"]["next"],
        "Phantab reached the automatic pop-up limit for this page or site. If the owner wants to solve it, call browser_show {pageId, verification: true}."
    );
}

#[tokio::test(start_paused = true)]
async fn an_explicit_show_during_grace_does_not_show_a_wall_that_cleared() {
    let f = fixture_at(Recording::new(), Some("https://viewer.invalid".into()));
    let e = &f.engine;
    let (r, site) = walled(e, "a", SHOP).await;
    assert_eq!(state(e.look(&r).await.as_ref()), "checking");
    site.set(|s| s.wall = false);
    let shown = e.show_check(&r).await.unwrap();
    assert_eq!(shown["verification"]["state"], "cleared");
    assert!(shown["verification"].get("link").is_none());
    assert!(!r.lock().paused);
}

/// The owner's report: every agent's page on a site brought its own check. The second one brings none, takes
/// no press meanwhile, and its wait returns when the first one passes; opened again, it goes on.
#[tokio::test]
async fn a_second_sessions_check_on_a_site_waits_for_the_first() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, a_site) = walled(e, "a", SHOP).await;
    let (b, b_site) = walled(e, "b", LOGIN).await;

    assert_eq!(state(e.look(&a).await.as_ref()), "checking");
    let held = e.look(&b).await.expect("the second page is told why it waits");
    assert_eq!(state(Some(&held)), "with-another-chat");
    assert!(!asks_owner(&b) && !b.lock().paused, "no pop-up of its own");
    for told in [held.to_string(), err(e.get(&b.id, "b", true))] {
        assert!(told.contains("nother chat"), "{told}");
        // SR-29, SR-71: nothing of the other session's.
        assert!(!told.contains(&a.id) && !told.contains("link"), "{told}");
    }
    assert!(e.get(&b.id, "b", false).is_ok(), "it can still be read");

    // The agent asking for it brings no second one either.
    let shown = e.show_check(&b).await.unwrap();
    assert_eq!(state(shown.get("verification")), "with-another-chat");
    assert!(!asks_owner(&b));

    let waiting = {
        let (e, b) = (Arc::clone(e), Arc::clone(&b));
        tokio::spawn(async move { e.wait_check(&b, Duration::from_secs(20)).await })
    };
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!waiting.is_finished(), "it waits while the first is live");
    let cleared = end(&a, |_| a_site.set(|s| s.wall = false)).await;
    assert_eq!(cleared, CheckState::Cleared);
    let waited = tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();
    assert_eq!(state(waited.get("verification")), "another-chat-done", "{waited}");
    assert!(!asks_owner(&b), "its old check page still brings no pop-up");
    assert!(e.get(&b.id, "b", true).is_ok(), "and takes the navigation it needs");

    b_site.set(|s| s.wall = false);
    b_site.load(&b, SHOP).await;
    assert!(e.look(&b).await.is_none());
    assert!(b.lock().site_wait.is_none());
}

/// Opened again and still checked, the page asks: the first one's pass did not serve it.
#[tokio::test]
async fn a_page_still_checked_after_it_is_opened_again_brings_its_own() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, a_site) = walled(e, "a", SHOP).await;
    let (b, b_site) = walled(e, "b", SHOP).await;
    e.look(&a).await;
    assert_eq!(state(e.look(&b).await.as_ref()), "with-another-chat");
    // A check page that reloads itself while it waits is still a page from before.
    b_site.load(&b, SHOP).await;
    end(&a, |_| a_site.set(|s| s.wall = false)).await;
    assert_eq!(state(e.look(&b).await.as_ref()), "another-chat-done");
    b_site.load(&b, SHOP).await;
    assert_eq!(state(e.look(&b).await.as_ref()), "checking");
    assert!(asks_owner(&b));
}

/// A check the owner turned down is not brought back by the pages that waited; asked for, it is.
#[tokio::test]
async fn a_check_the_owner_turned_down_is_not_brought_by_the_page_that_waited() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    let (b, b_site) = walled(e, "b", SHOP).await;
    e.look(&a).await;
    e.look(&b).await;
    assert_eq!(end(&a, |r| drop(super::super::Engine::owner_declined(r))).await, CheckState::Declined);
    for _ in 0..2 {
        assert_eq!(state(e.look(&b).await.as_ref()), "another-chat-unanswered");
        assert!(!asks_owner(&b));
        b_site.load(&b, SHOP).await;
    }
    e.show_check(&b).await.unwrap();
    assert!(asks_owner(&b), "the agent's own ask goes on");
}

/// What is never held: the same session's pages, another site, another profile, an isolated page, and a
/// page whose first one is gone.
#[tokio::test]
async fn pages_that_share_no_turn_are_never_held() {
    let f = fixture_profiles(Recording::new(), None, None, &["Profile 2"], None);
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    e.look(&a).await;

    let (same, _) = walled(e, "a", SHOP).await;
    let (site, _) = walled(e, "b", ELSEWHERE).await;
    let other_profile = {
        let (page, _) = site_page(SHOP, |s| s.wall = true).await;
        let fields = Fields { profile: Arc::from("Profile 2"), ..Fields::default() };
        e.record(page, "b", fields).unwrap()
    };
    let (isolated, _) = walled(e, "b", SHOP).await;
    isolated.lock().isolated = Some(own_browser().await);
    for (r, what) in [
        (&same, "the same session"),
        (&site, "another site"),
        (&other_profile, "another profile"),
        (&isolated, "an isolated page"),
    ] {
        assert_eq!(state(e.look(r).await.as_ref()), "checking", "{what}");
        assert!(asks_owner(r), "{what}");
    }

    // An isolated page's check holds nobody, and neither does a closed page's.
    let (c, _) = walled(e, "c", "https://isolated.example.net/").await;
    c.lock().isolated = Some(own_browser().await);
    e.look(&c).await;
    let (d, _) = walled(e, "d", "https://isolated.example.net/").await;
    assert_eq!(state(e.look(&d).await.as_ref()), "checking");
    close(e, &d, "d").await;
    let (g, _) = walled(e, "g", "https://isolated.example.net/").await;
    assert!(until_true(Duration::from_secs(5), || e.take_site(&g, Asker::Page) == Standing::Free).await);
}

/// A contact form's own check is that form's: it holds nobody and waits for nobody, one that asks for an
/// email address beside its message too. On a page that asks for a sign-in it is the site's. Either stays
/// open when nobody answers, with what was typed.
#[tokio::test]
async fn a_forms_own_check_holds_nobody_and_a_sign_in_pages_does() {
    // Its pop-ups are asked for, so they come at once: without an extension each would wait for one.
    let (f, _ext) = connected(Recording::new()).await;
    let e = &f.engine;
    let form = async |owner: &str, set: fn(&mut Shows)| {
        let (page, _) = site_page(SHOP, |s| {
            s.widget = true;
            set(s);
        })
        .await;
        e.record(page, owner, Fields::default()).unwrap()
    };
    let a = form("a", |s| (s.sign_in, s.other_fields) = (true, 1)).await;
    let b = form("b", |s| (s.sign_in, s.refuse) = (true, Some("sign-up"))).await;
    let plain = form("h", |_| {}).await;
    for r in [&a, &b, &plain] {
        e.show_check(r).await.unwrap();
        assert!(asks_owner(r));
    }
    let (w, _) = walled(e, "c", SHOP).await;
    assert_eq!(state(e.look(&w).await.as_ref()), "checking");
    assert_eq!(end(&a, expire).await, CheckState::Expired);
    assert!(has(e, &a) && !a.lock().paused, "the form comes back with its typed work");

    for r in [&b, &plain, &w] {
        end(r, |r| drop(super::super::Engine::owner_declined(r))).await;
    }
    let (c, d) = (form("e", |s| s.sign_in = true).await, form("g", |s| s.sign_in = true).await);
    e.show_check(&c).await.unwrap();
    let shown = e.show_check(&d).await.unwrap();
    assert_eq!(state(shown.get("verification")), "with-another-chat");
    assert!(asks_owner(&c) && !asks_owner(&d));
    // The held page's own report is the wait, not the check its agent would then ask for in vain.
    assert_eq!(state(e.look(&d).await.as_ref()), "with-another-chat");
    assert_eq!(end(&c, expire).await, CheckState::Expired);
    assert!(has(e, &c) && !c.lock().paused, "a sign-in form comes back too");
}

/// A page that waited, then went to an ordinary form, is told of that form's check: the wait is not its
/// business, while the other session has the site and after nobody answered. A sign-in form's is, and a page
/// that waited to sign in and went on to one with no check hears nothing more.
#[tokio::test]
async fn a_form_opened_after_a_wait_is_only_that_form() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    let (b, b_site) = walled(e, "b", SHOP).await;
    let (c, c_site) = sign_in_page(e, "c", LOGIN).await;
    let (d, d_site) = sign_in_page(e, "d", LOGIN).await;
    e.look(&a).await;
    e.look(&b).await;
    assert_eq!(e.take_site(&c, Asker::SignIn), Standing::Held);
    assert_eq!(e.take_site(&d, Asker::SignIn), Standing::Held);

    c_site.set(|s| (s.widget, s.other_fields) = (true, 1));
    c_site.load(&c, SHOP).await;
    assert_eq!(state(e.look(&c).await.as_ref()), "widget");
    c_site.set(|s| s.other_fields = 0);
    assert_eq!(state(e.look(&c).await.as_ref()), "with-another-chat");

    end(&a, |r| drop(super::super::Engine::owner_declined(r))).await;
    b_site.set(|s| (s.wall, s.widget, s.sign_in, s.other_fields) = (false, true, true, 1));
    b_site.load(&b, SHOP).await;
    assert_eq!(state(e.look(&b).await.as_ref()), "widget");
    assert_eq!(state(e.look(&c).await.as_ref()), "another-chat-unanswered");
    assert_eq!(state(e.site_report(&d).as_ref()), "another-chat-unanswered");
    d_site.load(&d, SHOP).await;
    assert!(e.site_report(&d).is_none());
}

/// Refused a sign-in, then gone on to a page of the site that shows the check: that check is reported, with
/// no second pop-up, however the first one ended without a pass.
#[tokio::test]
async fn a_check_met_after_an_unanswered_sign_in_wait_is_reported() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    let (c, c_site) = sign_in_page(e, "c", LOGIN).await;
    e.look(&a).await;
    assert_eq!(e.take_site(&c, Asker::SignIn), Standing::Held);
    end(&a, |r| drop(super::super::Engine::owner_declined(r))).await;

    c_site.set(|s| (s.wall, s.sign_in) = (true, false));
    c_site.load(&c, SHOP).await;
    let said = e.look(&c).await;
    assert_eq!(state(said.as_ref()), "another-chat-unanswered");
    assert_eq!(said.unwrap()["kind"], "wall");
    assert!(c.lock().verification.is_none(), "nothing pops up");
    // Past it, the page is its agent's.
    c_site.set(|s| s.wall = false);
    assert!(e.look(&c).await.is_none());
}

/// Its time runs out just after a reset's reload: a page that has not drawn its new check yet is not solved.
#[tokio::test]
async fn a_page_just_reloaded_for_a_reset_is_not_taken_for_solved() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, site) = walled(e, "a", SHOP).await;
    e.look(&a).await;
    let slot = e.setup.serializer.enter(crate::engine_api::Turn::Exclusive);
    let ended = end(&a, |r| {
        expire(r);
        let (e, r) = (Arc::clone(e), Arc::clone(r));
        tokio::spawn(async move {
            assert!(until_true(Duration::from_secs(5), || e.setup.serializer.places() == 2).await);
            r.lock().verification.as_mut().unwrap().reset_at = Some(tokio::time::Instant::now());
            site.set(|s| s.wall = false);
            drop(slot);
            tokio::time::sleep(Duration::from_secs(3)).await;
            site.set(|s| s.wall = true);
        });
    })
    .await;
    assert_eq!(ended, CheckState::Expired);
    assert!(until_true(Duration::from_secs(5), || !has(e, &a)).await);
}

/// Solved in its last moment: the check is passed, and its page is the agent's again, not closed.
#[tokio::test]
async fn a_check_solved_as_its_time_runs_out_is_passed() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, site) = walled(e, "a", SHOP).await;
    e.look(&a).await;
    let ended = end(&a, |r| {
        site.set(|s| s.wall = false);
        expire(r);
    })
    .await;
    assert_eq!(ended, CheckState::Cleared);
    assert!(has(e, &a) && !a.lock().paused);
}

/// How a check is answered.
type Answer = fn(&Rec, &SitePage);

/// The window queue can keep the close waiting. What the owner answers meanwhile, or a session that has
/// gone, keeps the page open.
#[tokio::test]
async fn an_answer_while_the_close_waits_its_turn_keeps_the_page() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let answers: [(Answer, CheckState); 5] = [
        (|r, _| drop(super::super::Engine::owner_declined(r)), CheckState::Declined),
        (|r, _| r.lock().verification.as_mut().unwrap().owner_done = true, CheckState::Cleared),
        // Solved in Chrome, with no word to Phantab.
        (|_, site| site.set(|s| s.wall = false), CheckState::Cleared),
        (|r, _| r.lock().orphaned = true, CheckState::Expired),
        (|_, _| {}, CheckState::Expired),
    ];
    for (i, (answer, outcome)) in answers.into_iter().enumerate() {
        let (a, site) = walled(e, "a", &format!("https://shop{i}.example/")).await;
        e.look(&a).await;
        let slot = e.setup.serializer.enter(crate::engine_api::Turn::Exclusive);
        let ended = end(&a, |r| {
            expire(r);
            let (e, r) = (Arc::clone(e), Arc::clone(r));
            tokio::spawn(async move {
                assert!(until_true(Duration::from_secs(5), || e.setup.serializer.places() == 2).await);
                answer(&r, &site);
                drop(slot);
            });
        })
        .await;
        assert_eq!(ended, outcome, "{i}");
        let kept = i < 4;
        assert!(until_true(Duration::from_secs(5), || has(e, &a) == kept).await, "{i}");
        assert!(!(kept && a.lock().closed), "{i}");
    }
}

/// A held page can be closed, is free once it goes to another site, and one the owner holds is before him
/// anyway.
#[tokio::test]
async fn a_held_page_closes_moves_on_and_is_the_owners_when_he_has_it() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    e.look(&a).await;

    let (b, _) = walled(e, "b", SHOP).await;
    e.look(&b).await;
    close(e, &b, "b").await;
    assert!(!has(e, &b));

    let (c, c_site) = walled(e, "c", SHOP).await;
    e.look(&c).await;
    c_site.set(|s| s.wall = false);
    c_site.load(&c, ELSEWHERE).await;
    assert!(e.get(&c.id, "c", true).is_ok());
    assert!(e.look(&c).await.is_none());

    let (d, _) = walled(e, "d", SHOP).await;
    d.lock().paused = true;
    assert_eq!(state(e.look(&d).await.as_ref()), "checking");
}

/// Fifteen minutes unanswered: the page the agent opened is closed, so it stops asking the site, and its
/// session's next call says why. To another session it is as unknown as ever (SR-29).
#[tokio::test]
async fn an_unanswered_check_closes_its_page_and_says_so() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    let (b, _) = walled(e, "b", SHOP).await;
    e.look(&a).await;
    e.look(&b).await;
    let waiting = {
        let (e, a) = (Arc::clone(e), Arc::clone(&a));
        tokio::spawn(async move { e.wait_check(&a, Duration::from_secs(20)).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(end(&a, expire).await, CheckState::Expired);
    let waited = tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();
    assert_eq!(state(waited.get("verification")), "expired", "{waited}");
    assert!(waited["verification"]["next"].as_str().unwrap().contains("closed the page"), "{waited}");
    assert!(until_true(Duration::from_secs(5), || !has(e, &a)).await, "the page is closed");
    assert!(a.lock().closed || e.find(&a.id).is_none());
    let said = err(e.get(&a.id, "a", false));
    assert!(said.contains("Phantab closed this page") && said.contains("15 minutes"), "{said}");
    assert!(err(e.get(&a.id, "b", false)).starts_with("Unknown page"));
    // A sign-in names the page by another way in, and hears the same.
    for (owner, says) in [("a", "Phantab closed this page"), ("b", "Unknown page")] {
        let args = json!({ "pageId": a.id });
        let said = err(PageService::call(e.as_ref(), EngineMethod::SignIn, args, owner).await);
        assert!(said.starts_with(says), "{said}");
    }
    assert_eq!(state(e.look(&b).await.as_ref()), "another-chat-unanswered");
}

/// A page that is the owner's own tab, one he already held, and an isolated one stay open.
#[tokio::test]
async fn an_unanswered_check_leaves_pages_that_are_not_the_agents_to_lose() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (owners, _) = walled(e, "a", SHOP).await;
    owners.lock().owned = false;
    let (held, _) = walled(e, "a", SHOP).await;
    held.lock().paused = true;
    let (isolated, _) = walled(e, "a", SHOP).await;
    isolated.lock().isolated = Some(own_browser().await);
    for r in [&owners, &held, &isolated] {
        e.begin(r, CheckKind::Wall, false);
        assert_eq!(end(r, expire).await, CheckState::Expired);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(has(e, r) && !r.lock().closed);
    }
    assert!(held.lock().paused, "the owner's page stays his");
    assert!(!owners.lock().paused && !isolated.lock().paused);
}

/// One sign-in at a time: the second call types nothing and says so, its wait returns when the first
/// ends, and the page then has to be opened again before a call goes on.
#[tokio::test]
async fn a_second_sessions_sign_in_waits_for_the_first() {
    let f = sign_in_fixture();
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", LOGIN).await;
    let (b, b_site) = sign_in_page(e, "b", SHOP).await;
    assert_eq!(e.take_site(&a, Asker::SignIn), Standing::Free);

    let said = sign_in(e, &b, "b").await;
    assert_eq!((&said["status"], &said["reason"]), (&json!("busy"), &json!("another-sign-in")), "{said}");
    assert!(said["next"].as_str().unwrap().contains("browser_wait"), "{said}");
    assert!(!said.to_string().contains(&a.id), "{said}");
    assert!(b.lock().sign_in.is_none(), "nothing ran");
    // Only its check is no longer pressed; a sign-in page is still the agent's to use.
    assert!(e.get(&b.id, "b", true).is_ok());

    let waiting = {
        let (e, b) = (Arc::clone(e), Arc::clone(&b));
        tokio::spawn(async move { e.wait_check(&b, Duration::from_secs(20)).await })
    };
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!waiting.is_finished());
    // The first one's step asked for another: the turn is kept for it, then ends.
    e.end_turn_of(&a, true);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!waiting.is_finished());
    e.end_turn_of(&a, false);
    let waited = tokio::time::timeout(Duration::from_secs(5), waiting).await.unwrap().unwrap();
    assert_eq!(state(waited.get("verification")), "another-chat-done", "{waited}");
    assert_eq!(waited["verification"]["kind"], "sign-in");

    let said = sign_in(e, &b, "b").await;
    assert!(said["next"].as_str().unwrap().contains("just ended"), "{said}");
    b_site.load(&b, SHOP).await;
    let said = sign_in(e, &b, "b").await;
    assert_ne!(said["reason"], "another-sign-in", "{said}");
}

/// A site whose pages are `#` routes of one document: the wait ends once the page goes to another of them,
/// and a page on the same one is told a reload does it.
#[tokio::test]
async fn a_page_that_moves_by_its_hash_stops_waiting() {
    let f = sign_in_fixture();
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", LOGIN).await;
    let (b, b_site) = sign_in_page(e, "b", "https://admin.shop.example/#/login").await;
    assert_eq!(e.take_site(&a, Asker::SignIn), Standing::Free);
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Held);
    e.end_turn_of(&a, false);
    let told = e.site_report(&b).unwrap();
    assert_eq!(state(Some(&told)), "another-chat-done");
    assert!(told["next"].as_str().unwrap().contains("reload"), "{told}");
    b_site.route(&b, "https://admin.shop.example/#/account").await;
    assert!(e.site_report(&b).is_none());
    assert_ne!(sign_in(e, &b, "b").await["reason"], "another-sign-in");

    // A check page that rewrites its own address is still the page from before.
    let (c, _) = walled(e, "c", ELSEWHERE).await;
    let (d, d_site) = walled(e, "d", ELSEWHERE).await;
    e.look(&c).await;
    e.look(&d).await;
    end(&c, |r| r.lock().verification.as_mut().unwrap().owner_done = true).await;
    d_site.route(&d, "https://news.example.org/?token=1").await;
    assert_eq!(state(e.look(&d).await.as_ref()), "another-chat-done");
}

/// A page that shows the check stays one when its agent asks for a sign-in on it: no press reaches it.
#[tokio::test]
async fn a_sign_in_asked_for_on_a_held_check_page_leaves_it_held() {
    let f = sign_in_fixture();
    let e = &f.engine;
    let (a, _) = walled(e, "a", SHOP).await;
    let (b, b_site) = walled(e, "b", SHOP).await;
    e.look(&a).await;
    e.look(&b).await;
    assert_eq!(sign_in(e, &b, "b").await["reason"], "another-sign-in");
    assert!(err(e.get(&b.id, "b", true)).contains("verification check"));
    // On the sign-in page that comes after it, presses are its agent's again.
    b_site.set(|s| (s.wall, s.sign_in) = (false, true));
    b_site.load(&b, LOGIN).await;
    assert_eq!(sign_in(e, &b, "b").await["reason"], "another-sign-in");
    assert!(e.get(&b.id, "b", true).is_ok());
}

/// A page that was opened again waits for nothing: a third session's later turn is not told as its own.
#[tokio::test]
async fn a_later_turn_does_not_hold_a_page_that_moved_on() {
    let f = fixture(Recording::new());
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", LOGIN).await;
    let (b, b_site) = sign_in_page(e, "b", SHOP).await;
    let (c, _) = sign_in_page(e, "c", LOGIN).await;
    assert_eq!(e.take_site(&a, Asker::SignIn), Standing::Free);
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Held);
    e.end_turn_of(&a, false);
    b_site.load(&b, SHOP).await;
    assert_eq!(e.take_site(&c, Asker::SignIn), Standing::Free);
    assert!(!e.waits_for_site(&b));
    e.end_turn_of(&c, false);
    assert!(e.site_report(&b).is_none());
}

/// A turn kept for a step that never comes ends by itself, and so does one whose call the site's lock
/// refused.
#[tokio::test]
async fn a_turn_nobody_uses_ends() {
    let f = sign_in_fixture();
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", LOGIN).await;
    let (b, _) = sign_in_page(e, "b", SHOP).await;
    assert_eq!(e.take_site(&a, Asker::SignIn), Standing::Free);
    e.end_turn_of(&a, true);
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Held);
    a.lock().site_turn.as_mut().unwrap().until = tokio::time::Instant::now();
    assert!(!e.waits_for_site(&b));

    let f = fixture_profiles_with(Recording::new(), None, None, &[], None, |dir, config| {
        exclusive(dir, config);
        config.sign_in_provider = Some(json!({ "command": ["never-started"] }));
    });
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", SHOP).await;
    e.lock_site(&a, None).unwrap();
    let (b, _) = sign_in_page(e, "b", SHOP).await;
    let refused = PageService::call(e.as_ref(), EngineMethod::SignIn, json!({ "pageId": b.id }), "b").await;
    assert!(err(refused).contains("holds this site"));
    assert!(b.lock().site_turn.is_none());
}

/// Nothing keeps a turn past its call when that failed, or past its page. The same session's second page is
/// not held, and neither is another site.
#[tokio::test]
async fn a_sign_ins_turn_ends_with_its_call_and_holds_only_its_site() {
    let f = sign_in_fixture();
    let e = &f.engine;
    let (a, _) = sign_in_page(e, "a", LOGIN).await;
    let said = sign_in(e, &a, "a").await;
    assert!(!["next-step", "wall"].contains(&said["status"].as_str().unwrap()), "{said}");
    assert!(a.lock().site_turn.is_none());

    assert_eq!(e.take_site(&a, Asker::SignIn), Standing::Free);
    let (own, _) = sign_in_page(e, "a", SHOP).await;
    let (other, _) = sign_in_page(e, "b", ELSEWHERE).await;
    for (r, owner) in [(&own, "a"), (&other, "b")] {
        assert_ne!(sign_in(e, r, owner).await["reason"], "another-sign-in");
    }

    // A record that is closed holds nobody, whatever its turn says.
    let (b, b_site) = sign_in_page(e, "b", LOGIN).await;
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Held);
    close(e, &a, "a").await;
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Ended);
    b_site.load(&b, LOGIN).await;
    assert_eq!(e.take_site(&b, Asker::SignIn), Standing::Free);
}
