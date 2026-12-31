//! Lane 3 for the verification hand-off: `phantab serve` → bridge → engine, against
//! the fake extension that does every bridge op on a real headless Chrome (`common/cdp_extension.rs`), and
//! the stand-in checks in `phantab-testkit/fixtures/verify/` (never a real provider's). Each test is one of
//! the owner's requirements, measured end to end:
//!
//! - a wall pops up after its grace and goes down by itself once the owner clears it, with no agent call;
//! - the agent keeps working on other sites meanwhile, and same-site writes say why they wait;
//! - a check that clears by itself never pops up;
//! - a page the owner already holds stays with him;
//! - a widget on a working page waits for the agent to ask; a closed page ends its check;
//! - and throughout, Phantab sends no input to a page with a check on it: the owner's own presses here
//!   come from outside the relay, so any `Input.*` on that tab would be Phantab's.
//!
//! The ordinary hand-off's wake (`browser_show {wakeOn}`, THREAT-MODEL SR-94) is here too, on the
//! `handoff/` fixtures: it builds on the same detached tab and wake command.
//!
//! Skips without `PHANTAB_TEST_CHROME`. Window strategy `None`: a pop-up is the `markShown true` op, its end
//! `markShown false`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::too_many_lines, reason = "each test reads as one hand-off from start to end")]

#[path = "common/cdp_extension.rs"]
mod cdp_extension;
mod common;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cdp_extension::{CdpExtension, TestChrome};
use common::{Runtime, Service, ViewerPorts, upgrade};
use phantab_testkit::FixtureServer;
use serde_json::{Value, json};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `engine::verify::GRACE`: how long a wall may clear by itself before it pops up.
const GRACE: Duration = Duration::from_secs(8);

/// The owner pressing the stand-in check in the page's first frame, as his own click would.
const PRESS_THE_CHECK: &str =
    "document.querySelector('iframe').contentDocument.getElementById('human').click(); true";

struct Lane {
    ext: CdpExtension,
    browser: Arc<TestChrome>,
    svc: Service,
    rt: Runtime,
    fixtures: FixtureServer,
    /// The listeners the service actually bound, when the lane set `remoteViewer`.
    viewer_ports: Option<ViewerPorts>,
}

/// What the remote lane's `publicBaseUrl` names: the Host the owner's device sends through his route.
const REMOTE_HOST: &str = "mypc.test:8490";
const IDENTITY: (&str, &str) = ("Tailscale-User-Login", "owner@example.test");

impl Lane {
    async fn start(chrome: &PathBuf) -> Self {
        Self::start_with(chrome, "http", None, None, None).await
    }

    /// With one writer per site (`siteLock: exclusive`, docs/GUARDRAILS.md), so a check holds its site.
    async fn start_exclusive(chrome: &PathBuf) -> Self {
        Self::start_with(chrome, "http", None, None, Some("exclusive")).await
    }

    /// A lane whose service signs in with the fake provider, answering from `provider.json` in its
    /// runtime directory, on the loopback fixtures.
    /// It runs the remote view too, as [`Self::start_remote`].
    async fn start_signing(chrome: &PathBuf) -> Self {
        Self::start_with(
            chrome,
            "http",
            Some(ViewerPorts::pick(false)),
            Some(json!({"values": {"username": "me@example.test"}})),
            None,
        )
        .await
    }

    /// A lane whose service also runs the remote view, on a free loopback port.
    async fn start_remote(chrome: &PathBuf) -> Self {
        Self::start_with(chrome, "http", Some(ViewerPorts::pick(false)), None, None).await
    }

    async fn start_with(
        chrome: &PathBuf,
        scheme: &str,
        viewer_ports: Option<ViewerPorts>,
        provider: Option<Value>,
        site_lock: Option<&str>,
    ) -> Self {
        let base = format!("{scheme}://{REMOTE_HOST}/");
        Self::start_at(chrome, &base, viewer_ports, provider, site_lock).await
    }

    /// [`Self::start_with`], with the remote view's whole address.
    async fn start_at(
        chrome: &PathBuf,
        base: &str,
        viewer_ports: Option<ViewerPorts>,
        provider: Option<Value>,
        site_lock: Option<&str>,
    ) -> Self {
        let fixtures = FixtureServer::start().unwrap();
        let rt = Runtime::new();
        rt.install_extension_in_profile();
        let mut config = json!({
            "profileDirectory": "test", "userDataDir": rt.user_data_dir(), "chromeExecutable": chrome,
        });
        if let Some(lock) = site_lock {
            config["siteLock"] = json!(lock);
        }
        if let Some(ports) = viewer_ports {
            config["remoteViewer"] = json!({
                "publicBaseUrl": base,
                "trustedIdentity": { "header": IDENTITY.0, "equals": IDENTITY.1 },
            });
            if ports.bookmark.is_some() {
                config["remoteViewer"]["legacyBookmark"] = json!({"publicBaseUrl":"http://old.test:8490"});
            }
        }
        if let Some(control) = &provider {
            let path = rt.path().join("provider.json");
            std::fs::write(&path, control.to_string()).unwrap();
            config["signInProvider"] =
                json!({"command": [env!("CARGO_BIN_EXE_phantab-fake-provider"), path]});
        }
        let start = || {
            let mut serve = rt.command(&["serve"]);
            if provider.is_some() {
                serve.env("PHANTAB_TEST_ALLOW_LOOPBACK", "1");
            }
            let child = serve
                .env("PHANTAB_TEST_WINDOWS", "none")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            rt.adopt(child)
        };
        let (svc, viewer_ports) = tokio::task::block_in_place(|| {
            if let Some(ports) = viewer_ports {
                let (svc, bound) = rt.serve_viewer(&mut config, ports, start);
                (svc, Some(bound))
            } else {
                rt.write_config(&config);
                (start(), None)
            }
        });
        let browser = cdp_extension::launch_chrome(chrome).await;
        let auth = format!("Bearer {}", svc.endpoint.token);
        let port = svc.endpoint.port;
        let stream = tokio::task::block_in_place(|| upgrade(port, &[("Authorization", &auth)], "/bridge").1)
            .expect("the bridge upgrade");
        let ext =
            tokio::task::block_in_place(|| CdpExtension::connect(stream, "verify", Arc::clone(&browser)));
        let lane = Self { ext, browser, svc, rt, fixtures, viewer_ports };
        assert!(
            lane.until(Duration::from_secs(10), async || {
                lane.call("status", json!({}), "test").await.is_ok_and(|s| s["connected"] == json!(true))
            })
            .await
        );
        let status = lane.call("connect", json!({}), "test").await.unwrap();
        assert_eq!(status["profileVerified"], json!(true), "{status}");
        lane
    }

    /// A call that runs on its own, so the test can go on while it waits.
    fn spawn_call(
        &self,
        method: &str,
        args: Value,
        client: &str,
    ) -> tokio::task::JoinHandle<Result<Value, String>> {
        let (port, token) = (self.svc.endpoint.port, self.svc.endpoint.token.clone());
        let (method, client) = (method.to_owned(), client.to_owned());
        tokio::task::spawn_blocking(move || {
            let v = common::rpc(port, &token, &method, &args, &client);
            match v.get("error") {
                Some(e) => Err(e.as_str().unwrap_or_default().to_owned()),
                None => Ok(v["result"].clone()),
            }
        })
    }

    async fn call(&self, method: &str, args: Value, client: &str) -> Result<Value, String> {
        self.spawn_call(method, args, client).await.unwrap()
    }

    async fn ok(&self, method: &str, args: Value, client: &str) -> Value {
        match self.call(method, args.clone(), client).await {
            Ok(v) => v,
            Err(e) => panic!("{method} {args} for {client}: {e}"),
        }
    }

    /// Opens `url` and returns the page's result and its tab in the fake extension.
    async fn open_url(&self, client: &str, url: &str) -> (Value, String, i64) {
        let r = self.ok("open", json!({ "url": url }), client).await;
        let id = r["pageId"].as_str().unwrap().to_owned();
        (r, id, self.ext.last_window_tab())
    }

    async fn open(&self, client: &str, path: &str) -> (Value, String, i64) {
        self.open_url(client, &self.fixtures.url(path)).await
    }

    /// `opened` when it reports a check; otherwise the first snapshot of `page` that does, within 3 s.
    /// An open whose look at the page runs past the detector's call budget (`CALL_BUDGET`, 300 ms,
    /// `engine/verify.rs`) reports no check and leaves it to the next call, as designed; on the `ci`
    /// workflow's 3-core macOS runner an open's look can take that long.
    async fn reported(&self, opened: Value, client: &str, page: &str) -> Value {
        if !opened["verification"].is_null() {
            return opened;
        }
        let mut seen = opened;
        self.until(Duration::from_secs(3), async || {
            seen = self.ok("snapshot", json!({ "pageId": page }), client).await;
            !seen["verification"].is_null()
        })
        .await;
        seen
    }

    async fn act(&self, client: &str, page: &str, mut args: Value) -> Result<Value, String> {
        args["pageId"] = json!(page);
        self.call("act", args, client).await
    }

    async fn text(&self, client: &str, page: &str) -> String {
        let snap = self.ok("snapshot", json!({ "pageId": page }), client).await;
        snap["text"].as_str().unwrap_or_default().to_owned()
    }

    async fn until(&self, within: Duration, mut check: impl AsyncFnMut() -> bool) -> bool {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if check().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        check().await
    }

    /// When the fake extension first logged `entry` at or after `since`.
    fn logged(&self, entry: &str, since: Instant) -> Option<Instant> {
        self.ext.timeline().into_iter().find(|(t, e)| *t >= since && e == entry).map(|(t, _)| t)
    }

    async fn wait_logged(&self, entry: &str, since: Instant, within: Duration) -> Instant {
        let end = Instant::now() + within;
        loop {
            if let Some(t) = self.logged(entry, since) {
                return t;
            }
            assert!(Instant::now() < end, "no {entry} within {within:?}: {:?}", self.ext.timeline());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Every `Input.*` command sent to `tab` in `[from, to)`.
    fn input_sent(&self, tab: i64, from: Instant, to: Instant) -> Vec<String> {
        let prefix = format!("send {tab} Input.");
        self.ext
            .timeline()
            .into_iter()
            .filter(|(t, e)| *t >= from && *t < to && e.starts_with(&prefix))
            .map(|(_, e)| e)
            .collect()
    }

    /// A request to the remote listener as the owner's route sends it: his Host and identity, unless
    /// `headers` sets its own.
    fn remote(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> common::Reply {
        let mut all: Vec<(&str, &str)> = headers.to_vec();
        for (k, v) in [("Host", REMOTE_HOST), IDENTITY] {
            if !headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k)) {
                all.push((k, v));
            }
        }
        all.retain(|(_, v)| !v.is_empty());
        let port = self.viewer_ports.unwrap().live;
        tokio::task::block_in_place(|| common::request(port, method, path, &all, body)).unwrap()
    }

    /// One viewer call over the remote listener with a link's token.
    fn relay(&self, token: &str, action: &str, args: &Value) -> common::Reply {
        let auth = format!("Bearer {token}");
        let body = json!({ "action": action, "args": args }).to_string();
        self.remote(
            "POST",
            "/viewer",
            &[("Authorization", &auth), ("Content-Type", "application/json")],
            body.as_bytes(),
        )
    }

    /// The link's token, from a result's `verification`.
    fn token_of(result: &Value) -> String {
        let link = result["verification"]["link"].as_str().unwrap_or_else(|| panic!("no link: {result}"));
        let prefix = format!("http://{REMOTE_HOST}/view#");
        link.strip_prefix(&prefix).unwrap_or_else(|| panic!("{link}")).to_owned()
    }

    /// Waits for the hand-off's link: the pop-up adds it a moment after the check goes to the owner.
    async fn link_token(&self, client: &str, page: &str) -> String {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let snap = self.ok("snapshot", json!({ "pageId": page }), client).await;
            if snap["verification"]["link"].is_string() {
                return Self::token_of(&snap);
            }
            assert!(Instant::now() < end, "no link: {snap}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// An element's box in the page's viewport, `[x, y, width, height]`.
    async fn box_of(&self, tab: i64, expression: &str) -> (f64, f64, f64, f64) {
        let js = format!(
            "(() => {{ const b = ({expression}).getBoundingClientRect(); return [b.x, b.y, b.width, b.height]; }})()"
        );
        let v = self.ext.eval(tab, &js).await;
        let n = |i: usize| v[i].as_f64().unwrap_or_else(|| panic!("{v}"));
        (n(0), n(1), n(2), n(3))
    }

    async fn finish(self) {
        let Self { ext, browser, svc, rt, fixtures, .. } = self;
        drop(ext);
        tokio::task::block_in_place(|| drop(svc));
        let _ = browser.close().await;
        drop(rt);
        drop(fixtures);
    }
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wall_pops_up_after_its_grace_and_goes_down_by_itself_while_the_agent_keeps_working() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    // One writer per site, so the check holds its site against the agent's other page and another session.
    let lane = Lane::start_exclusive(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/verify/shop").await;
    let (_, same_site, _) = lane.open("a", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#keep", "text": "draft before the wall" }))
        .await
        .unwrap();
    // The site's wall takes the page over in place.
    let walled = lane.act("a", &a, json!({ "action": "click", "selector": "#more" })).await.unwrap();
    let began = Instant::now();
    let check = &walled["verification"];
    assert_eq!(check["state"], json!("checking"), "{walled}");
    assert_eq!(check["kind"], json!("wall"), "{walled}");
    assert!(
        check.get("link").is_none(),
        "no link before the pop-up, and none without remoteViewer: {walled}"
    );
    let grace_refusal =
        lane.act("a", &a, json!({ "action": "click", "selector": "#more" })).await.unwrap_err();
    assert!(grace_refusal.contains("giving itself a few seconds"), "{grace_refusal}");
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");

    // One click: the pop-up, after the grace, with no agent call asking for it.
    let shown = lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let popped_after = shown - began;
    assert!(
        popped_after >= GRACE.saturating_sub(Duration::from_millis(600)),
        "popped up early: {popped_after:?}"
    );
    assert!(popped_after <= GRACE + Duration::from_secs(1), "popped up late: {popped_after:?}");
    // The wait wakes as the owner gets it, so the agent can tell him (and post a link, with remoteViewer).
    let woken = waiting.await.unwrap().unwrap();
    assert_eq!(woken["verification"]["state"], json!("with-owner"), "{woken}");
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");

    // THREAT-MODEL SR-69: the owner works in an ordinary tab. Phantab's debugger has let go of it, and
    // every read of the page waits for the hand-back.
    let detached = lane.wait_logged("detach", shown, Duration::from_secs(3)).await;
    for read in ["snapshot", "screenshot"] {
        let refused = lane.call(read, json!({ "pageId": a }), "a").await.unwrap_err();
        assert!(refused.contains("detached so the site sees an ordinary tab"), "{read}: {refused}");
    }

    // The agent keeps running: another site works while the owner has this one.
    let work = Instant::now();
    let (_, other, _) = lane.open_url("a", &lane.fixtures.twin_url("/engine/basic")).await;
    lane.act("a", &other, json!({ "action": "fill", "selector": "#name", "text": "still working" }))
        .await
        .unwrap();
    lane.act("a", &other, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(lane.text("a", &other).await.contains("still working"));
    let other_site_ms = ms(work.elapsed());
    let same_site_refusal =
        lane.act("a", &same_site, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(same_site_refusal.contains("is with the owner"), "{same_site_refusal}");
    assert!(same_site_refusal.contains("verification: true"), "it says how to wait: {same_site_refusal}");
    // Another session writing to the site is refused as before, with nothing of this page's check.
    let (_, theirs, _) = lane.open("b", "/engine/basic").await;
    let other = lane.act("b", &theirs, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(other.contains("Another agent or human handoff holds this site"), "{other}");
    assert!(!other.contains(&a) && !other.contains("verification"), "{other}");
    assert!(lane.logged("markShown false", began).is_none(), "still with the owner");

    // The owner clears it; the page goes back by itself.
    lane.ext.eval(a_tab, PRESS_THE_CHECK).await;
    let cleared_at = Instant::now();
    let hidden = lane.wait_logged("markShown false", shown, Duration::from_secs(5)).await;
    let hidden_after = hidden - cleared_at;
    assert!(hidden_after <= Duration::from_secs(3), "hid {hidden_after:?} after the clear");
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    // The clear was read with no debugger on the tab, and the hand-back attached it again.
    assert!(lane.logged("lookQuiet", detached).is_some(), "{:?}", lane.ext.ops());
    assert!(lane.logged("attach", detached).is_some(), "{:?}", lane.ext.ops());

    // Phantab never touched the check: no input reached the page between the wall and its end.
    let touched = lane.input_sent(a_tab, began, hidden);
    assert!(touched.is_empty(), "input sent to a page with a check on it: {touched:?}");

    // The next write works, and the draft typed before the wall is still there.
    lane.act("a", &a, json!({ "action": "click", "selector": "#keep" })).await.unwrap();
    assert!(lane.text("a", &a).await.contains("passed via"));
    let kept = lane.ext.eval(a_tab, "document.getElementById('keep').value").await;
    assert_eq!(kept, json!("draft before the wall"));
    lane.act("a", &same_site, json!({ "action": "click", "selector": "#go" })).await.unwrap();

    eprintln!(
        "wall: popped up {}ms after it began (grace {}ms); another site's open+fill+snapshot {other_site_ms}ms \
         during the hand-off; hidden {}ms after the clear",
        ms(popped_after),
        ms(GRACE),
        ms(hidden_after)
    );
    lane.finish().await;
}

/// THREAT-MODEL SR-69: a page shown to the owner is theirs as an ordinary tab. Phantab's debugger lets go
/// of it until they hand it back, the agent reads nothing of it meanwhile, and what they did stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shown_page_is_detached_until_it_is_handed_back() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "typed" })).await.unwrap();
    let began = Instant::now();
    lane.ok("show", json!({ "pageId": a }), "a").await;
    lane.wait_logged("detach", began, Duration::from_secs(3)).await;
    let refused = lane.call("snapshot", json!({ "pageId": a }), "a").await.unwrap_err();
    assert!(refused.contains("detached so the site sees an ordinary tab"), "{refused}");
    // The owner types on in their own tab.
    lane.ext.eval(a_tab, "document.getElementById('name').value += ' by hand'; true").await;

    let resumed = Instant::now();
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert!(lane.logged("attach", resumed).is_some(), "{:?}", lane.ext.ops());
    lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(lane.text("a", &a).await.contains("typed by hand"));
    lane.finish().await;
}

/// THREAT-MODEL SR-69: a check inside another site's frame is out of `lookQuiet`'s sight, so its page
/// stays attached through the hand-off: the window stays up while the owner solves it, and goes down
/// once they have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_inside_another_frame_stays_attached_until_the_owner_solves_it() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let began = Instant::now();
    let (opened, a, a_tab) = lane.open("a", "/verify/nested").await;
    assert_eq!(opened["verification"]["kind"], json!("wall"), "{opened}");
    let shown = lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    // Longer than a quiet "nothing" takes to end a check: still with the owner, and never detached.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(lane.logged("markShown false", shown).is_none(), "hid mid-check: {:?}", lane.ext.timeline());
    assert!(lane.logged("detach", shown).is_none(), "{:?}", lane.ext.ops());

    lane.ext
        .eval(
            a_tab,
            "document.querySelector('iframe').contentDocument.querySelector('iframe').contentDocument.getElementById('human').click(); true",
        )
        .await;
    let solved = Instant::now();
    let hidden = lane.wait_logged("markShown false", shown, Duration::from_secs(5)).await;
    assert!(hidden - solved <= Duration::from_secs(3), "hid {:?} after the clear", hidden - solved);
    assert!(lane.input_sent(a_tab, began, solved).is_empty(), "Phantab touched the check");
    assert!(lane.text("a", &a).await.contains("passed via"));
    lane.finish().await;
}

/// A site's own "I am human" box, as on Amazon's `/checkpoint/continue`: no provider frame, a plain title,
/// and a page full of the site's links. It is a wall: the agent cannot tick it, it pops up after its
/// grace, stays with the owner while the quiet read watches it (ticked but not yet continued, too), and
/// goes back once they continue. In a form of fields it is a widget, which clears once ticked; a
/// "Keep me signed in" box is not a check at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sites_own_human_box_goes_to_the_owner() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let (plain, _, _) = lane.open("a", "/verify/remember").await;
    assert!(plain.get("verification").is_none(), "{plain}");

    let began = Instant::now();
    let (opened, a, a_tab) = lane.open("a", "/verify/checkpoint").await;
    assert_eq!(opened["verification"]["state"], json!("checking"), "{opened}");
    assert_eq!(opened["verification"]["kind"], json!("wall"), "{opened}");
    let refused = lane.act("a", &a, json!({ "action": "click", "selector": "#human" })).await.unwrap_err();
    assert!(refused.contains("giving itself a few seconds"), "{refused}");
    let shown = lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    lane.wait_logged("detach", shown, Duration::from_secs(3)).await;
    // Longer than a quiet "nothing" takes to end a check: the quiet read sees the box too.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(lane.logged("lookQuiet", shown).is_some(), "{:?}", lane.ext.ops());
    assert!(lane.logged("markShown false", shown).is_none(), "hid mid-check: {:?}", lane.ext.timeline());
    // Ticked is not passed: the site goes on only once the owner continues.
    lane.ext.eval(a_tab, "document.getElementById('human').click(); true").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        lane.logged("markShown false", shown).is_none(),
        "hid before continuing: {:?}",
        lane.ext.timeline()
    );
    lane.ext.eval(a_tab, "document.getElementById('go').click(); true").await;
    let continued = Instant::now();
    let hidden = lane.wait_logged("markShown false", shown, Duration::from_secs(5)).await;
    assert!(hidden - continued <= Duration::from_secs(3), "hid {:?} after the clear", hidden - continued);
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    assert!(lane.input_sent(a_tab, began, hidden).is_empty(), "Phantab touched the check");
    assert!(lane.text("a", &a).await.contains("Order history"));

    // The same box in a contact form is a widget: reported, shown when asked, cleared once ticked.
    let (boxed, w, w_tab) = lane.open("a", "/verify/own-box").await;
    assert_eq!(boxed["verification"]["state"], json!("widget"), "{boxed}");
    lane.act("a", &w, json!({ "action": "fill", "selector": "#email", "text": "me@example.test" }))
        .await
        .unwrap();
    let asked = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": w, "verification": true }), "a").await;
    assert_eq!(shown["verification"]["state"], json!("with-owner"), "{shown}");
    let popped = lane.wait_logged("markShown true", asked, Duration::from_secs(2)).await;
    let waiting = lane.spawn_call("wait", json!({ "pageId": w, "verification": true }), "a");
    lane.ext.eval(w_tab, "document.getElementById('human').click(); true").await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    let hidden = lane.wait_logged("markShown false", popped, Duration::from_secs(3)).await;
    assert!(lane.input_sent(w_tab, asked, hidden).is_empty(), "Phantab touched the check");
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_clears_by_itself_never_pops_up() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let start = Instant::now();
    let (opened, a, a_tab) = lane.open("a", "/verify/autoclear").await;
    // An open whose look ran past the detector's call budget reports no check; the next call does.
    let opened = lane.reported(opened, "a", &a).await;
    assert_eq!(opened["verification"]["state"], json!("checking"), "{opened}");
    let (_, unwatched, _) = lane.open("a", "/verify/autoclear").await;
    let waited = lane.ok("wait", json!({ "pageId": a, "verification": true }), "a").await;
    let took = start.elapsed();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    assert!(took < GRACE, "cleared within the grace: {took:?}");
    assert!(lane.logged("markShown true", start).is_none(), "no pop-up: {:?}", lane.ext.timeline());
    assert!(lane.input_sent(a_tab, start, Instant::now()).is_empty(), "the watcher only reads");
    lane.act("a", &a, json!({ "action": "fill", "selector": "#keep", "text": "carry on" })).await.unwrap();
    // The other page cleared with no call watching it; the first wait after says so.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = lane.ok("wait", json!({ "pageId": unwatched, "verification": true }), "a").await;
    assert_eq!(after["verification"]["state"], json!("cleared"), "{after}");
    eprintln!("autoclear: cleared {}ms after open, no pop-up", ms(took));
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_the_owner_already_holds_stays_with_him() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/verify/shop").await;
    let start = Instant::now();
    lane.ok("show", json!({ "pageId": a }), "a").await;
    lane.wait_logged("markShown true", start, Duration::from_secs(2)).await;
    // The owner, using the page, runs into the wall himself.
    lane.ext.eval(a_tab, "document.getElementById('more').click(); true").await;
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    tokio::time::sleep(Duration::from_secs(1)).await;
    lane.ext.eval(a_tab, PRESS_THE_CHECK).await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        lane.logged("markShown false", start).is_none(),
        "the page stays shown: {:?}",
        lane.ext.timeline()
    );
    let still = lane.act("a", &a, json!({ "action": "click", "selector": "#keep" })).await.unwrap_err();
    assert!(still.contains("handed to the owner"), "{still}");
    // His handback, as before.
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    lane.wait_logged("markShown false", start, Duration::from_secs(2)).await;
    assert_eq!(lane.input_sent(a_tab, start, Instant::now()), Vec::<String>::new());
    lane.finish().await;
}

/// "Security check" is in ordinary titles too. A page of the site's own controls under one, as Google's
/// "Security Checkup" is, is no check: the agent uses it, with no hand-off and no pop-up. Nor is a shop's
/// "One more step to your order" that carries reCAPTCHA's badge and terms line, which every page of a
/// site that scores its visitors unseen does, nor a sign-up's small last step with a code to type. The
/// same words around a captcha that shows are a wall, and so is a bare slider, and so is that shop page
/// once its reCAPTCHA does ask and shows its picture challenge. The words that ask whether you are human
/// go the same way inside a longer title: a post named "Are you a robot? Introducing…" is the agent's to
/// read, pictures of captchas and all (a picture's address counts only in a form that asks for what it
/// shows), and a news site's "… - Are you a robot?" around a press-and-hold is the owner's. What the
/// rule gives up is pinned too: that slider inside the site's own links is not recognised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loose_title_is_a_check_only_beside_a_sign_of_one() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let start = Instant::now();
    let (opened, a, _) = lane.open("a", "/verify/checkup").await;
    assert!(opened.get("verification").is_none(), "{opened}");
    let acted = lane.act("a", &a, json!({ "action": "click", "selector": "#review" })).await.unwrap();
    assert!(acted.get("verification").is_none(), "{acted}");
    assert!(lane.text("a", &a).await.contains("reviewed"));
    lane.ok("close", json!({ "pageId": a }), "a").await;
    for path in ["/verify/badge", "/verify/last-step", "/verify/robot-post"] {
        let (opened, p, _) = lane.open("a", path).await;
        assert!(opened.get("verification").is_none(), "{path}: {opened}");
        let acted = lane.act("a", &p, json!({ "action": "click", "selector": "#go" })).await.unwrap();
        assert!(acted.get("verification").is_none(), "{path}: {acted}");
        assert!(lane.text("a", &p).await.contains("continued"), "{path}");
        lane.ok("close", json!({ "pageId": p }), "a").await;
    }
    // Not recognised, and said so in docs/ARCHITECTURE.md: a slider inside the site's own links.
    let (opened, s, _) = lane.open("a", "/verify/slider-in-page").await;
    assert!(opened.get("verification").is_none(), "{opened}");
    lane.ok("close", json!({ "pageId": s }), "a").await;
    assert!(lane.logged("markShown true", start).is_none(), "no pop-up: {:?}", lane.ext.timeline());

    // The same words around a captcha, around a slider with nothing else on the page, and around
    // reCAPTCHA's picture challenge once it shows (the shop page above keeps it hidden): the owner's.
    // So is a longer title that asks whether you are a robot, around a press-and-hold named for a captcha.
    let walls = [
        "/verify/word-check",
        "/verify/picture-check",
        "/verify/picture-check-formless",
        "/verify/slider",
        "/verify/badge-asks",
        "/verify/robot-check",
    ];
    for path in walls {
        let (walled, w, _) = lane.open("a", path).await;
        assert_eq!(walled["verification"]["state"], json!("checking"), "{path}: {walled}");
        assert_eq!(walled["verification"]["kind"], json!("wall"), "{path}: {walled}");
        lane.ok("close", json!({ "pageId": w }), "a").await;
    }
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_widget_waits_for_the_agent_to_ask_and_a_closed_page_ends_its_check() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    // A page with nothing but a word in its title is not a check.
    let (plain, _, _) = lane.open("a", "/verify/captcha-word-title").await;
    assert!(plain.get("verification").is_none(), "{plain}");
    // A check parked offscreen, as auth.tesla.com keeps one, asks nothing of the owner: no check, no pop-up.
    let parked = Instant::now();
    let (offscreen, o, _) = lane.open("a", "/verify/offscreen").await;
    assert!(offscreen.get("verification").is_none(), "{offscreen}");
    let snap = lane.ok("snapshot", json!({ "pageId": o }), "a").await;
    assert!(snap.get("verification").is_none(), "{snap}");
    lane.ok("close", json!({ "pageId": o }), "a").await;
    assert!(lane.logged("markShown true", parked).is_none(), "no pop-up for an offscreen check");

    // A widget on a page that still works: Phantab says so and does nothing until asked.
    let start = Instant::now();
    let (opened, w, w_tab) = lane.open("a", "/verify/widget").await;
    assert_eq!(opened["verification"]["state"], json!("widget"), "{opened}");
    assert!(opened["verification"]["next"].as_str().unwrap_or_default().contains("verification: true"));
    lane.act("a", &w, json!({ "action": "fill", "selector": "#email", "text": "me@example.test" }))
        .await
        .unwrap();
    assert!(lane.logged("markShown true", start).is_none(), "no pop-up for a widget unasked");
    let asked = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": w, "verification": true }), "a").await;
    assert_eq!(shown["verification"]["state"], json!("with-owner"), "{shown}");
    let popped = lane.wait_logged("markShown true", asked, Duration::from_secs(2)).await;
    let waiting = lane.spawn_call("wait", json!({ "pageId": w, "verification": true }), "a");
    lane.ext.eval(w_tab, PRESS_THE_CHECK).await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    let hidden = lane.wait_logged("markShown false", popped, Duration::from_secs(2)).await;
    assert_eq!(lane.input_sent(w_tab, asked, hidden), Vec::<String>::new());
    lane.act("a", &w, json!({ "action": "click", "selector": "#send" })).await.unwrap();

    // A page whose only content is the challenge frame is a wall, whatever its title.
    let (only, c, _) = lane.open("a", "/verify/challenge-only").await;
    assert_eq!(only["verification"]["kind"], json!("wall"), "{only}");
    lane.ok("close", json!({ "pageId": c }), "a").await;

    // A wall nobody passes: closing its page, even shown, ends the check.
    let start = Instant::now();
    let (_, n, _) = lane.open("a", "/verify/never").await;
    lane.wait_logged("markShown true", start, GRACE + Duration::from_secs(3)).await;
    lane.ok("close", json!({ "pageId": n }), "a").await;
    let pages = lane.ok("pages", json!({}), "a").await;
    assert!(
        pages.as_array().unwrap().iter().all(|p| p["pageId"] != json!(n) && p["pageId"] != json!(c)),
        "{pages}"
    );
    // The closed challenge-only page never popped up after its close.
    assert_eq!(
        lane.ext.timeline().iter().filter(|(t, e)| *t >= start && e == "markShown true").count(),
        1,
        "{:?}",
        lane.ext.timeline()
    );
    lane.finish().await;
}

/// Two agents' pages on one site, each with a check in its form. A contact form that asks for an email
/// address beside its message is no sign-in, nor is its promo code a code step: each brings its own check.
/// On an email step of a sign-in, whose other fields nobody can see, and on a code step with a box per digit,
/// the second waits for the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contact_forms_check_waits_for_nobody_and_a_sign_in_steps_does() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    for (path, second) in [
        ("/verify/contact", "with-owner"),
        ("/verify/sign-in-widget", "with-another-chat"),
        ("/verify/code-widget", "with-another-chat"),
    ] {
        let mut pages = Vec::new();
        for (agent, expected) in [("a", "with-owner"), ("b", second)] {
            let (opened, page, _) = lane.open(agent, path).await;
            assert_eq!(opened["verification"]["state"], json!("widget"), "{path}: {opened}");
            let shown = lane.ok("show", json!({ "pageId": page, "verification": true }), agent).await;
            assert_eq!(shown["verification"]["state"], json!(expected), "{path}: {shown}");
            pages.push((agent, page));
        }
        for (agent, page) in pages {
            lane.ok("close", json!({ "pageId": page }), agent).await;
        }
    }
    lane.finish().await;
}

/// Every file under `dir`, read whole.
fn files_under(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return out };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            out.push((path, bytes));
        }
    }
    out
}

/// The owner's other device: the remote listener answers only the live view, only through
/// his route (exact Host, his identity), only with a live link's token. A press-and-hold clears through his
/// own relayed pointer, Phantab sends nothing of its own, and the link dies with the check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_hands_the_check_to_another_device_and_opens_nothing_else() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;

    let status = lane.ok("status", json!({}), "a").await;
    assert_eq!(
        status["remoteViewer"],
        json!({ "listening": true, "url": format!("http://{REMOTE_HOST}"), "identityChecked": true }),
        "{status}"
    );

    // The remote listener cannot serve or query the local request list, even to the owner.
    assert_eq!(lane.remote("GET", "/view/live", &[], b"").status, 404);
    assert_eq!(lane.remote("GET", "/view/live/panel", &[], b"").status, 404);
    for route in [
        "/view/live/start",
        "/view/live/list",
        "/view/live/focus",
        "/view/live/select",
        "/view/live/close",
        "/view/live/preview",
        "/view/live/expand",
        "/view/live/take",
        "/view/live/here",
        "/view/live/connect",
        "/view/live/resume",
    ] {
        assert_eq!(
            lane.remote("POST", route, &[], b"").status,
            if route.ends_with("start") { 404 } else { 403 }
        );
    }

    // The page itself, through the owner's route.
    let page = lane.remote("GET", "/view", &[], b"");
    assert_eq!(page.status, 200);
    assert!(String::from_utf8_lossy(&page.body).contains("Working now"));
    assert!(page.header("content-security-policy").is_some_and(|c| c.contains("frame-ancestors 'none'")));
    // Anything else, or anyone else, is refused.
    let port = lane.viewer_ports.unwrap().live;
    let local_host = format!("127.0.0.1:{port}");
    for (why, headers, want) in [
        ("the loopback Host", vec![("Host", local_host.as_str())], 403),
        ("the MagicDNS Host", vec![("Host", "mypc.tail0000.ts.net:8490")], 403),
        ("no identity", vec![(IDENTITY.0, "")], 403),
        ("another identity", vec![(IDENTITY.0, "someone@example.test")], 403),
        ("another site's page", vec![("Origin", "http://evil.test")], 403),
    ] {
        assert_eq!(lane.remote("GET", "/view", &headers, b"").status, want, "{why}");
    }
    let auth = format!("Bearer {}", lane.svc.endpoint.token);
    let rpc = json!({ "method": "status", "args": {}, "client": "a" }).to_string();
    assert_eq!(lane.remote("POST", "/rpc", &[("Authorization", &auth)], rpc.as_bytes()).status, 404);
    for path in ["/health", "/hello?nonce=00000000000000000000000000000000", "/rpc"] {
        assert_eq!(lane.remote("GET", path, &[], b"").status, 404, "{path}");
    }
    let join = lane.remote("GET", "/bridge", &[("Authorization", &auth), ("Upgrade", "phantab-bridge")], b"");
    assert_eq!(join.status, 404, "the bridge cannot join here");

    // A press-and-hold wall. Its link reaches the agent once it pops up.
    let (opened, a, a_tab) = lane.open("a", "/verify/hold").await;
    let began = Instant::now();
    let opened = lane.reported(opened, "a", &a).await;
    assert_eq!(opened["verification"]["kind"], json!("wall"), "{opened}");
    assert!(opened["verification"].get("link").is_none(), "no link during the grace: {opened}");
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    // The wait wakes as the owner gets it, with a link that already works.
    let woken = waiting.await.unwrap().unwrap();
    assert_eq!(woken["verification"]["state"], json!("with-owner"), "{woken}");
    let token = Lane::token_of(&woken);
    assert_eq!(lane.relay(&token, "frame", &json!({})).status, 200, "the link works as it is given");
    assert_eq!(
        lane.remote(
            "POST",
            "/view/live/list",
            &[("Authorization", &format!("Bearer {token}")), ("Origin", &format!("http://{REMOTE_HOST}"))],
            b""
        )
        .status,
        403
    );
    // With the link comes the wake: this binary, then check-wait and a token that is not the link's.
    let wake = woken["verification"]["wake"].as_str().unwrap_or_else(|| panic!("no wake: {woken}"));
    let bin = common::BIN.replace('\\', "/");
    let watch = wake
        .strip_prefix(&format!("\"{bin}\" check-wait "))
        .unwrap_or_else(|| panic!("{wake} is not {bin}'s check-wait"))
        .to_owned();
    assert!(watch.len() == 48 && watch != token, "{wake}");
    assert_eq!(lane.relay(&watch, "frame", &json!({})).status, 400, "the wake token opens no view");
    // The agent starts it in the background before ending its turn; it exits once the check ends.
    let waker = lane
        .rt
        .command(&["check-wait", &watch])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    // A write to the page is refused with the same link, for the agent to post once.
    let refused = lane.act("a", &a, json!({ "action": "click", "selector": "#b" })).await.unwrap_err();
    assert!(refused.contains(&format!("http://{REMOTE_HOST}/view#{token}")), "{refused}");

    // The link is for the remote listener only; the local one does not take it.
    let body = json!({ "action": "frame", "args": {} }).to_string();
    let local = tokio::task::block_in_place(|| {
        common::request(
            lane.svc.endpoint.port,
            "POST",
            "/viewer",
            &[("Authorization", &format!("Bearer {token}"))],
            body.as_bytes(),
        )
    })
    .unwrap();
    assert_eq!(local.status, 400);
    assert_eq!(local.json()["error"], json!("This handoff has ended."));
    // The route checks hold for the viewer calls too.
    let wrong = lane.remote(
        "POST",
        "/viewer",
        &[(IDENTITY.0, "someone@example.test"), ("Authorization", &format!("Bearer {token}"))],
        body.as_bytes(),
    );
    assert_eq!(wrong.status, 403);

    let frame = lane.relay(&token, "frame", &json!({})).json();
    let seen = &frame["result"];
    assert_eq!(seen["checking"], json!(true), "{frame}");
    assert!(seen["image"].as_str().is_some_and(|i| i.len() > 1000));
    assert!(seen["clip"]["width"].as_f64().is_some_and(|w| w > 100.0), "{frame}");

    // The owner holds the button for 1.6 s from his device: his pointer, relayed as he moves it.
    let (left, top, width, height) = lane.box_of(a_tab, "document.getElementById('b')").await;
    let (cx, cy) = (left + width / 2.0, top + height / 2.0);
    let held_from = Instant::now();
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "down", "x": cx, "y": cy })).status, 200);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let held = lane.ext.eval(a_tab, "getComputedStyle(document.getElementById('b')).backgroundColor").await;
    assert_eq!(held, json!("rgb(0, 170, 0)"), "the press reached the page");
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "up", "x": cx, "y": cy })).status, 200);
    let hidden = lane.wait_logged("markShown false", held_from, Duration::from_secs(5)).await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    let exited = tokio::task::spawn_blocking(move || waker.wait_with_output()).await.unwrap().unwrap();
    assert!(exited.status.success(), "{exited:?}");
    assert_eq!(
        String::from_utf8_lossy(&exited.stdout),
        format!(
            "verification hand-off ended on page {a}. Take a fresh snapshot before continuing. If verification failed, tell the owner in chat and ask before retrying.\n"
        )
    );
    assert!(lane.text("a", &a).await.contains("Order history"));

    // The only input the page got was the owner's: two moves, a press, a release.
    let sent = lane.input_sent(a_tab, began, hidden);
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert!(sent.iter().all(|e| e.ends_with("Input.dispatchMouseEvent")), "{sent:?}");
    assert!(lane.input_sent(a_tab, began, held_from).is_empty(), "nothing before the owner's press");

    // The link died with the check, and its token was never written down.
    let after = lane.relay(&token, "frame", &json!({}));
    assert_eq!(after.status, 400);
    assert_eq!(after.json()["error"], json!("This handoff has ended."));
    let status = lane.ok("status", json!({}), "a").await;
    assert!(!status.to_string().contains(&token) && !status.to_string().contains(&watch));
    for (path, bytes) in files_under(lane.rt.path()) {
        for t in [&token, &watch] {
            assert!(!bytes.windows(t.len()).any(|w| w == t.as_bytes()), "a token in {}", path.display());
        }
    }
    eprintln!(
        "remote: hold cleared {}ms after the owner's release",
        ms((hidden - held_from).saturating_sub(Duration::from_millis(1600)))
    );
    lane.finish().await;
}

/// Where a page's text fields are, for a phone's keyboard (THREAT-MODEL SR-101): places and kinds of what a
/// tap can reach, in the page and its frames, never what they hold and never inside a check's frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_phone_view_says_where_the_text_fields_are() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;
    let (_, _, tab) = lane.open("a", "/handoff/fields").await;

    // The owner takes the page on a phone.
    let origin = format!("http://{REMOTE_HOST}");
    let ask = |action: &str, cookie: &str, id: &str| {
        let headers = [("Origin", origin.as_str()), ("Cookie", cookie), ("X-Phantab-Request", id)];
        lane.remote("POST", &format!("/view/live/{action}"), &headers, b"")
    };
    let connected = ask("connect", "", "");
    let cookie = connected.header("set-cookie").unwrap().split(';').next().unwrap().to_owned();
    let id = ask("list", &cookie, "").json()["active"][0]["id"].as_str().unwrap().to_owned();
    let auth = format!("Bearer {}", ask("take", &cookie, &id).json()["panel"].as_str().unwrap());

    let port = lane.viewer_ports.unwrap().live;
    let owner = [("Origin", origin.as_str()), ("Cookie", cookie.as_str()), ("Authorization", auth.as_str())];
    let relay = |action: &str, args: &Value| {
        let reply = lane.remote(
            "POST",
            "/viewer",
            &owner,
            json!({ "action": action, "args": args }).to_string().as_bytes(),
        );
        assert_eq!(reply.status, 200, "{action}: {}", String::from_utf8_lossy(&reply.body));
        reply.json()
    };
    let mut headers = vec![("Host", REMOTE_HOST), IDENTITY, ("Content-Type", "application/json")];
    headers.extend(owner);
    let body = json!({ "action": "stream", "args": { "fields": true } }).to_string();
    let live = tokio::task::block_in_place(|| common::stream(port, "/viewer", &headers, body.as_bytes()))
        .unwrap_or_else(|r| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    let told =
        || live.all().iter().rev().find_map(|p| p.header.get("fields").cloned()).unwrap_or(Value::Null);
    let list = |fields: &Value| fields["list"].as_array().cloned().unwrap_or_default();
    assert!(lane.until(Duration::from_secs(5), async || list(&told()).len() == 10).await, "{}", told());
    let fields = told();
    assert_eq!(fields["focus"], json!(false), "{fields}");
    let near = |v: &Value, x: f64| v.as_f64().is_some_and(|n| (n - x).abs() < 0.5);
    let kinds: Vec<_> = list(&fields).iter().map(|f| f["kind"].as_str().unwrap().to_owned()).collect();
    for kind in ["password", "code", "email"] {
        assert_eq!(kinds.iter().filter(|k| *k == kind).count(), 1, "{kinds:?}");
    }
    let of = |kind: &str, y: f64| {
        let found = list(&fields).into_iter().find(|f| f["kind"] == json!(kind) && near(&f["box"][1], y));
        found.unwrap_or_else(|| panic!("no {kind} at {y}: {fields}"))
    };
    let name = of("text", 20.0);
    assert!(near(&name["box"][0], 240.0) && near(&name["box"][2], 200.0), "{name}");
    assert!(near(&name["near"][0][0], 20.0), "its label: {name}");
    assert_eq!(of("code", 100.0)["digits"], json!(true));
    assert!(of("number", 140.0).get("digits").is_none(), "an amount has a decimal point");
    assert_eq!(of("text", 180.0)["lines"], json!(true));
    of("email", 220.0);
    // In its frame: past the frame's place and border.
    let card = of("number", 273.0);
    assert!(near(&card["box"][0], 263.0), "{card}");
    assert_eq!(card["card"], json!(true), "a payment card's own code is no sign-in's: {card}");
    of("search", 340.0);
    of("search", 380.0);
    // Below the frame, in a form for a newsletter: no page waits for that.
    assert_eq!(of("text", 360.0)["aside"], json!(true));
    assert!(of("email", 220.0).get("aside").is_none() && name.get("aside").is_none(), "{fields}");
    let all: String = live.all().iter().map(|p| p.header.to_string()).collect();
    assert!(!all.contains("hunter2") && !all.contains("kept to itself"), "a value was told");

    // The focus, at the owner's own tap and as the page moves it, down into a frame.
    let (left, top, width, height) = lane.box_of(tab, "document.getElementById('secret')").await;
    let (x, y) = (left + width / 2.0, top + height / 2.0);
    for kind in ["down", "up"] {
        relay("pointer", &json!({ "type": kind, "x": x, "y": y }));
    }
    let focused = || list(&told()).into_iter().find(|f| f["focus"] == json!(true)).unwrap_or(Value::Null);
    let soon = Duration::from_secs(3);
    assert!(lane.until(soon, async || focused()["kind"] == json!("password")).await, "{}", told());
    assert_eq!(told()["focus"], json!(true));
    lane.ext
        .eval(tab, "document.getElementById('card').contentDocument.getElementById('card').focus(); true")
        .await;
    assert!(lane.until(soon, async || near(&focused()["box"][1], 273.0)).await, "{}", told());
    // Several lines pasted into a chat box go in as they are: an Enter would send the first.
    lane.ext
        .eval(
            tab,
            "window.enters = 0; const note = document.getElementById('note'); note.textContent = ''; \
             note.addEventListener('keydown', e => { if (e.key === 'Enter') enters++; }); note.focus(); true",
        )
        .await;
    relay("type", &json!({ "text": "one\ntwo", "paste": true }));
    let pasted = lane.ext.eval(tab, "[enters, document.getElementById('note').innerText]").await;
    assert_eq!(pasted, json!([0, "one\ntwo"]));
    relay("type", &json!({ "text": "\n" }));
    assert_eq!(lane.ext.eval(tab, "enters").await, json!(1), "typed, it is a key");
    // A question that sounds like a search or a newsletter is one all the same.
    lane.ext
        .eval(
            tab,
            "const who = document.getElementById('goto'); who.id = 'who'; \
             who.setAttribute('aria-label', 'Find your account'); \
             const id = document.getElementById('news'); id.placeholder = 'Subscriber ID'; \
             id.form.setAttribute('action', '/member'); true",
        )
        .await;
    let asked = |y: f64| {
        list(&told()).iter().any(|f| near(&f["box"][1], y) && f["kind"] == "text" && f.get("aside").is_none())
    };
    assert!(lane.until(soon, async || asked(360.0) && asked(380.0)).await, "{}", told());
    // Inside a check's frame nobody looks: only that the focus is there is told.
    lane.ext
        .eval(tab, "document.getElementById('check').contentDocument.getElementById('card').focus(); true")
        .await;
    assert!(lane.until(soon, async || told()["check"] == json!(true)).await, "{}", told());
    assert_eq!((list(&told()).len(), focused()), (10, Value::Null));
    // Scrolled, what was in sight is gone and what was below is there.
    lane.ext.eval(tab, "document.activeElement.blur(); scrollTo(0, 1900); true").await;
    assert!(
        lane.until(soon, async || list(&told()).len() == 1 && near(&list(&told())[0]["box"][1], 100.0)).await,
        "{}",
        told()
    );
    // A view that only asks for pictures one at a time is told as well, and only when it asks.
    let frame = relay("frame", &json!({ "fields": true }));
    assert_eq!(list(&frame["result"]["fields"]).len(), 1, "{}", frame["result"]["fields"]);
    assert!(relay("frame", &json!({}))["result"].get("fields").is_none());

    // A password or a code is asked for as long as it is anywhere on the page.
    assert_eq!(told()["asks"], json!(true), "{}", told());
    lane.ext
        .eval(tab, "for (const id of ['secret', 'code']) document.getElementById(id).remove(); true")
        .await;
    assert!(lane.until(soon, async || told().get("asks").is_none()).await, "{}", told());
    // So is a step with nothing to type in, by its title or its heading.
    lane.ext.eval(tab, "document.title = 'Two-step verification'; true").await;
    assert!(lane.until(soon, async || told()["asks"] == json!(true)).await, "{}", told());
    let heading = "document.title = 'Your blog'; const h = document.createElement('h1'); h.id = 'step'; \
                   h.textContent = 'Approve this sign-in'; document.body.append(h); true";
    lane.ext.eval(tab, heading).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(told()["asks"], json!(true), "{}", told());
    lane.ext.eval(tab, "document.getElementById('step').remove(); true").await;
    assert!(lane.until(soon, async || told().get("asks").is_none()).await, "{}", told());
    // A frame that hangs is left out, and holds up nothing of the page around it.
    let other = lane.fixtures.twin_url("/handoff/fields-frame");
    let add = format!(
        "const slow = document.createElement('iframe'); slow.id = 'slow'; slow.src = '{other}'; \
         slow.style = 'left:500px;top:400px'; document.body.append(slow); scrollTo(0, 0); true"
    );
    lane.ext.eval(tab, &add).await;
    let slow = || list(&told()).iter().any(|f| near(&f["box"][1], 413.0));
    assert!(lane.until(Duration::from_secs(5), async || slow()).await, "{}", told());
    let hang = "document.getElementById('slow').contentWindow.postMessage('hang', '*'); \
                document.getElementById('name').remove(); true";
    lane.ext.eval(tab, hang).await;
    let gone = async || !slow() && !list(&told()).iter().any(|f| near(&f["box"][1], 20.0));
    assert!(lane.until(soon, gone).await, "{}", told());
    assert_eq!(told()["asks"], json!(true), "nobody can say what it holds: {}", told());
    drop(live);
    lane.finish().await;
}

/// The phone's live view streams the page (THREAT-MODEL SR-101): a sharp picture at once, then each
/// repaint as Chrome paints it, keeping up with the page while it moves, the owner's press seen within
/// a moment, at most four views of one page, and the stream over when the check is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_phone_view_streams_live_frames() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/verify/hold").await;
    let began = Instant::now();
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let token = Lane::token_of(&waiting.await.unwrap().unwrap());
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");

    let port = lane.viewer_ports.unwrap().live;
    let auth = format!("Bearer {token}");
    let headers = [
        ("Host", REMOTE_HOST),
        IDENTITY,
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let body = json!({ "action": "stream", "args": {} }).to_string();
    let open = || tokio::task::block_in_place(|| common::stream(port, "/viewer", &headers, body.as_bytes()));
    let live = open().unwrap_or_else(|r| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    let first = live.wait_for(1, Duration::from_secs(5));
    let first = first.first().expect("a picture at once");
    assert_eq!(first.header["kind"], json!("still"), "{}", first.header);
    assert_eq!(first.header["checking"], json!(true), "{}", first.header);
    assert!(first.jpeg.starts_with(&[0xFF, 0xD8]), "a JPEG");
    assert!(first.header["image"]["width"].as_f64().is_some_and(|w| w > 100.0), "{}", first.header);

    // Four views of one page at most. A phone that lost its connection asks again before Phantab notices,
    // so a fifth is never refused: the oldest view gives way to it.
    let more: Vec<_> = (0..3).map(|_| open().unwrap_or_else(|r| panic!("{}", r.status))).collect();
    let fifth = open().unwrap_or_else(|r| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));
    assert!(
        lane.until(Duration::from_secs(3), async || live.ended().is_some()).await,
        "the oldest view ends"
    );
    assert!(more.iter().all(|view| view.ended().is_none()), "only the oldest");
    let live = fifth;
    assert_eq!(live.wait_for(1, Duration::from_secs(5)).len(), 1);
    drop(more);

    // The owner's press, seen on the stream: the button turns green and the next picture shows it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (left, top, width, height) = lane.box_of(a_tab, "document.getElementById('b')").await;
    let (cx, cy) = (left + width / 2.0, top + height / 2.0);
    let held_from = Instant::now();
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "down", "x": cx, "y": cy })).status, 200);
    let pressed = Instant::now();
    let shown = live.wait_for(live.all().len() + 1, Duration::from_secs(2));
    let seen =
        shown.iter().find(|p| p.at > pressed).map(|p| p.at - held_from).expect("a picture after the press");
    assert!(seen <= Duration::from_millis(500), "the press took {}ms to show", ms(seen));
    // Held still, the zoomed check gets one sharp still, not a run of them: the still's capture makes
    // Chrome cast the clip alone, and that picture neither shows nor asks for another still.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let quiet = live.all();
    let stills = quiet
        .iter()
        .filter(|p| p.at > pressed + Duration::from_millis(100) && p.header["kind"] == json!("still"))
        .count();
    assert!(stills <= 2, "{stills} stills while the held check stood still");
    // Asked again every two seconds, a page that holds still sends its picture each time. The view that has
    // it gets nothing more, and a new view keeps its sharp still: another is taken, and sent only if it differs.
    let second = open().unwrap_or_else(|r| panic!("{}", r.status));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let asks = || lane.ext.ops().iter().filter(|o| *o == "liveCast").count();
    let (asked, before) = (asks(), [live.all().len(), second.all().len()]);
    tokio::time::sleep(Duration::from_millis(4500)).await;
    let again = asks() - asked;
    assert!(again >= 1, "the cast was not asked for again in 4.5 s");
    for (view, before) in [&live, &second].into_iter().zip(before) {
        let all = view.all();
        assert_eq!(
            all.len(),
            before,
            "a page that holds still, asked {again} times, sent {}",
            all[before].header
        );
    }
    assert!(
        second.all().iter().all(|p| p.header["kind"] == json!("still")),
        "a soft picture replaced the still"
    );
    drop(second);
    // Chrome keeps sending the picture from before a change: asked for a frame, it sends the page as it is.
    lane.ext.stick_cast(a_tab);
    let before = live.all().len();
    lane.ext.eval(a_tab, "document.body.style.background = 'rgb(255, 250, 205)'; true").await;
    let changed = live.wait_for(before + 1, Duration::from_secs(8));
    assert!(changed.len() > before, "the view stayed on the page before its last change");
    assert_ne!(changed[before].jpeg, changed[before - 1].jpeg, "the same picture again");
    assert!(!lane.ext.cast_stuck(a_tab));
    // A page that draws all the time, but nothing anyone can see, is still asked again.
    let hidden = "const d=document.createElement('div');d.id='hidden-draw';\
        d.innerHTML='<i style=\"position:absolute;inset:4px\"></i><b style=\"position:absolute;inset:0;background:#123\"></b>';\
        d.style='position:fixed;left:0;bottom:0;width:40px;height:40px';document.body.append(d);let n=0;\
        (function draw(){if(!d.isConnected)return;d.firstChild.style.background=n++%2?'red':'blue';\
        requestAnimationFrame(draw)})();true";
    lane.ext.eval(a_tab, hidden).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let asked = asks();
    let again = lane.until(Duration::from_secs(8), async || asks() >= asked + 2).await;
    assert!(again, "a page that draws the same picture all the time was not asked again");
    lane.ext.eval(a_tab, "document.getElementById('hidden-draw').remove();true").await;

    // While the page moves, pictures keep up with it (`keeps_up`) in most of five seconds, as a busy runner
    // can stall for part of one.
    lane.ext
        .eval(
            a_tab,
            "(() => { const d = document.createElement('div'); d.style.cssText = 'width:200px;height:40px';
              document.body.append(d); let n = 0; window.painted = 0;
              const step = () => { d.style.background = `hsl(${n++ % 360} 80% 50%)`; window.painted = n;
                requestAnimationFrame(step); };
              requestAnimationFrame(step); return true; })()",
        )
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut seconds = Vec::new();
    for _ in 0..5 {
        let before = lane.ext.eval(a_tab, "window.painted").await.as_u64().unwrap();
        let from = Instant::now();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let to = from + Duration::from_secs(1);
        let sent = live.all().iter().filter(|p| p.at >= from && p.at < to).count();
        let painted = lane.ext.eval(a_tab, "window.painted").await.as_u64().unwrap() - before;
        seconds.push((sent, painted));
    }
    let pictures = live.all();
    let mut sorted: Vec<usize> = seconds.iter().map(|s| s.0).collect();
    sorted.sort_unstable();
    let in_second = sorted[2];
    let casts = pictures.iter().filter(|p| p.header["kind"] == json!("cast")).count();
    assert!(casts > 0, "the stream sends the cast's pictures");
    // Every cast picture shows the whole window, in the shape its header gives.
    for p in pictures.iter().filter(|p| p.header["kind"] == json!("cast")) {
        let (w, h) = jpeg_size(&p.jpeg).expect("a JPEG's size");
        let image = &p.header["image"];
        let want = image["width"].as_f64().unwrap() / image["height"].as_f64().unwrap();
        assert!((w / h / want - 1.0).abs() < 0.03, "a {w}x{h} picture under {}", p.header);
    }
    // A cast picture is sized in the window's CSS pixels, scrollbars in, which taps land in.
    let window = lane.ext.eval(a_tab, "[innerWidth, innerHeight]").await;
    let last = pictures.iter().rev().find(|p| p.header["kind"] == json!("cast")).unwrap();
    assert_eq!(last.header["image"]["width"].as_f64(), window[0].as_f64(), "{}", last.header);
    assert_eq!(last.header["image"]["height"].as_f64(), window[1].as_f64(), "{}", last.header);
    assert!(
        seconds.iter().filter(|(sent, painted)| keeps_up(*sent, *painted)).count() >= 3,
        "too few pictures while the page moves; (sent, painted) each second: {seconds:?}"
    );
    assert!(
        in_second <= 35,
        "{in_second} pictures in a second, paced to about 30; (sent, painted): {seconds:?}"
    );

    // The hold done, the check clears and the stream ends with it.
    let rest = Duration::from_millis(1600).saturating_sub(held_from.elapsed());
    tokio::time::sleep(rest).await;
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "up", "x": cx, "y": cy })).status, 200);
    let hidden = lane.wait_logged("markShown false", held_from, Duration::from_secs(5)).await;
    assert_eq!(waiting.await.unwrap().unwrap()["verification"]["state"], json!("cleared"));
    let end = Instant::now() + Duration::from_secs(5);
    while live.ended().is_none() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ended = live.ended().expect("the stream ends with the check");
    assert!(open().is_err_and(|r| r.status == 400), "the link died with the check");

    // Watching sent the page nothing: its only input was the owner's press and release.
    let sent = lane.input_sent(a_tab, began, hidden);
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert!(sent.iter().all(|e| e.ends_with("Input.dispatchMouseEvent")), "{sent:?}");
    // The cast stops once no view is left.
    let end = Instant::now() + Duration::from_secs(3);
    while !lane.ext.ops().iter().any(|o| o == "liveCastStop") && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let ops = lane.ext.ops();
    for op in ["liveCast", "liveCastAck", "liveCastStop"] {
        assert!(ops.iter().any(|o| o == op), "{op} in {ops:?}");
    }
    eprintln!(
        "live view: press shown after {}ms, {in_second} pictures a second while moving {seconds:?}, stream ended {}ms after the check",
        ms(seen),
        ms(ended.saturating_duration_since(hidden))
    );
    lane.finish().await;
}

/// Whether a second's pictures keep up with the page's own paints: 20 of them, or two thirds of the paints
/// of a page that paints fewer than 30 times. GitHub's Macs paint this page 15 to 38 times a second, and a
/// stream cannot send what was not painted. Under 12 pictures is never enough, as a
/// stream can also slow the page itself. Measured there on 2026-12-23: 19 streams kept up in at least 4 of
/// 5 seconds, 10 slowed to 60 or 100 ms a picture in at most 1.
fn keeps_up(sent: usize, painted: u64) -> bool {
    sent as u64 >= (painted * 2 / 3).clamp(12, 20)
}

#[test]
fn a_stream_keeps_up_with_what_the_page_paints() {
    // At full speed 20 is the least, whatever the paints.
    assert!(keeps_up(20, 60) && keeps_up(30, 60) && keeps_up(20, 120));
    assert!(!keeps_up(19, 60) && !keeps_up(19, 30));
    // Seconds measured on GitHub's Macs, 2026-12-23: main's failed run, then a stream slowed to 60 ms.
    assert!([(19, 25), (18, 23), (23, 30), (23, 29), (18, 23)].iter().all(|s| keeps_up(s.0, s.1)));
    assert!(![(14, 29), (15, 26), (15, 32), (13, 21), (17, 30)].iter().any(|s| keeps_up(s.0, s.1)));
    // Nor is a page that stands still, or hardly moves, an excuse.
    assert!(!keeps_up(11, 11) && !keeps_up(0, 0));
}

/// A JPEG's width and height, from its frame header.
fn jpeg_size(jpeg: &[u8]) -> Option<(f64, f64)> {
    let mut i = 2;
    while i + 9 < jpeg.len() {
        if jpeg[i] != 0xFF {
            return None;
        }
        let marker = jpeg[i + 1];
        let len = usize::from(u16::from_be_bytes([jpeg[i + 2], jpeg[i + 3]]));
        if matches!(marker, 0xC0..=0xC3) {
            let h = u16::from_be_bytes([jpeg[i + 5], jpeg[i + 6]]);
            let w = u16::from_be_bytes([jpeg[i + 7], jpeg[i + 8]]);
            return Some((f64::from(w), f64::from(h)));
        }
        i += 2 + len;
    }
    None
}

/// A live view whose reader stops reading while the page paints: when the check ends, the view ends
/// with its link at once (the cast stops though the reader makes no room), and once it reads again it
/// gets only pictures from while the check was live, then the stream's end (THREAT-MODEL SR-101).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_phone_view_ends_with_its_link() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/verify/hold").await;
    let began = Instant::now();
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let token = Lane::token_of(&waiting.await.unwrap().unwrap());
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");

    let port = lane.viewer_ports.unwrap().live;
    let auth = format!("Bearer {token}");
    let headers = [
        ("Host", REMOTE_HOST),
        IDENTITY,
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let body = json!({ "action": "stream", "args": {} }).to_string();
    let (stalled, go) =
        tokio::task::block_in_place(|| common::stalled_stream(port, "/viewer", &headers, body.as_bytes()))
            .unwrap_or_else(|r| panic!("{} {}", r.status, String::from_utf8_lossy(&r.body)));

    // Noise over the whole window, new each frame: pictures that squeeze badly, so what the reader leaves
    // unread fills the connection within a second and the stream waits for room.
    lane.ext
        .eval(
            a_tab,
            "(() => { const c = document.createElement('canvas'); c.width = innerWidth; c.height = innerHeight;
              c.style.cssText = 'position:fixed;inset:0;pointer-events:none;opacity:0.5';
              document.body.append(c); const g = c.getContext('2d'); const d = g.createImageData(c.width, c.height);
              const step = () => { const u = new Uint32Array(d.data.buffer);
                for (let i = 0; i < u.length; i++) u[i] = (Math.random() * 0xffffffff) | 0xff000000;
                g.putImageData(d, 0, 0); requestAnimationFrame(step); };
              requestAnimationFrame(step); return true; })()",
        )
        .await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    // The owner holds the check on another device; it clears and the link dies.
    let (left, top, width, height) = lane.box_of(a_tab, "document.getElementById('b')").await;
    let (cx, cy) = (left + width / 2.0, top + height / 2.0);
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "down", "x": cx, "y": cy })).status, 200);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "up", "x": cx, "y": cy })).status, 200);
    let hidden = lane.wait_logged("markShown false", began, Duration::from_secs(5)).await;
    assert_eq!(waiting.await.unwrap().unwrap()["verification"]["state"], json!("cleared"));

    // The view ends with its link though its reader is stuck: its cast stops.
    let end = Instant::now() + Duration::from_secs(2);
    while !lane.ext.ops().iter().any(|o| o == "liveCastStop") && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stopped = Instant::now();
    assert!(
        lane.ext.ops().iter().any(|o| o == "liveCastStop"),
        "a stalled view keeps the cast: {:?}",
        lane.ext.ops()
    );

    // Reading again, it gets what was queued while the check was live, and the end.
    go.send(()).unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    while stalled.ended().is_none() && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(stalled.ended().is_some(), "the stream ends");
    let pictures = stalled.all();
    assert!(!pictures.is_empty(), "the pictures queued before the end");
    for p in &pictures {
        assert_eq!(p.header["checking"], json!(true), "no picture from after the link died: {}", p.header);
    }
    eprintln!(
        "stalled view: cast stopped {}ms after the check, {} pictures queued behind the reader",
        ms(stopped.saturating_duration_since(hidden)),
        pictures.len()
    );
    lane.finish().await;
}

/// A slider and a widget, cleared from the owner's device through the relayed pointer: the slider by his
/// drag, the widget by his tap on the zoomed view mapped back onto the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slider_and_a_widget_clear_through_the_owners_relayed_pointer() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;

    let (_, s, s_tab) = lane.open("a", "/verify/slider").await;
    let began = Instant::now();
    let waiting = lane.spawn_call("wait", json!({ "pageId": s, "verification": true }), "a");
    lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let token = Lane::token_of(&waiting.await.unwrap().unwrap());
    let waiting = lane.spawn_call("wait", json!({ "pageId": s, "verification": true }), "a");
    let (left, top, width, height) = lane.box_of(s_tab, "document.getElementById('k')").await;
    let (x0, cy) = (left + width / 2.0, top + height / 2.0);
    let dragged_from = Instant::now();
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "down", "x": x0, "y": cy })).status, 200);
    for step in 1..=8 {
        let px = x0 + 270.0 * f64::from(step) / 8.0;
        assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "move", "x": px, "y": cy })).status, 200);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(lane.relay(&token, "pointer", &json!({ "type": "up", "x": x0 + 270.0, "y": cy })).status, 200);
    let hidden = lane.wait_logged("markShown false", dragged_from, Duration::from_secs(5)).await;
    assert_eq!(waiting.await.unwrap().unwrap()["verification"]["state"], json!("cleared"));
    assert!(lane.input_sent(s_tab, began, dragged_from).is_empty(), "nothing before the owner's drag");
    assert!(
        lane.input_sent(s_tab, dragged_from, hidden).iter().all(|e| e.ends_with("Input.dispatchMouseEvent"))
    );

    // A widget: the agent asks, and the link opens zoomed onto the check.
    let (_, wg, w_tab) = lane.open("a", "/verify/widget").await;
    let asked = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": wg, "verification": true }), "a").await;
    let token = if shown["verification"]["link"].is_string() {
        Lane::token_of(&shown)
    } else {
        lane.link_token("a", &wg).await
    };
    let frame = lane.relay(&token, "frame", &json!({})).json();
    let seen = &frame["result"];
    assert_eq!(seen["zoomed"], json!(true), "{frame}");
    let whole = lane.relay(&token, "frame", &json!({ "whole": true })).json();
    assert_eq!(whole["result"]["zoomed"], json!(false), "the owner can see the whole page: {whole}");
    // His tap on the zoomed image, a third of the way in, mapped back as the viewer page maps it.
    let (fx, fy, _, _) = lane.box_of(w_tab, "document.querySelector('iframe')").await;
    let (tx, ty) = (fx + 26.0, fy + 26.0);
    let clip = &seen["clip"];
    let (cx, cy) = (clip["x"].as_f64().unwrap(), clip["y"].as_f64().unwrap());
    assert!(tx > cx && ty > cy, "the check is inside the zoomed view: {clip}");
    let tapped = Instant::now();
    for kind in ["down", "up"] {
        assert_eq!(lane.relay(&token, "pointer", &json!({ "type": kind, "x": tx, "y": ty })).status, 200);
    }
    let hidden = lane.wait_logged("markShown false", tapped, Duration::from_secs(5)).await;
    let filled = lane.ext.eval(w_tab, "document.getElementById('g-recaptcha-response').value").await;
    assert!(filled.as_str().is_some_and(|v| v.starts_with("tok-")), "{filled}");
    assert!(lane.input_sent(w_tab, asked, tapped).is_empty(), "nothing before the owner's tap");
    assert_eq!(lane.input_sent(w_tab, tapped, hidden).len(), 4);
    lane.act("a", &wg, json!({ "action": "click", "selector": "#send" })).await.unwrap();
    lane.finish().await;
}

/// What the page script reads as the site's rejection (SR-102): a visible retry control in or beside one
/// of the phrases, in any case and with curly quotes, in the main document. A phrase with no control, a
/// hidden one, a long page's text, or a widget's own frame is none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejection_is_a_phrase_beside_a_retry_control() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;
    let (_, _, tab) = lane.open("a", "/verify/widget").await;
    let long = "words ".repeat(60);
    let again = "<p>Couldn't verify your browser <button>Try again</button></p>";
    let cases = [
        ("<p>Couldn't verify your browser <button>Try again</button></p>".to_owned(), true),
        // A short page is the message: the phrase and the control need not share a block.
        ("<p>We COULD NOT VERIFY you</p><button>Reload</button>".to_owned(), true),
        ("<div><p>We COULD NOT VERIFY you</p><button>Reload</button></div>".to_owned(), true),
        ("<div>Verification failed. <a href='#'>Retry</a></div>".to_owned(), true),
        ("<div>Verification expired <span role=button>Start over</span></div>".to_owned(), true),
        ("<input type=submit value='Please retry'>".to_owned(), true),
        ("<div>Something went wrong.<br><input type=button value=OK></div>".to_owned(), true),
        ("<button>Couldn\u{2019}t verify you, try again</button>".to_owned(), true),
        ("<p>Something went wrong. Please retry.</p>".to_owned(), false),
        ("<button style='display:none'>Try again</button>".to_owned(), false),
        ("<button style='visibility:hidden'>Try again</button>".to_owned(), false),
        (format!("<div>{long}Couldn't verify<button>Send</button></div>"), false),
        ("<iframe srcdoc='<button>Try again</button>'></iframe><button>Send</button>".to_owned(), false),
        ("<h1>Welcome back</h1><button>Continue</button>".to_owned(), false),
        ("<button>Select your country again</button>".to_owned(), false),
        // A solved check beside the words of an earlier try is no rejection; an unsolved one's empty field is.
        (format!("{again}<textarea name=g-recaptcha-response>solved</textarea>"), false),
        (format!("{again}<input type=hidden name=cf-turnstile-response value=solved>"), false),
        (format!("{again}<textarea name=h-captcha-response></textarea>"), true),
        (format!("{again}<div><label><input type=checkbox checked> I am human</label></div>"), false),
        (format!("{again}<div role=checkbox aria-checked=true>I'm not a robot</div>"), false),
        (format!("{again}<div><label><input type=checkbox checked> Remember me</label></div>"), true),
    ];
    for (body, rejected) in cases {
        let set = format!("document.body.innerHTML = {}; 0", json!(body));
        lane.ext.eval(tab, &set).await;
        let read = lane.ext.eval(tab, &format!("({})()", phantab::page_js::REJECTED)).await;
        assert_eq!(read, json!(rejected), "{body}");
    }
    lane.finish().await;
}

/// A page that asks before it is left, touched by the owner, is set up again all the same: the reload asks
/// nothing on the computer, where nobody is (SR-102). A page the owner has sent elsewhere is let go there,
/// however slow its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_asks_nothing_and_cancels_nothing_the_owner_started() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;
    let (_, page, tab) = lane.open("a", "/verify/widget").await;
    lane.ok("show", json!({ "pageId": page, "verification": true }), "a").await;
    let token = lane.link_token("a", &page).await;
    let frame = || lane.relay(&token, "frame", &json!({})).json();
    let tap = async |element: &str| {
        let (left, top, width, height) = lane.box_of(tab, element).await;
        let at = |t: &str| json!({ "type": t, "x": left + width / 2.0, "y": top + height / 2.0 });
        assert_eq!(lane.relay(&token, "pointer", &at("down")).status, 200);
        assert_eq!(lane.relay(&token, "pointer", &at("up")).status, 200);
    };
    frame();

    // Chrome asks only for a page the owner has touched.
    let guard = "addEventListener('beforeunload', e => e.preventDefault()); onbeforeunload = () => 'stay'; 0";
    lane.ext.eval(tab, guard).await;
    tap("document.getElementById('email')").await;
    assert_eq!(lane.ext.eval(tab, "navigator.userActivation.hasBeenActive").await, json!(true));
    lane.fixtures.clear_requests();
    lane.ext
        .eval(tab, r#"document.body.innerHTML = "Couldn't verify your browser <button>Try again</button>""#)
        .await;
    assert!(
        lane.until(Duration::from_secs(8), async || {
            reset_frame_live(&lane.fixtures, frame)
                && lane.ext.eval(tab, "!!document.querySelector('iframe')").await == json!(true)
        })
        .await,
        "live again with no one at the computer, requests since rejection: {:?}",
        lane.fixtures.requests().into_iter().map(|r| r.path).collect::<Vec<_>>()
    );
    let snap = lane.ok("snapshot", json!({ "pageId": page }), "a").await;
    assert_eq!(snap["verification"]["resets"], 1, "{snap}");
    assert!(snap.get("dialogs").is_none(), "{snap}");
    tokio::time::sleep(Duration::from_secs(1)).await;

    let left = r#"document.body.innerHTML = "Couldn't verify your browser <button>Try again</button> <a id=other href='/slow?ms=3000&then=/verify/shop'>Use another method</a>""#;
    let waiting = lane.spawn_call("wait", json!({ "pageId": page, "verification": true }), "a");
    lane.ext.eval(tab, left).await;
    assert!(lane.until(Duration::from_secs(3), async || frame()["result"]["resetting"] == true).await);
    tap("document.getElementById('other')").await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], "cleared", "{waited}");
    assert_eq!(waited["verification"]["resets"], 1, "the owner's own step was not reloaded away: {waited}");
    let at = lane.ext.eval(tab, "location.pathname").await;
    assert_eq!(at, json!("/slow"), "{waited}");
    lane.finish().await;
}

fn reset_frame_live(fixtures: &FixtureServer, frame: impl FnOnce() -> Value) -> bool {
    // A screenshot across the reload can stall the fake bridge's ordered replies for this tab.
    // Wait off the bridge until the new document requests its iframe (the fixtures are no-store).
    if !fixtures.requests().iter().any(|r| r.path.starts_with("/captcha-frame/")) {
        return false;
    }
    let f = frame();
    f["result"]["checking"] == true && f["result"].get("resetting").is_none()
}

#[test]
fn a_reset_poll_does_not_capture_the_document_being_replaced() {
    let fixtures = FixtureServer::start().unwrap();
    let get = |path| assert_eq!(common::request(fixtures.port(), "GET", path, &[], b"").unwrap().status, 200);
    let widget = "/captcha-frame/www.google.com/recaptcha/api2/anchor?k=fixture&fixture=verify/box";
    get(widget);
    fixtures.clear_requests();
    get("/verify/widget");
    // A capture stranded by the reload holds up even the next frame in the fake bridge's reply queue.
    let stalled = std::cell::Cell::new(false);
    assert!(!reset_frame_live(&fixtures, || {
        stalled.set(true);
        json!({"error": "Page.captureScreenshot timed out."})
    }));
    get(widget);
    assert!(
        reset_frame_live(&fixtures, || {
            if stalled.get() {
                json!({"error": "Page.getLayoutMetrics timed out."})
            } else {
                json!({"result": {"checking": true}})
            }
        }),
        "reset 1: live again"
    );
}

/// The site replaces its widget with an error on the same page, without the owner touching it: Phantab
/// reloads the page for a fresh check on the same link, 3 times, and the fourth ends the view `rejected`
/// (SR-102). An error beside a widget still up is no rejection. Phantab sends the page no input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_widget_is_set_up_again_on_the_same_link() {
    const REJECT: &str =
        r#"document.body.innerHTML = "Couldn't verify your browser <button>Try again</button>""#;
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;
    let (_, page, tab) = lane.open("a", "/verify/widget").await;
    let began = Instant::now();
    let note = "Complete this check so I can find the invoice.";
    lane.ok("show", json!({ "pageId": page, "verification": true, "handoffNote": note }), "a").await;
    let token = lane.link_token("a", &page).await;
    let frame = || lane.relay(&token, "frame", &json!({})).json();
    let first = frame();
    assert_eq!(first["result"]["checking"], true);
    assert_eq!(first["result"]["handoffNote"], note);
    assert!(first["result"].get("resetting").is_none(), "{first}");

    // An error beside the widget, its frame still up: the owner's check goes on.
    lane.ext
        .eval(
            tab,
            r#"document.body.insertAdjacentHTML('beforeend', "<p>Couldn't verify your browser <button>Try again</button></p>")"#,
        )
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let still = frame();
    assert_eq!(still["result"]["checking"], true);
    assert!(still["result"].get("resetting").is_none(), "{still}");

    let widget_up = async || lane.ext.eval(tab, "!!document.querySelector('iframe')").await == json!(true);
    let mut back_in = Vec::new();
    for n in 1..=3 {
        lane.fixtures.clear_requests();
        let rejected = Instant::now();
        lane.ext.eval(tab, REJECT).await;
        assert!(
            lane.until(Duration::from_secs(3), async || frame()["result"]["resetting"] == true).await,
            "reset {n}: the view is told"
        );
        let snap = lane.ok("snapshot", json!({ "pageId": page }), "a").await;
        assert_eq!(snap["verification"]["state"], "resetting", "{snap}");
        assert_eq!(Lane::token_of(&snap), token, "reset {n} keeps the link");
        assert!(
            lane.until(Duration::from_secs(8), async || {
                reset_frame_live(&lane.fixtures, frame) && widget_up().await
            })
            .await,
            "reset {n}: live again, requests since rejection: {:?}",
            lane.fixtures.requests().into_iter().map(|r| r.path).collect::<Vec<_>>()
        );
        back_in.push(rejected.elapsed());
        let snap = lane.ok("snapshot", json!({ "pageId": page }), "a").await;
        assert_eq!(snap["verification"]["resets"], n, "{snap}");
        // Nobody fails a check in the half second before Phantab's next look at the page sees it: a reloaded
        // page that shows no check before then reads as passed.
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    eprintln!("live again after a rejection in {back_in:?}");
    assert!(back_in.iter().all(|t| *t < Duration::from_secs(5)), "{back_in:?}");

    let rejected = Instant::now();
    let waiting = lane.spawn_call("wait", json!({ "pageId": page, "verification": true }), "a");
    lane.ext.eval(tab, REJECT).await;
    assert!(
        lane.until(Duration::from_secs(3), async || frame()["result"]["rejected"] == true).await,
        "the view is told before it ends"
    );
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], "rejected", "{waited}");
    assert_eq!(waited["verification"]["resets"], 3, "{waited}");
    assert_eq!(
        waited["verification"]["next"],
        "The site rejected the check 4 times; Phantab set it up again after each of the first 3. The page is yours again. Tell the owner in chat and ask before trying again."
    );
    assert!(rejected.elapsed() < Duration::from_secs(5), "{:?}", rejected.elapsed());
    assert!(lane.text("a", &page).await.contains("Couldn't verify your browser"));
    let sent = lane.input_sent(tab, began, Instant::now());
    assert!(sent.is_empty(), "Phantab sent the page input: {sent:?}");
    assert_eq!(frame()["error"], "This handoff has ended.");
    let viewer = String::from_utf8_lossy(&lane.remote("GET", "/view", &[], b"").body).into_owned();
    for line in [
        "That didn’t go through. Setting it up again…",
        "The site turned the check down 4 times. Your agent will ask you before trying again.",
    ] {
        assert!(viewer.contains(line), "{line}");
    }
    lane.finish().await;
}

/// The viewer's own buttons, from the owner's device: Done while the site still shows its check is refused
/// (Phantab looks for itself), and Skip ends the check as declined, hides the page and kills the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn done_is_refused_while_the_check_shows_and_not_now_hands_the_page_back() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_remote(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/verify/hold").await;
    let began = Instant::now();
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");
    lane.wait_logged("markShown true", began, GRACE + Duration::from_secs(3)).await;
    let token = Lane::token_of(&waiting.await.unwrap().unwrap());
    let waiting = lane.spawn_call("wait", json!({ "pageId": a, "verification": true }), "a");

    let done = lane.relay(&token, "done", &json!({}));
    assert_eq!(done.status, 400);
    assert_eq!(
        done.json()["error"],
        json!("The site still shows a check. Finish it, then press Done again.")
    );
    assert_eq!(
        lane.relay(&token, "frame", &json!({})).json()["result"]["checking"],
        json!(true),
        "still live"
    );

    assert!(lane.input_sent(a_tab, began, Instant::now()).is_empty(), "Done sends the page nothing");

    // His device presses the button, then he gives up before letting go (or his phone locks mid-hold).
    let (left, top, width, height) = lane.box_of(a_tab, "document.getElementById('b')").await;
    let pressed = Instant::now();
    let at = json!({ "type": "down", "x": left + width / 2.0, "y": top + height / 2.0 });
    assert_eq!(lane.relay(&token, "pointer", &at).status, 200);
    let declined_at = Instant::now();
    assert_eq!(lane.relay(&token, "decline", &json!({})).status, 200);
    lane.wait_logged("markShown false", declined_at, Duration::from_secs(5)).await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("declined"), "{waited}");
    assert_eq!(lane.relay(&token, "frame", &json!({})).json()["error"], json!("This handoff has ended."));
    assert!(lane.input_sent(a_tab, began, pressed).is_empty(), "the buttons send the page nothing");

    // The press he left down is let go once the check is over, where he held it (the page's pointerup,
    // too short a hold to pass), and the page takes the agent's clicks again.
    let let_go = lane
        .until(Duration::from_secs(3), async || {
            let log = lane.ext.eval(a_tab, "document.getElementById('log').textContent").await;
            log.as_str().is_some_and(|l| l.contains("up:true"))
        })
        .await;
    assert!(let_go, "the held press was released: {:?}", lane.input_sent(a_tab, pressed, Instant::now()));
    assert!(!lane.input_sent(a_tab, declined_at, Instant::now()).is_empty(), "released after Skip");
    let basic = lane.fixtures.url("/engine/basic");
    lane.act("a", &a, json!({ "action": "navigate", "url": basic })).await.unwrap();
    lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    lane.finish().await;
}

/// A passkey request is the owner's to give: a sign-in that meets one hands the tab to him
/// at once, with no grace, the agent's writes on the page wait, Done is refused while the request is
/// open, and the page's answer hands it back. The fixture's passkey pop-up is a stand-in that never
/// calls the browser's own `WebAuthn` (docs/TESTING.md § 4 rule 8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_request_goes_to_the_owner_at_once_and_its_answer_hands_the_page_back() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_signing(&chrome).await;

    let (_, p, tab) = lane.open("a", "/sign-in/passkey-ask").await;
    let began = Instant::now();
    let signed = lane.ok("sign_in", json!({ "pageId": p }), "a").await;
    assert_eq!((&signed["status"], &signed["reason"]), (&json!("wall"), &json!("passkey")), "{signed}");
    let v = &signed["verification"];
    assert_eq!((&v["kind"], &v["state"]), (&json!("passkey"), &json!("with-owner")), "{signed}");
    assert!(v["next"].as_str().unwrap_or_default().contains("passkey"), "{signed}");
    let shown = lane.wait_logged("markShown true", began, Duration::from_secs(3)).await;
    assert!(shown - began < GRACE, "no grace for a passkey");

    let refused = lane.act("a", &p, json!({ "action": "click", "selector": "button" })).await.unwrap_err();
    assert!(refused.contains("passkey"), "{refused}");
    let token = lane.link_token("a", &p).await;
    let frame = lane.relay(&token, "frame", &json!({})).json();
    assert_eq!(frame["result"]["passkey"], json!(true), "the viewer says passkey");
    let done = lane.relay(&token, "done", &json!({}));
    assert_eq!(done.status, 400);
    assert_eq!(
        done.json()["error"],
        json!(
            "The site is still waiting for your passkey. Give it in the pop-up, or close the pop-up, then press Done again."
        )
    );
    let waiting = lane.spawn_call("wait", json!({ "pageId": p, "verification": true }), "a");
    // Another agent's sign-in on the site waits for the passkey, and no longer than that.
    let (_, other, _) = lane.open("b", "/sign-in/passkey-other").await;
    let busy = lane.ok("sign_in", json!({ "pageId": other }), "b").await;
    assert_eq!(busy["reason"], json!("another-sign-in"), "{busy}");

    // The owner confirms it in the pop-up: the page gets its answer and signs in.
    let answered = Instant::now();
    lane.ext.eval(tab, "window.answerPasskey(); true").await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    let freed = lane.ok("wait", json!({ "pageId": other, "verification": true }), "b").await;
    assert_eq!(freed["verification"]["state"], json!("another-chat-done"), "{freed}");
    let hidden = lane.wait_logged("markShown false", answered, Duration::from_secs(5)).await;
    assert_eq!(lane.input_sent(tab, shown, hidden), Vec::<String>::new(), "the owner's alone");
    assert!(lane.text("a", &p).await.contains("Welcome back"), "{}", lane.text("a", &p).await);
    lane.finish().await;
}

/// A passkey ask on a page that offers another way in is not handed to the owner: the page stays the
/// agent's, which takes that way itself (Google's "Try another way", false blockers 2026-12-10). The
/// same sign-in with no other way on the page is the hand-off above.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_ask_beside_another_way_stays_the_agents() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_signing(&chrome).await;

    let (_, p, _tab) = lane.open("a", "/sign-in/passkey-other").await;
    let began = Instant::now();
    let signed = lane.ok("sign_in", json!({ "pageId": p }), "a").await;
    assert_eq!((&signed["status"], &signed["reason"]), (&json!("wall"), &json!("passkey")), "{signed}");
    assert_eq!(signed["anotherWay"], json!(true), "{signed}");
    assert_eq!(signed["verification"], Value::Null, "no hand-off: {signed}");
    lane.act("a", &p, json!({ "action": "click", "selector": "button:nth-of-type(2)" })).await.unwrap();
    assert_eq!(lane.logged("markShown true", began), None, "the page never popped up");
    lane.finish().await;
}

/// `browser_show {verification: true}` hands over a page whose passkey request waits (the agent clicked
/// the site's passkey button itself), the same way a sign-in does; before it, the same
/// page has no check to show.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_hands_over_a_page_whose_passkey_request_waits() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let (_, p, tab) = lane.open("a", "/sign-in/passkey-ask").await;
    let none = lane.call("show", json!({ "pageId": p, "verification": true }), "a").await.unwrap_err();
    assert!(none.contains("No verification check"), "{none}");

    lane.act("a", &p, json!({ "action": "click", "selector": "button" })).await.unwrap();
    let asked = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": p, "verification": true }), "a").await;
    let v = &shown["verification"];
    assert_eq!((&v["kind"], &v["state"]), (&json!("passkey"), &json!("with-owner")), "{shown}");
    let popped = lane.wait_logged("markShown true", asked, Duration::from_secs(3)).await;
    assert!(popped - asked < GRACE, "no grace for a passkey");
    let waiting = lane.spawn_call("wait", json!({ "pageId": p, "verification": true }), "a");

    let answered = Instant::now();
    lane.ext.eval(tab, "window.answerPasskey(); true").await;
    let waited = waiting.await.unwrap().unwrap();
    assert_eq!(waited["verification"]["state"], json!("cleared"), "{waited}");
    let hidden = lane.wait_logged("markShown false", answered, Duration::from_secs(5)).await;
    assert_eq!(lane.input_sent(tab, popped, hidden), Vec::<String>::new(), "the owner's alone");
    lane.finish().await;
}

/// Synthetic values a person types, picks or never sees, each holding both wake phrases: in a field, a
/// text area, editable text, a list's options, a template, hidden and unrendered blocks, widgets a role
/// makes a control, a button, and an on-screen keyboard's keys (THREAT-MODEL SR-94). None may wake.
const NOT_READ: &str = r#"(() => {
  const add = h => document.body.insertAdjacentHTML('beforeend', h);
  const both = 'Payment declined. Thank you for your order';
  document.getElementById('card').value = both;
  add(`<textarea>${both}</textarea>`);
  add(`<div contenteditable="true"><p><b>${both}</b></p></div>`);
  add(`<div contenteditable="plaintext-only">${both}</div>`);
  add(`<select><option>${both}</option></select>`);
  add(`<datalist><option value="${both}">${both}</option></datalist>`);
  add(`<template><p>${both}</p></template>`);
  add(`<div hidden>${both}</div><div style="display:none">${both}</div>`);
  add(`<div style="visibility:hidden">${both}</div><div style="opacity:0">${both}</div>`);
  add(`<div aria-hidden="true">${both}</div><div inert>${both}</div>`);
  add(`<div role="textbox">${both}</div><div role="combobox">${both}</div>`);
  add(`<ul role="listbox"><li role="option">${both}</li></ul>`);
  add(`<button type="button">${both}</button><output>${both}</output>`);
  add(`<div class="keyboard">${[...both].map(c => `<span>${c}</span>`).join('')}</div>`);
  add(`<noscript>${both}</noscript>`);
  document.title = both;
  return true;
})()"#;

/// The hand-off's wake command, spawned as an agent's harness runs it in the background.
fn spawn_waker(lane: &Lane, wake: &Value) -> std::process::Child {
    let wake = wake.as_str().unwrap_or_else(|| panic!("no wake: {wake}"));
    let bin = common::BIN.replace('\\', "/");
    let token = wake
        .strip_prefix(&format!("\"{bin}\" handoff-wait "))
        .unwrap_or_else(|| panic!("{wake} is not {bin}'s handoff-wait"));
    assert!(token.len() == 48 && token.bytes().all(|b| b.is_ascii_hexdigit()), "{wake}");
    lane.rt
        .command(&["handoff-wait", token])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// What the wake command printed once it exited, within `within`.
async fn woke(mut waker: std::process::Child, within: Duration) -> String {
    let end = Instant::now() + within;
    while waker.try_wait().unwrap().is_none() {
        if Instant::now() >= end {
            let _ = waker.kill();
            panic!("the wake did not come within {within:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let out = tokio::task::spawn_blocking(move || waker.wait_with_output()).await.unwrap().unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// `engine/handoff_wake.rs`: a read each second, and a phrase counts once it has shown for a second.
const WAKE_QUIET: Duration = Duration::from_millis(3500);

/// THREAT-MODEL SR-94: a hand-off with `wakeOn` wakes its agent the first time one of its phrases shows
/// as something new on the page's own site, with the category alone, and on nothing else: not on a stale
/// confirmation, not on what the owner types or picks, not on another site, not on a back/forward
/// return or a slow reload that shows the stale confirmation again. The owner keeps the tab throughout:
/// nothing attaches, and the page is still theirs after the wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_off_wakes_its_agent_on_a_new_phrase_and_on_nothing_else() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let (_, a, a_tab) = lane.open("a", "/handoff/cart").await;
    assert!(
        lane.until(Duration::from_secs(5), async || lane.text("a", &a).await.contains("Order placed")).await
    );
    // An ordinary hand-off is as before: no watch, no read of the tab.
    lane.ok("show", json!({ "pageId": a }), "a").await;
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert!(!lane.ext.ops().iter().any(|o| o == "lookFor"), "{:?}", lane.ext.ops());

    let wake_on =
        json!({ "confirm": ["Order placed", "Thank you for your order"], "error": ["Payment declined"] });
    let began = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": a, "wakeOn": wake_on }), "a").await;
    assert_eq!(shown["handoff"], json!("actual-tab"), "{shown}");
    assert_eq!(shown["handoffWake"]["state"], json!("watching"), "{shown}");
    let said = shown.to_string().to_lowercase();
    assert!(!said.contains("order placed") && !said.contains("declined"), "no phrase is said back: {shown}");
    let waker = spawn_waker(&lane, &shown["handoffWake"]["wake"]);
    // Set once, when the hand-off starts: a second show neither re-arms nor extends it.
    let again =
        lane.call("show", json!({ "pageId": a, "wakeOn": { "confirm": ["Order placed"] } }), "a").await;
    assert!(again.unwrap_err().contains("already has this page"));

    // The stale confirmation, and every value a person types, picks or never sees.
    assert_eq!(lane.ext.eval(a_tab, NOT_READ).await, json!(true));
    tokio::time::sleep(WAKE_QUIET).await;
    // Another site that says the phrase, then back, then a slow reload whose app shows the stale banner late.
    let twin = lane.fixtures.twin_url("/handoff/declined");
    lane.ext.eval(a_tab, &format!("location.href = {}; true", json!(twin))).await;
    tokio::time::sleep(WAKE_QUIET).await;
    lane.ext.eval(a_tab, "history.back(); true").await;
    tokio::time::sleep(WAKE_QUIET).await;
    lane.ext.eval(a_tab, "location.reload(); true").await;
    tokio::time::sleep(WAKE_QUIET).await;
    let banner = lane.ext.eval(a_tab, "document.body.innerText").await;
    assert!(
        banner.as_str().unwrap_or_default().contains("Order placed"),
        "the stale banner is back: {banner}"
    );
    let mut waker = waker;
    assert!(waker.try_wait().unwrap().is_none(), "nothing new has shown");

    // The owner pays; the site answers with its error page.
    let paid = Instant::now();
    lane.ext.eval(a_tab, "document.getElementById('paybtn').click(); true").await;
    let answer = woke(waker, Duration::from_secs(10)).await;
    assert_eq!(answer.trim_end(), format!("handoff error on page {a}"));
    let latency = paid.elapsed();
    assert!(latency < Duration::from_secs(5), "{latency:?}");
    // The owner still has the tab: nothing attached, the agent still waits for the handback.
    let attached = lane.logged("attach", began);
    assert!(attached.is_none(), "{:?}", lane.ext.ops());
    let refused = lane.call("snapshot", json!({ "pageId": a }), "a").await.unwrap_err();
    assert!(refused.contains("detached so the site sees an ordinary tab"), "{refused}");
    let pages = lane.ok("pages", json!({}), "a").await;
    assert_eq!(pages[0]["paused"], json!(true), "still the owner's: {pages}");
    let reads = lane.ext.ops().iter().filter(|o| *o == "lookFor").count();
    eprintln!("hand-off wake: error {} ms after the pay click, {reads} reads", latency.as_millis());
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert!(lane.text("a", &a).await.contains("Payment declined"));
    lane.finish().await;
}

/// THREAT-MODEL SR-94: a phrase that appears in the page the owner was handed, with no new document,
/// wakes the agent; a watch also ends, once, when the owner hands the page back or closes the tab.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_off_wake_comes_in_the_same_page_and_ends_on_handback_or_close() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let wake_on = json!({ "confirm": ["Thank you for your order"], "error": ["Payment declined"] });

    let (_, a, a_tab) = lane.open("a", "/handoff/cart").await;
    let shown = lane.ok("show", json!({ "pageId": a, "wakeOn": wake_on }), "a").await;
    let waker = spawn_waker(&lane, &shown["handoffWake"]["wake"]);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let done = Instant::now();
    lane.ext
        .eval(a_tab, "document.getElementById('app').innerHTML = '<h2>Thank you for your order</h2>'; true")
        .await;
    assert_eq!(woke(waker, Duration::from_secs(10)).await.trim_end(), format!("handoff confirm on page {a}"));
    let latency = done.elapsed();
    assert!(latency < Duration::from_secs(5), "{latency:?}");
    eprintln!("hand-off wake: confirm {} ms after the page changed", latency.as_millis());
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;

    let shown = lane.ok("show", json!({ "pageId": a, "wakeOn": wake_on }), "a").await;
    let waker = spawn_waker(&lane, &shown["handoffWake"]["wake"]);
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert_eq!(woke(waker, Duration::from_secs(5)).await.trim_end(), format!("handoff returned on page {a}"));

    let shown = lane.ok("show", json!({ "pageId": a, "wakeOn": wake_on }), "a").await;
    let waker = spawn_waker(&lane, &shown["handoffWake"]["wake"]);
    lane.ext.close_tab_by_hand(a_tab).await;
    let ended = woke(waker, Duration::from_secs(10)).await;
    assert!(ended.starts_with("handoff closed"), "{ended}");
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_live_dashboard_groups_retries_but_keeps_another_task_visible() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let url = lane.fixtures.url("/verify/widget");
    let mut pages = Vec::new();
    for (initiative, note) in [("task-A", "Original"), ("task-A", "Retry"), ("task-B", "Independent")] {
        let opened = lane.ok("open", json!({"url":url,"initiative":initiative}), "a").await;
        assert!(!opened.to_string().contains(initiative));
        let id = opened["pageId"].as_str().unwrap().to_owned();
        let seen = lane.reported(opened, "a", &id).await;
        assert_eq!(seen["verification"]["state"], "widget");
        lane.ok("show", json!({"pageId":id,"verification":true,"handoffNote":note}), "a").await;
        pages.push(id);
    }
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    // The one that waited longest is on the card, and says how many more came from the same task. With no
    // remote view set up a check is an ordinary Chrome tab, which comes here with nothing to press.
    let grouped = "document.querySelector('#here').hidden && current?.live === true && document.querySelectorAll('.row').length===1 && document.querySelector('#more').innerText==='1 more like this'";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, grouped).await == true).await);
    let text = lane.ext.eval(tab, "document.body.innerText").await;
    for note in ["Original", "Independent"] {
        assert!(text.as_str().unwrap().contains(note));
    }
    assert!(!text.as_str().unwrap().contains("task-A"));
    lane.ok("close", json!({"pageId":pages[0]}), "a").await;
    let promoted = "document.querySelectorAll('.row').length===1 && document.querySelector('#more').hidden && ['Retry','Independent'].every(note => document.querySelector('#needs').innerText.includes(note)) && document.querySelector('#here').hidden && current?.live === true";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, promoted).await == true).await);
    for page in &pages[1..] {
        lane.ok("close", json!({"pageId":page}), "a").await;
    }
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_closing_restores_the_queued_verification_window() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let url = lane.fixtures.url("/verify/widget");
    let open = async || {
        let page = lane.ok("open", json!({"url":url,"initiative":"flight"}), "a").await;
        let id = page["pageId"].as_str().unwrap().to_owned();
        let seen = lane.reported(page, "a", &id).await;
        assert_eq!(seen["verification"]["state"], "widget");
        id
    };
    let first = open().await;
    let retry = open().await;
    let began = Instant::now();
    lane.ok("show", json!({"pageId":first,"verification":true}), "a").await;
    lane.wait_logged("markShown true", began, Duration::from_secs(5)).await;
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    let ready = "current?.live === true";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, ready).await == true).await);
    let again = Instant::now();
    lane.ok("show", json!({"pageId":retry,"verification":true}), "a").await;
    let grouped = "!document.querySelector('#more').hidden";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, grouped).await == true).await);
    assert!(lane.logged("markShown true", again).is_none());
    lane.ext.close_tab_by_hand(tab).await;
    lane.wait_logged("markShown true", again, Duration::from_secs(15)).await;
    for id in [first, retry] {
        lane.ok("close", json!({"pageId":id}), "a").await;
    }
    lane.finish().await;
}

// Opt-in timing trial. Measure the same two moving pages, interleaving 100
// agent operations on each side of each pair. No user profile or external site.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_watch_trial() {
    if std::env::var_os("PHANTAB_WATCH_TRIAL").is_none() {
        return;
    }
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let (_, a, ta) = lane.open("a", "/engine/basic").await;
    let (_, b, tb) = lane.open("b", "/engine/basic").await;
    for (tab, color) in [(ta, "red"), (tb, "blue")] {
        lane.ext.eval(tab, &format!("document.body.innerHTML='<div style=\"width:70px;height:60px;background:{color}\"></div>';document.body.firstChild.animate([{{transform:'translateX(0px)'}},{{transform:'translateX(300px)'}}],{{duration:1000,iterations:Infinity}});true")).await;
    }
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    assert!(
        lane.until(Duration::from_secs(10), async || lane
            .ext
            .eval(tab, "document.querySelectorAll('#active canvas:not([hidden])').length === 2")
            .await
            == true)
            .await
    );
    let info = lane
        .ext
        .eval(tab, "(async()=>{const key=session,{active}=await call('list');session=null;schedule();return [key,active.map(item=>item.id)]})()")
        .await;
    // Without its key the page stops watching, so only this trial's own streams count.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let key = format!("Bearer {}", info[0].as_str().unwrap());
    let ids = info[1].as_array().unwrap();
    assert_eq!(ids.len(), 2);
    let host = format!("127.0.0.1:{}", lane.svc.endpoint.port);
    let open = |id: &Value, route: &str| {
        let headers = [
            ("Host", host.as_str()),
            ("Authorization", key.as_str()),
            ("X-Phantab-Request", id.as_str().unwrap()),
        ];
        tokio::task::block_in_place(|| common::stream(lane.svc.endpoint.port, route, &headers, b""))
            .unwrap_or_else(|r| panic!("preview status {}", r.status))
    };
    for _ in 0..12 {
        lane.act("a", &a, json!({"action":"press","key":"ArrowRight"})).await.unwrap();
    }
    for enabled in [false, true, true, false, false, true] {
        let streams: Vec<_> =
            ids.iter().filter(|_| enabled).map(|id| open(id, "/view/live/preview")).collect();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut times = Vec::new();
        let start = Instant::now();
        for i in 0..100 {
            let (client, page) = if i % 2 == 0 { ("a", &a) } else { ("b", &b) };
            let at = Instant::now();
            lane.act(client, page, json!({"action":"press","key":"ArrowRight"})).await.unwrap();
            times.push(at.elapsed().as_micros());
        }
        times.sort_unstable();
        let mut count = 0;
        let mut bytes = 0;
        for (id, stream) in ids.iter().zip(&streams) {
            let frames = stream.all();
            assert!(frames.iter().all(|f| f.header["id"] == *id));
            assert!(frames.iter().any(|f| !f.jpeg.is_empty()));
            for f in frames.iter().filter(|f| f.at >= start) {
                bytes += f.jpeg.len() + f.header.to_string().len() + 8;
                count += usize::from(!f.jpeg.is_empty());
            }
        }
        eprintln!(
            "WATCH enabled={enabled} median_us={} p95_us={} duration_ms={} frames={count} bytes={bytes}",
            times[49],
            times[94],
            ms(start.elapsed())
        );
        drop(streams);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    for route in ["/view/live/preview", "/view/live/expand"] {
        let stream = open(&ids[0], route);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let pictures = stream.all();
        let frames = pictures.iter().filter(|f| f.at >= start && !f.jpeg.is_empty());
        let bytes: usize = frames.clone().map(|f| f.jpeg.len()).sum();
        eprintln!(
            "WATCH {route} duration_ms={} frames={} jpeg_bytes={bytes}",
            ms(start.elapsed()),
            frames.count()
        );
        drop(stream);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_live_tiles_stay_separate_and_only_explicit_takeover_pauses_work() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let (_, a, ta) = lane.open("a", "/engine/basic").await;
    let (_, b, tb) = lane.open("b", "/engine/basic").await;
    for (tab, color) in [(ta, "red"), (tb, "blue")] {
        lane.ext
            .eval(tab, &format!("document.body.innerHTML=''; document.body.style.background='{color}';true"))
            .await;
    }
    let start = Instant::now();
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    let see = async |expr: &str| {
        let ok = lane.until(Duration::from_secs(12), async || lane.ext.eval(tab, expr).await == true).await;
        assert!(ok, "expected {expr}, got {}", lane.ext.eval(tab, "document.body.innerText").await);
    };
    let colours = "(()=>{const c=[...document.querySelectorAll('#active canvas:not([hidden])')]; return c.length===2 && c.every((v,i)=>v.width<=384 && v.getContext('2d').getImageData(20,20,1,1).data[i*2]>200 && v.getContext('2d').getImageData(20,20,1,1).data[2-i*2]<50)})()";
    see(colours).await;
    assert_eq!(lane.input_sent(ta, start, Instant::now()), Vec::<String>::new());
    assert_eq!(lane.input_sent(tb, start, Instant::now()), Vec::<String>::new());
    // A phone put away stops the streams and keeps the pictures.
    let stopped = Instant::now();
    let away = |hidden: bool| {
        format!(
            "Object.defineProperty(document,'hidden',{{value:{hidden},configurable:true}});document.dispatchEvent(new Event('visibilitychange'))"
        )
    };
    lane.ext.eval(tab, &away(true)).await;
    assert!(
        lane.until(Duration::from_secs(5), async || lane
            .ext
            .timeline()
            .iter()
            .filter(|(t, op)| *t >= stopped && op == "liveCastStop")
            .count()
            >= 2)
            .await
    );
    assert!(!lane.ext.timeline().iter().any(|(t, op)| *t >= start && op.ends_with("Page.captureScreenshot")));
    see(colours).await;
    lane.ext.eval(tab, &away(false)).await;
    // Lost answers leave everything in place, and the page comes back by itself.
    lane.ext.eval(tab, "window.realFetch=fetch;window.fetch=()=>Promise.reject(Error('offline'));true").await;
    see("document.querySelector('#status').textContent==='Reconnecting…'").await;
    see(colours).await;
    lane.ext.eval(tab, "window.fetch=window.realFetch;true").await;
    see("document.querySelector('#status').textContent===''").await;
    see(colours).await;
    // The pointer shows for 1.5 s, which a stream that is only just back can miss on a busy computer.
    let shown = "!document.querySelector('.pointer').hidden && document.querySelectorAll('.pointer:not([hidden])').length===1";
    let mut seen = false;
    for _ in 0..6 {
        lane.act("a", &a, json!({"action":"hover_xy","x":128,"y":180})).await.unwrap();
        seen = lane.until(Duration::from_secs(2), async || lane.ext.eval(tab, shown).await == true).await;
        if seen {
            break;
        }
    }
    assert!(seen, "the agent's pointer never showed on its own tile alone");
    lane.ext.eval(tab, "document.querySelector('button.preview').click()").await;
    see("document.querySelector('.big canvas')?.width>384 && !document.querySelector('.big canvas').hidden")
        .await;
    assert!(lane.act("a", &a, json!({"action":"press","key":"ArrowRight"})).await.is_ok());
    lane.ext.eval(tab, "document.querySelector('.big .main').click()").await;
    lane.wait_logged("markShown true", start, Duration::from_secs(6)).await;
    assert!(lane.act("a", &a, json!({"action":"press","key":"ArrowRight"})).await.is_err());
    assert!(lane.act("b", &b, json!({"action":"press","key":"ArrowRight"})).await.is_ok());
    lane.ext.activate_tab(tab).await;
    // Taken here it is theirs in Chrome, and stays there until they want it in Live.
    see("!document.querySelector('.big') && !document.querySelector('#needs').hidden && !document.querySelector('#here').hidden")
        .await;
    lane.ext.eval(tab, "document.querySelector('#here').click()").await;
    see("document.querySelector('#here').hidden && current?.live === true").await;
    lane.ok("resume", json!({"pageId":a,"ownerConfirmed":true}), "a").await;
    for (client, page) in [("a", a), ("b", b)] {
        lane.ok("close", json!({"pageId":page}), client).await;
    }
    lane.finish().await;
}

/// A page an agent hands over opens on every Live in sight with nothing to press, also when two ask for it
/// at once. One the owner puts in Chrome stays there until they want it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_opens_by_itself_on_every_live_in_sight() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    // The address every device uses: the computer's own page is only ever one.
    let route = Route::start();
    let base = format!("http://{}", route.host);
    let lane = Lane::start_at(&chrome, &base, Some(ViewerPorts::pick(false)), None, None).await;
    route.to.store(lane.viewer_ports.unwrap().live, std::sync::atomic::Ordering::SeqCst);
    let mut lives = Vec::new();
    for _ in 0..2 {
        lane.ok("watch", json!({}), "operator").await;
        let tab = lane.ext.last_created_tab();
        let there = format!("location.href === '{base}/view'");
        assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, &there).await == true).await);
        lane.ext.eval(tab, "Object.defineProperty(document,'hidden',{value:false,configurable:true});document.dispatchEvent(new Event('visibilitychange'))").await;
        lives.push(tab);
    }
    assert_ne!(lives[0], lives[1]);
    let state = "JSON.stringify([document.body.innerText, waiting, current && {...current, item:0, wake:0, control:0, pumping:0}, performance.now()])";
    let both = async |expr: &str| {
        for &tab in &lives {
            let ok =
                lane.until(Duration::from_secs(20), async || lane.ext.eval(tab, expr).await == true).await;
            assert!(ok, "expected {expr}, got {}", lane.ext.eval(tab, state).await);
        }
    };
    both("!document.querySelector('#empty').hidden").await;
    for &tab in &lives {
        lane.ext
            .eval(
                tab,
                "window.ends = 0; const end = finished; finished = text => { ends++; end(text); }; true",
            )
            .await;
    }
    let (_, page, _) = lane.open("a", "/engine/basic").await;
    lane.ok("show", json!({"pageId":page}), "a").await;
    let open = "current?.live === true && document.querySelector('#here').hidden && !document.querySelector('#stage').hidden && !document.querySelector('#done').disabled";
    both(open).await;
    lane.ext.eval(lives[0], "document.querySelector('#chrome').click()").await;
    let kept = "!document.querySelector('#here').hidden && document.querySelector('#stage').hidden && document.querySelector('#hint').innerText.includes('open in Chrome')";
    both(kept).await;
    // Longer than the page waits between two questions about it.
    tokio::time::sleep(Duration::from_secs(6)).await;
    both(kept).await;
    lane.ext.eval(lives[1], "document.querySelector('#here').click()").await;
    both(open).await;
    both("ends === 0").await;

    // One kept in Chrome holds up nothing: the next request takes the top by itself.
    lane.ext.eval(lives[0], "document.querySelector('#chrome').click()").await;
    both(kept).await;
    let (_, next, next_tab) = lane.open("a", "/handoff/cart").await;
    let wake_on = json!({"confirm":["Thank you for your order"]});
    let shown =
        lane.ok("show", json!({"pageId":next,"handoffNote":"The second","wakeOn":wake_on}), "a").await;
    let waker = spawn_waker(&lane, &shown["handoffWake"]["wake"]);
    let second = format!(
        "{open} && document.querySelector('#note').innerText.includes('The second') && document.querySelectorAll('.row').length === 1"
    );
    both(&second).await;
    // While the owner uses it here its agent reads none of it, and still learns that a phrase came.
    let refused = lane.call("snapshot", json!({"pageId":next}), "a").await.unwrap_err();
    assert!(refused.contains("with the owner in Phantab Live"), "{refused}");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let done = "document.getElementById('app').innerHTML = '<h2>Thank you for your order</h2>'; true";
    lane.ext.eval(next_tab, done).await;
    let woken = woke(waker, Duration::from_secs(10)).await;
    assert_eq!(woken.trim_end(), format!("handoff confirm on page {next}"));

    // A row the owner presses opens here wherever it was, and what waits after it opens by itself.
    lane.ext.eval(lives[1], "document.querySelector('.row').click()").await;
    let first = format!("{open} && !document.querySelector('#note').innerText.includes('The second')");
    let opened =
        lane.until(Duration::from_secs(20), async || lane.ext.eval(lives[1], &first).await == true).await;
    assert!(opened, "{}", lane.ext.eval(lives[1], state).await);
    assert_eq!(lane.ext.eval(lives[0], &second).await, true, "the other one stays where it is");
    lane.ext.eval(lives[1], "document.querySelector('#done').click()").await;
    both(&second.replace("length === 1", "length === 0")).await;
    lane.ext.eval(lives[0], "document.querySelector('#done').click()").await;
    both("!current && document.querySelector('#needs').hidden").await;
    for page in [page, next] {
        lane.ok("resume", json!({"pageId":page}), "a").await;
        lane.ok("close", json!({"pageId":page}), "a").await;
    }
    lane.finish().await;
}

/// A passkey is approved in its Chrome window, so it holds up nothing in Live: a request that can be done there
/// opens at the top by itself, and the passkey has the card again once nothing else needs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_holds_up_no_other_request_in_live() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let (_, passkey, _) = lane.open("a", "/sign-in/passkey-ask").await;
    lane.act("a", &passkey, json!({"action":"click","selector":"button"})).await.unwrap();
    lane.ok("show", json!({"pageId":passkey,"verification":true}), "a").await;
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    let see = async |expr: &str| {
        let ok = lane.until(Duration::from_secs(15), async || lane.ext.eval(tab, expr).await == true).await;
        assert!(ok, "expected {expr}, got {}", lane.ext.eval(tab, "document.body.innerText").await);
    };
    let alone = "document.querySelector('#hint').innerText.includes('Approve this one on the computer') && !document.querySelector('.row')";
    see(alone).await;
    let (_, page, _) = lane.open("b", "/engine/basic").await;
    lane.ok("show", json!({"pageId":page,"handoffNote":"The second"}), "b").await;
    see("current?.live === true && document.querySelector('#note').innerText.includes('The second') && document.querySelectorAll('.row').length === 1").await;
    lane.ext.eval(tab, "document.querySelector('#done').click()").await;
    see(alone).await;
    lane.finish().await;
}

/// Real Chrome through two throwaway proxies. See docs/TESTING.md for prerequisites.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Node with Playwright, OpenSSL and PHANTAB_TEST_CHROME"]
async fn legacy_bookmark_opens_live_in_chrome() {
    use std::io::Write as _;
    let chrome = phantab_testkit::skip_unless_chrome().unwrap();
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "https", Some(ViewerPorts::pick(true)), None, None).await;
    let ports = lane.viewer_ports.unwrap();
    lane.open("a", "/engine/basic").await;
    let link = lane.ok("watch", json!({"phone":"connect"}), "operator").await["link"].clone();
    let ok = tokio::task::block_in_place(|| {
        let mut child = std::process::Command::new("node")
            .arg("tests/common/bookmark.cjs")
            .arg(lane.rt.path())
            .arg(ports.bookmark.unwrap().to_string())
            .arg(ports.live.to_string())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(link.as_str().unwrap().as_bytes()).unwrap();
        child.wait().unwrap().success()
    });
    lane.finish().await;
    assert!(ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_opens_on_any_device_by_its_address_and_binds_control_to_one() {
    phone_connects("https").await;
}

/// The tailnet encrypts the route itself, so its plain HTTP address works the same way (SR-105).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_opens_on_any_device_over_the_private_http_address() {
    phone_connects("http").await;
}

async fn phone_connects(scheme: &str) {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, scheme, Some(ViewerPorts::pick(false)), None, None).await;
    let origin = format!("{scheme}://{REMOTE_HOST}");
    let name = if scheme == "https" { "__Host-phantab-live" } else { "phantab-live" };
    let live = |action: &str, cookie: &str, id: &str| {
        lane.remote(
            "POST",
            &format!("/view/live/{action}"),
            &[("Origin", &origin), ("Cookie", cookie), ("X-Phantab-Request", id)],
            b"",
        )
    };
    // The cookie comes first: it is what tells one browser from another.
    assert_eq!(live("list", "", "").status, 403);
    assert_eq!(live("start", "", "").status, 404);
    assert!(
        lane.call("watch", json!({"phone":"connect"}), "mcp:a").await.is_err_and(|e| e.contains("locally"))
    );
    // One plain address, with no code in it, opens them all.
    let link = lane.ok("watch", json!({"phone":"connect"}), "operator").await;
    assert_eq!(link, json!({"link": format!("{origin}/view")}));
    let connect = |action: &str, had: &str| {
        let reply = live(action, had, "");
        assert_eq!(reply.status, 200);
        let cookie = reply.header("set-cookie").unwrap();
        for flag in ["HttpOnly", "SameSite=Strict", "Path=/"] {
            assert!(cookie.contains(flag));
        }
        assert_eq!(cookie.contains("Secure"), scheme == "https");
        let cookie = cookie.split(';').next().unwrap().to_owned();
        assert!(cookie.starts_with(&format!("{name}=")));
        cookie
    };
    let (phone, desktop) = (connect("connect", ""), connect("connect", ""));
    assert_ne!(phone, desktop);
    // A browser stays the one it was. What is no cookie of Live's is replaced, and a page left open since
    // the days of codes comes back by itself.
    assert_eq!(connect("connect", &phone), phone);
    assert_ne!(connect("connect", &format!("{name}=short")), format!("{name}=short"));
    connect("resume", "");
    // Nothing but the owner's own page, over the owner's own route, gets that far.
    for bad in [
        ("Origin", ""),
        ("Origin", "https://wrong.test"),
        (IDENTITY.0, ""),
        (IDENTITY.0, "someone@else.test"),
        ("Host", "wrong.test"),
    ] {
        for action in ["connect", "resume"] {
            let mut headers = vec![bad];
            if bad.0 != "Origin" {
                headers.push(("Origin", &origin));
            }
            let reply = lane.remote("POST", &format!("/view/live/{action}"), &headers, b"");
            assert_eq!((reply.status, reply.header("set-cookie")), (403, None), "{action} {bad:?}");
        }
    }
    // The same address works on the computer itself, which is told that it is the one.
    for (from, computer) in [("127.0.0.1", true), ("192.0.2.7", false)] {
        let headers = [("Origin", origin.as_str()), ("Cookie", &desktop), ("X-Forwarded-For", from)];
        let told = lane.remote("POST", "/view/live/connect", &headers, b"");
        assert_eq!((told.status, told.json()), (200, json!({"computer":computer})));
        assert_eq!(lane.remote("POST", "/view/live/list", &headers, b"").status, 200);
        assert_eq!(told.header("x-frame-options").as_deref(), Some("DENY"));
    }
    for device in [&phone, &desktop] {
        let nothing = json!({"waiting":[],"active":[],"version":env!("CARGO_PKG_VERSION")});
        assert_eq!(live("list", device, "").json(), nothing);
        for gone in ["invite", "revoke", "pair"] {
            assert_eq!(live(gone, device, "").status, 404);
        }
        for bad in
            [("Origin", ""), ("Origin", "https://wrong.test"), (IDENTITY.0, ""), ("Host", "wrong.test")]
        {
            let mut headers = vec![("Cookie", device.as_str()), bad];
            if bad.0 != "Origin" {
                headers.push(("Origin", &origin));
            }
            assert_eq!(lane.remote("POST", "/view/live/list", &headers, b"").status, 403);
        }
    }
    let (_, page, _) = lane.open("a", "/engine/basic").await;
    // With an agent at work the long question is answered at once.
    let asked = Instant::now();
    let list = live("wait", &phone, "").json();
    assert!(asked.elapsed() < Duration::from_secs(5));
    assert_eq!(live("wait", "", "").status, 403);
    assert_eq!(list["waiting"], json!([]));
    let id = list["active"][0]["id"].as_str().unwrap();
    let streams = paired_previews(&lane, &origin, id, &phone, &desktop).await;
    // A wait its agent left running ends with it.
    let never = json!({"pageId":page,"text":"never on this page","seconds":50});
    let take = {
        let mut waiting = std::pin::pin!(lane.call("wait", never, "a"));
        assert!(tokio::time::timeout(Duration::from_secs(1), &mut waiting).await.is_err());
        let take = live("take", &phone, id).json();
        let ended = tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("the wait goes on");
        assert!(ended.unwrap_err().contains("with the owner in Phantab Live"));
        take
    };
    assert!(
        lane.until(Duration::from_secs(3), async || streams.iter().all(|stream| stream.ended().is_some()))
            .await
    );
    assert_eq!(take["state"], "inline");
    // Its agent, likely in the middle of its work, reads nothing of what the owner does there.
    for read in ["snapshot", "screenshot"] {
        let refused = lane.call(read, json!({"pageId":page}), "a").await.unwrap_err();
        assert!(refused.contains("with the owner in Phantab Live"), "{refused}");
    }
    assert_eq!(live("take", &desktop, id).json()["state"], "ended");
    let request = take["request"].as_str().unwrap();
    // Another device may look at it too, by a key of its own.
    assert_eq!(live("select", &desktop, request).json()["state"], "inline");
    let auth = format!("Bearer {}", take["panel"].as_str().unwrap());
    let input = |cookie: &str| {
        lane.remote(
            "POST",
            "/viewer",
            &[("Origin", &origin), ("Cookie", cookie), ("Authorization", &auth)],
            br#"{"action":"handback"}"#,
        )
    };
    assert_eq!(input(&desktop).status, 403);
    assert_eq!(input(&phone).status, 200);
    assert_ne!(input(&phone).status, 200);
    assert_eq!(live("list", &desktop, "").json()["waiting"], json!([]));
    lane.ok("resume", json!({"pageId":page}), "a").await;
    lane.ok("snapshot", json!({"pageId":page}), "a").await;
    lane.finish().await;
}

/// Stands in for Tailscale Serve: passes each connection on to the remote listener with the owner's
/// identity added, one request to a connection.
struct Route {
    host: String,
    to: Arc<std::sync::atomic::AtomicU16>,
}

impl Route {
    fn start() -> Self {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = format!("localhost:{}", listener.local_addr().unwrap().port());
        let to = Arc::new(std::sync::atomic::AtomicU16::new(0));
        let port = Arc::clone(&to);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (Ok(mut client), port) = (client, port.load(std::sync::atomic::Ordering::SeqCst)) else {
                    continue;
                };
                std::thread::spawn(move || {
                    let mut server = TcpStream::connect(("127.0.0.1", port)).ok()?;
                    let mut head = Vec::new();
                    let mut byte = [0];
                    while !head.ends_with(b"\r\n") {
                        client.read_exact(&mut byte).ok()?;
                        head.push(byte[0]);
                    }
                    let (name, value) = IDENTITY;
                    write!(head, "{name}: {value}\r\nConnection: close\r\n").ok()?;
                    server.write_all(&head).ok()?;
                    let (mut from, mut into) = (client.try_clone().ok()?, server.try_clone().ok()?);
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut from, &mut into);
                        let _ = into.shutdown(std::net::Shutdown::Both);
                    });
                    let _ = std::io::copy(&mut server, &mut client);
                    let _ = client.shutdown(std::net::Shutdown::Both);
                    Some(())
                });
            }
        });
        Self { host, to }
    }
}

/// `phantab watch` on the computer opens the address every device uses, when it works from there. That
/// page is like any other device's: a reload keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_on_the_computer_opens_at_the_one_address_and_stays_connected() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let route = Route::start();
    let base = format!("http://{}", route.host);
    let lane = Lane::start_at(&chrome, &base, Some(ViewerPorts::pick(false)), None, None).await;
    // Nothing answers at the address yet: the page that needs none opens.
    lane.ok("watch", json!({}), "operator").await;
    let own = lane.ext.last_created_tab();
    let at = async |tab: i64, path: &str| {
        let js = "location.origin + location.pathname + ' ' + document.querySelector('#empty').hidden";
        let want = format!("{path} false");
        lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, js).await == want.as_str()).await
    };
    let local = format!("http://127.0.0.1:{}/view/live", lane.svc.endpoint.port);
    assert!(at(own, &local).await);
    // Nor is it Live's address when something else answers there.
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    route.to.store(other.local_addr().unwrap().port(), std::sync::atomic::Ordering::SeqCst);
    let asked = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let (mut socket, _) = other.accept().unwrap();
        let _ = socket.read(&mut [0; 4096]);
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi").unwrap();
    });
    lane.ok("watch", json!({}), "operator").await;
    asked.join().unwrap();
    let own = lane.ext.last_created_tab();
    assert!(at(own, &local).await);
    route.to.store(lane.viewer_ports.unwrap().live, std::sync::atomic::Ordering::SeqCst);
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    assert_ne!(tab, own);
    let live = format!("{base}/view");
    assert!(at(tab, &live).await, "{}", lane.ext.eval(tab, "location.href").await);
    // The answer comes long after the reload, which therefore ends this question unanswered.
    let reload = "document.querySelector('#empty').hidden = true; location.reload(); \
                  new Promise(done => setTimeout(done, 10000, 'not reloaded'))";
    assert_eq!(lane.ext.eval(tab, reload).await, Value::Null);
    assert!(at(tab, &live).await, "still connected after a reload");
    // An agent that starts now shows up by itself on the page that was waiting.
    let (_, page, _) = lane.open("a", "/engine/basic").await;
    let tiles = "document.querySelector('#active').children.length";
    assert!(lane.until(Duration::from_secs(5), async || lane.ext.eval(tab, tiles).await == 1).await);
    lane.ok("close", json!({"pageId":page}), "a").await;
    // An agent's page sent there by a site ends on arrival, in the owner's Chrome and in one of its own:
    // the address alone would make either the owner. So does one sent to this computer's own address.
    for address in [live, local.replace("/view/live", "/view")] {
        let to = address.replace(':', "%3A").replace('/', "%2F");
        let sent = lane.fixtures.url(&format!("/redirect?to={to}"));
        for mode in ["shared-hidden", "visible", "isolated-headless"] {
            match lane.call("open", json!({"url":sent,"mode":mode}), "a").await {
                Err(e) => assert!(e.contains("an agent cannot use"), "{address} {mode}: {e}"),
                // A visible open does not wait for the site: one answered before the site sent it on ends
                // when it arrives.
                Ok(open) => {
                    assert_eq!(mode, "visible", "{address}: {open}");
                    assert!(!open["url"].as_str().unwrap().starts_with(&address), "{open}");
                    let page = open["pageId"].clone();
                    let gone = async || lane.call("snapshot", json!({"pageId":page}), "a").await.is_err();
                    assert!(lane.until(Duration::from_secs(5), gone).await, "{address} {mode}: sent on");
                }
            }
            let start = json!({"url":lane.fixtures.url("/engine/basic"),"mode":mode});
            let page = lane.ok("open", start, "a").await["pageId"].as_str().unwrap().to_owned();
            lane.act("a", &page, json!({"action":"navigate","url":sent})).await.unwrap_err();
            let gone = async || lane.call("snapshot", json!({"pageId":page}), "a").await.is_err();
            assert!(
                lane.until(Duration::from_secs(5), gone).await,
                "{address} {mode}: no longer the agent's"
            );
        }
    }
    lane.finish().await;
}

/// A page changes once and then holds still, and Chrome sends no picture of the change: the preview asks
/// again and shows it. On a GitHub Mac Chrome did that in 1 of 352 runs of the live tiles test
/// (2026-12-23), and the preview showed the old page until the next change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_preview_asks_again_for_a_picture_that_never_came() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let (_, a, ta) = lane.open("a", "/engine/basic").await;
    let paint = async |color: &str| {
        lane.ext
            .eval(ta, &format!("document.body.innerHTML=''; document.body.style.background='{color}';true"))
            .await;
    };
    paint("red").await;
    lane.ok("watch", json!({}), "operator").await;
    let tab = lane.ext.last_created_tab();
    // The preview's top corner, which channel of it is full.
    let shows = async |view: &str, channel: u8, what: &str| {
        let expr = format!(
            "(()=>{{const v=document.querySelector('{view} canvas:not([hidden])');if(!v)return false;\
             const p=v.getContext('2d').getImageData(20,20,1,1).data;return p[{channel}]>200&&p[{}]<50}})()",
            2 - channel
        );
        if lane.until(Duration::from_secs(8), async || lane.ext.eval(tab, &expr).await == true).await {
            return;
        }
        // On a GitHub Mac the first picture stayed the grey one from before (2026-12-24, about once in 200
        // runs). The canvas and the pictures' hashes told that Chrome kept sending it.
        let dashboard = lane.ext.eval(tab, "document.visibilityState+': '+document.body.innerText").await;
        let canvas = format!(
            "(()=>{{const v=document.querySelector('{view} canvas');if(!v)return 'none';\
             const size=v.width+'x'+v.height+(v.hidden?' hidden':'');\
             return v.width?size+' '+v.getContext('2d').getImageData(20,20,1,1).data.join():size}})()"
        );
        let canvas = lane.ext.eval(tab, &canvas).await;
        let page = lane.ext.eval(ta, "document.visibilityState+' '+document.body.style.background").await;
        panic!("{what}; canvas {canvas}, dashboard {dashboard}, page {page}, {:?}", lane.ext.timeline());
    };
    shows("#active", 0, "the tile shows the red page").await;
    lane.ext.lose_cast(ta);
    paint("blue").await;
    shows("#active", 2, "the tile shows the page after its last change").await;
    lane.ext.stick_cast(ta);
    paint("red").await;
    shows("#active", 0, "the tile shows the page that Chrome kept sending an old picture of").await;
    assert!(!lane.ext.cast_stuck(ta));
    paint("blue").await;
    shows("#active", 2, "the tile follows the page again").await;
    lane.ext.eval(tab, "document.querySelector('button.preview').click()").await;
    // It opens with the tile's blue picture. A new color can only come over its own stream.
    paint("red").await;
    shows(".big", 0, "the enlarged view shows the red page").await;
    lane.ext.lose_cast(ta);
    paint("blue").await;
    shows(".big", 2, "the enlarged view shows the page after its last change").await;
    // Asking for a frame is no user gesture: a page that is only watched stays barred from pop-ups.
    let asked = lane.ext.timeline().iter().filter(|(_, op)| op == "liveCast").count();
    assert!(asked >= 4, "the cast was asked for {asked} times");
    assert_eq!(lane.ext.eval(ta, "navigator.userActivation.isActive").await, json!(false));
    lane.ok("close", json!({"pageId":a}), "a").await;
    lane.finish().await;
}

async fn paired_previews(
    lane: &Lane,
    origin: &str,
    id: &str,
    phone: &str,
    desktop: &str,
) -> [common::Pictures; 2] {
    let port = lane.viewer_ports.unwrap().live;
    let preview = |device: &str| {
        let headers = [
            ("Host", REMOTE_HOST),
            IDENTITY,
            ("Origin", origin),
            ("Cookie", device),
            ("X-Phantab-Request", id),
        ];
        tokio::task::block_in_place(|| common::stream(port, "/view/live/preview", &headers, b""))
            .unwrap_or_else(|r| panic!("preview status {}", r.status))
    };
    let streams = [preview(phone), preview(desktop)];
    assert!(
        lane.until(Duration::from_secs(8), async || streams
            .iter()
            .all(|stream| stream.ended().is_none() && stream.all().iter().any(|p| !p.jpeg.is_empty())))
            .await
    );
    streams
}
