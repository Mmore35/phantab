//! Lane 3: the whole path, `phantab serve` → bridge → engine → relay pages, against a fake extension that
//! does every bridge op on a real headless Chrome (`common/cdp_extension.rs`). The real-browser engine
//! cases that need no OS window: ownership and site locks, waits, actions, snapshots of
//! shadow roots and frames, screenshots, show and resume, the isolated live view, tab end, release and a
//! dropped bridge; plus the same service driven through `phantab mcp` and the command line.
//!
//! Skips without `PHANTAB_TEST_CHROME`. Window strategy `None` (`PHANTAB_TEST_WINDOWS=none`): the windows
//! are headless. The tests take turns, so at most one test Chrome (and one isolated one) runs at a time.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "a lane test reads as one story of pages a, b, c"
)]

#[path = "common/cdp_extension.rs"]
mod cdp_extension;
mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cdp_extension::{CdpExtension, TestChrome};
use common::{Runtime, Service, upgrade};
use phantab_testkit::FixtureServer;
use serde_json::{Value, json};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One service on a temp runtime, with the CDP-backed extension connected to it.
struct Lane {
    ext: CdpExtension,
    browser: Arc<TestChrome>,
    svc: Service,
    rt: Runtime,
    fixtures: FixtureServer,
}

impl Lane {
    /// `full`, so the handback rules below still hold (docs/GUARDRAILS.md).
    async fn start(chrome: &PathBuf) -> Self {
        Self::start_with(chrome, "full").await
    }

    /// `full`, with one writer per site (`siteLock: exclusive`, docs/GUARDRAILS.md).
    async fn start_exclusive(chrome: &PathBuf) -> Self {
        Self::start_config(chrome, "full", &json!({ "siteLock": "exclusive" })).await
    }

    async fn start_with(chrome: &PathBuf, guardrails: &str) -> Self {
        Self::start_config(chrome, guardrails, &json!({})).await
    }

    /// With the developer tools on (`"devTools": true`, THREAT-MODEL SR-90).
    async fn start_dev_tools(chrome: &PathBuf, guardrails: &str) -> Self {
        Self::start_config(chrome, guardrails, &json!({ "devTools": true })).await
    }

    /// `more`: the config's other settings, such as `siteLock` or `devTools`.
    async fn start_config(chrome: &PathBuf, guardrails: &str, more: &Value) -> Self {
        Self::start_all(chrome, guardrails, more, false, &[], &[]).await
    }

    /// `full`, on a Chrome whose screen has 1.5 device pixels to a CSS pixel and whose windows are
    /// about 1280 x 900 CSS pixels. An agent's own page is emulated at scale 1 (`recover::prepare`), so
    /// only a tab of the owner's, attached, is pictured at the screen's scale.
    async fn start_scaled(chrome: &PathBuf) -> Self {
        let switches = ["--force-device-scale-factor=1.5", "--window-size=1280,1000"];
        Self::start_all(chrome, "full", &json!({}), false, &[], &switches).await
    }

    /// With the developer tools on, and the service started with `env` set (test seams such as
    /// `PHANTAB_TEST_TRACE_RELOAD_MS`).
    async fn start_dev_tools_env(chrome: &PathBuf, env: &[(&str, &str)]) -> Self {
        Self::start_all(chrome, "parity", &json!({ "devTools": true }), false, env, &[]).await
    }

    /// With sign-in: the service's one provider is the fixture provider (never a real vault) over
    /// `vault.json` in the runtime, the fixture login saved for the fixture site, and it may fill on the
    /// loopback fixture server. A sign-up saves its new login in the same file;
    /// [`Lane::provider_asked`] counts what was asked.
    async fn start_signing(chrome: &PathBuf, guardrails: &str, more: &Value) -> Self {
        Self::start_all(chrome, guardrails, more, true, &[], &[]).await
    }

    async fn start_all(
        chrome: &PathBuf,
        guardrails: &str,
        more: &Value,
        signing: bool,
        env: &[(&str, &str)],
        chrome_args: &[&str],
    ) -> Self {
        let fixtures = FixtureServer::start().unwrap();
        let rt = Runtime::new();
        rt.install_extension_in_profile();
        let mut config = json!({
            "profileDirectory": "test", "userDataDir": rt.user_data_dir(), "chromeExecutable": chrome,
            "guardrails": guardrails,
        });
        for (k, v) in more.as_object().into_iter().flatten() {
            config[k] = v.clone();
        }
        if signing {
            use phantab_testkit::sign_in::{CODE, PASSWORD, USERNAME};
            use sha2::{Digest as _, Sha256};
            let provider = env!("CARGO_BIN_EXE_phantab-fixture-provider");
            let vault = rt.path().join("vault.json");
            let saved = json!({ "log": rt.path().join("provider-log.jsonl"),
                                "logins": [{ "id": "fixture-1", "origin": fixtures.origin(), "username": USERNAME,
                                             "password": PASSWORD, "totp": CODE }] });
            std::fs::write(&vault, saved.to_string()).unwrap();
            let pin = phantab::util::hex(&Sha256::digest(std::fs::read(provider).unwrap()));
            config["signInProviders"] = json!([{ "name": "default", "command": [provider, vault],
                                                 "caps": ["lookup", "totp", "create"], "pin": { provider: pin } }]);
        }
        rt.write_config(&config);
        let svc = tokio::task::block_in_place(|| {
            let mut serve = rt.command(&["serve"]);
            if signing {
                serve.env("PHANTAB_TEST_ALLOW_LOOPBACK", "1");
            }
            serve.envs(env.iter().copied());
            let child = serve
                .env("PHANTAB_TEST_WINDOWS", "none")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            rt.adopt(child)
        });
        let browser = cdp_extension::launch_chrome_with(chrome, chrome_args).await;
        let auth = format!("Bearer {}", svc.endpoint.token);
        let port = svc.endpoint.port;
        let stream = tokio::task::block_in_place(|| upgrade(port, &[("Authorization", &auth)], "/bridge").1)
            .expect("the bridge upgrade");
        let ext =
            tokio::task::block_in_place(|| CdpExtension::connect(stream, "lane3", Arc::clone(&browser)));
        let lane = Self { ext, browser, svc, rt, fixtures };
        assert!(
            lane.until(Duration::from_secs(10), async || lane.status().await["connected"] == json!(true))
                .await
        );
        let status = lane.call("connect", json!({}), "test").await.unwrap();
        assert_eq!(status["profileVerified"], json!(true), "{status}");
        lane
    }

    async fn call(&self, method: &str, args: Value, client: &str) -> Result<Value, String> {
        let (port, token) = (self.svc.endpoint.port, self.svc.endpoint.token.clone());
        let (method, client) = (method.to_owned(), client.to_owned());
        let v = tokio::task::spawn_blocking(move || common::rpc(port, &token, &method, &args, &client))
            .await
            .unwrap();
        match v.get("error") {
            Some(e) => Err(e.as_str().unwrap_or_default().to_owned()),
            None => Ok(v["result"].clone()),
        }
    }

    async fn ok(&self, method: &str, args: Value, client: &str) -> Value {
        match self.call(method, args.clone(), client).await {
            Ok(v) => v,
            Err(e) => {
                // A bridge timeout alone cannot tell us whether Chrome saw the request.
                // Keep just the last operations and their ages, without command parameters.
                let mut recent: Vec<_> = self
                    .ext
                    .timeline()
                    .into_iter()
                    .rev()
                    .take(12)
                    .map(|(at, op)| (at.elapsed(), op))
                    .collect();
                recent.reverse();
                panic!("{method} {args} for {client}: {e}; recent bridge operations (age, name): {recent:?}");
            }
        }
    }

    async fn err(&self, method: &str, args: Value, client: &str) -> String {
        match self.call(method, args.clone(), client).await {
            Ok(v) => panic!("{method} {args} for {client} succeeded: {v}"),
            Err(e) => e,
        }
    }

    /// How many requests the fixture provider was sent ([`Lane::start_signing`]).
    fn provider_asked(&self) -> usize {
        std::fs::read_to_string(self.rt.path().join("provider-log.jsonl"))
            .map_or(0, |log| log.lines().filter(|l| !l.trim().is_empty()).count())
    }

    async fn status(&self) -> Value {
        self.call("status", json!({}), "test").await.unwrap_or(Value::Null)
    }

    async fn open(&self, client: &str, path: &str) -> String {
        let r = self.ok("open", json!({ "url": self.fixtures.url(path) }), client).await;
        r["pageId"].as_str().unwrap().to_owned()
    }

    async fn act(&self, client: &str, page: &str, mut args: Value) -> Result<Value, String> {
        args["pageId"] = json!(page);
        self.call("act", args, client).await
    }

    async fn snap(&self, client: &str, page: &str) -> Value {
        self.ok("snapshot", json!({ "pageId": page }), client).await
    }

    async fn viewer(&self, token: &str, action: &str, args: Value) -> Result<Value, String> {
        let port = self.svc.endpoint.port;
        let auth = format!("Bearer {token}");
        let body = json!({ "action": action, "args": args }).to_string();
        let v = tokio::task::spawn_blocking(move || {
            common::request(port, "POST", "/viewer", &[("Authorization", &auth)], body.as_bytes())
                .unwrap()
                .json()
        })
        .await
        .unwrap();
        match v.get("error") {
            Some(e) => Err(e.as_str().unwrap_or_default().to_owned()),
            None => Ok(v["result"].clone()),
        }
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

    async fn finish(self) {
        let Self { ext, browser, svc, rt, fixtures } = self;
        drop(ext);
        tokio::task::block_in_place(|| drop(svc));
        let _ = browser.close().await;
        drop(rt);
        drop(fixtures);
    }
}

fn element<'a>(snap: &'a Value, id: &str) -> Option<&'a Value> {
    snap["elements"].as_array()?.iter().find(|e| e["id"] == json!(id))
}

fn text(snap: &Value) -> &str {
    snap["text"].as_str().unwrap_or_default()
}

fn ms(since: Instant) -> u128 {
    since.elapsed().as_millis()
}

/// A stand-in for Chrome that speaks CDP on the debugging pipe (fds 3 and 4, a NUL after each message).
/// The first one started answers its first window and nothing from its second on, still reading, as a
/// real one did (docs/TESTING.md § Traps). Those started after it answer everything.
#[cfg(unix)]
const HANGS_AT_ITS_SECOND_WINDOW: &str = r#"#!/bin/bash
mkdir "$(dirname "$0")/started" 2>/dev/null && first=1
windows=0
while IFS= read -r -d '' message <&3; do
  id=${message#*\"id\":}
  id=${id%%[!0-9]*}
  result='{}'
  case $message in
    *'"Target.createTarget"'*)
      windows=$((windows + 1))
      result="{\"targetId\":\"window-$windows\"}" ;;
    *'"Browser.getWindowForTarget"'*) result="{\"windowId\":$windows}" ;;
    *'"Target.attachToTarget"'*) result='{"sessionId":"session"}' ;;
    *'"Target.getTargets"'*) result='{"targetInfos":[]}' ;;
  esac
  [ -n "$first" ] && [ "$windows" -ge 2 ] && continue
  printf '{"id":%s,"result":%s}\0' "$id" "$result" >&4
done
"#;

/// The kit, not phantab: a test Chrome that answered its own first window and then hung took the test's
/// first `createWindow` with it ("did not answer createWindow in 15 s"). No real Chrome here.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_test_chrome_that_hangs_at_the_tests_first_window_is_replaced() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = phantab_testkit::TempDir::new("stand-in-chrome").unwrap();
    let chrome = dir.write("chrome", HANGS_AT_ITS_SECOND_WINDOW).unwrap();
    std::fs::set_permissions(&chrome, std::fs::Permissions::from_mode(0o755)).unwrap();
    let browser = cdp_extension::launch_chrome(&chrome).await;

    // This test is the service's end of the bridge.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut service, _) = listener.accept().unwrap();
    let welcome = json!({ "welcome": true, "events": phantab_cdp::EVENTS });
    service.write_all(&common::frame(&welcome)).unwrap();
    let ext = tokio::task::block_in_place(|| CdpExtension::connect(stream, "stand-in", Arc::clone(&browser)));
    assert!(common::read_frame(&mut service).is_some_and(|m| m["hello"].is_object()), "the hello");

    // As long as the service waits for an op (`DEFAULT_OP_TIMEOUT`).
    service.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut ask = |op: &str, args: Value| {
        tokio::task::block_in_place(|| {
            service.write_all(&common::frame(&json!({ "id": 1, "op": op, "args": args }))).unwrap();
            common::read_frame(&mut service)
                .unwrap_or_else(|| panic!("the bridge did not answer {op} in 15 s"))
        })
    };
    let window = ask("createWindow", json!({ "url": "about:blank" }));
    let tab = &window["result"]["tabId"];
    assert!(tab.is_i64(), "{window}");
    // The new window is the replacement's, and so is what follows.
    let attached = ask("attach", json!({ "tabId": tab }));
    assert_eq!(attached["result"], json!({}), "{attached}");
    drop(ext);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_pages_through_the_service_ownership_site_locks_waits_actions_and_tab_end() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    // One writer per site, so the site lock below is the one a write takes (the default shares the site:
    // `agents_share_a_site_by_default_*`).
    let lane = Lane::start_exclusive(&chrome).await;

    let t = Instant::now();
    let a = lane.open("a", "/engine/basic").await;
    let open_ms = ms(t);
    let b = lane.open("b", "/engine/basic").await;
    let t = Instant::now();
    let snap = lane.snap("a", &a).await;
    let snapshot_ms = ms(t);
    assert_eq!(snap["title"], json!("Browser fixture"));
    assert_eq!(snap["mode"], json!("shared-hidden"), "{snap}");
    assert_eq!(snap["ownsTab"], json!(true));
    assert!(element(&snap, "name").is_some() && element(&snap, "go").is_some(), "{snap}");

    // Ownership and the site lock a write takes.
    let t = Instant::now();
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "unsaved draft" }))
        .await
        .unwrap();
    let act_ms = ms(t);
    assert!(lane.err("snapshot", json!({ "pageId": a }), "b").await.contains("belongs"));
    let held = lane.act("b", &b, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(held.contains("holds this site"), "{held}");
    lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(text(&lane.snap("a", &a).await).contains("unsaved draft"));
    // The other page shares the profile, not the page.
    assert!(!text(&lane.snap("b", &b).await).contains("unsaved draft"));
    let pages = lane.ok("pages", json!({}), "a").await;
    assert_eq!(pages.as_array().unwrap().len(), 1, "{pages}");

    // Show with no OS window work (strategy None), then the handback rules.
    let t = Instant::now();
    let shown = lane.ok("show", json!({ "pageId": a }), "a").await;
    let show_ms = ms(t);
    assert_eq!(shown["handoff"], json!("actual-tab"), "{shown}");
    let handed = lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(handed.contains("handed"), "{handed}");
    assert!(lane.err("resume", json!({ "pageId": a }), "a").await.contains("Wait for owner handback"));
    assert!(lane.err("close", json!({ "pageId": a }), "a").await.contains("handed"));
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert!(text(&lane.snap("a", &a).await).contains("unsaved draft"));
    let shot = lane.ok("screenshot", json!({ "pageId": a }), "a").await;
    assert!(shot["data"].as_str().unwrap().starts_with("/9j/"), "a JPEG");

    // Closing frees the site for the other agent.
    let t = Instant::now();
    lane.ok("close", json!({ "pageId": a }), "a").await;
    assert!(t.elapsed() < Duration::from_secs(5), "close returns promptly");
    lane.act("b", &b, json!({ "action": "fill", "selector": "#name", "text": "agent b" })).await.unwrap();
    lane.act("b", &b, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(text(&lane.snap("b", &b).await).contains("agent b"));
    lane.ok("close", json!({ "pageId": b }), "b").await;

    // Controls: fill, select, press, scroll, navigate.
    let c = lane.open("c", "/forms/controls").await;
    lane.act("c", &c, json!({ "action": "fill", "selector": "#text", "text": "typed words" })).await.unwrap();
    lane.act("c", &c, json!({ "action": "select", "selector": "#choice", "text": "two" })).await.unwrap();
    // A select also takes the label a person sees, and one that matches no option fails, naming them; a
    // snapshot shows the option a select shows and which boxes are ticked.
    lane.act("c", &c, json!({ "action": "select", "selector": "#choice", "text": "One" })).await.unwrap();
    let wrong =
        lane.act("c", &c, json!({ "action": "select", "selector": "#choice", "text": "Three" })).await;
    let wrong = wrong.unwrap_err();
    assert!(
        wrong.starts_with("#choice: no option has the value or label \"Three\"")
            && wrong.contains("\"Two\" (value \"two\")"),
        "{wrong}"
    );
    lane.act("c", &c, json!({ "action": "click", "selector": "#agree" })).await.unwrap();
    let snap = lane.snap("c", &c).await;
    let control =
        |id: &str| snap["elements"].as_array().unwrap().iter().find(|e| e["id"] == json!(id)).cloned();
    assert_eq!(control("choice").unwrap()["selected"], json!("One"), "{snap}");
    assert_eq!(control("agree").unwrap()["checked"], json!(true), "{snap}");
    assert!(control("radio-a").unwrap().get("checked").is_none(), "{snap}");
    assert!(control("filled").unwrap().get("selected").is_none() && !snap.to_string().contains("never-read"));
    lane.act("c", &c, json!({ "action": "click", "selector": "#text" })).await.unwrap();
    lane.act("c", &c, json!({ "action": "press", "key": "Enter" })).await.unwrap();
    assert!(text(&lane.snap("c", &c).await).contains("submitted typed words"));
    lane.act("c", &c, json!({ "action": "scroll", "deltaY": 400 })).await.unwrap();
    let missing = lane.act("c", &c, json!({ "action": "click", "selector": "#disabled" })).await.unwrap_err();
    assert!(missing.starts_with("#disabled: disabled after"), "{missing}");
    // A selector the loaded page has no element for fails once the page has stopped changing, not after
    // the full 10 s.
    let t = Instant::now();
    let absent = lane.act("c", &c, json!({ "action": "click", "selector": "#nowhere" })).await.unwrap_err();
    assert!(
        absent.starts_with("#nowhere: not found after ") && absent.contains("stopped changing"),
        "{absent}"
    );
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    let bad = lane.act("c", &c, json!({ "action": "click", "selector": "a >> nth=0" })).await.unwrap_err();
    // The CSS hint (mcp.rs `with_selector_hint`) matches this form: the selector quoted as written.
    assert!(bad.contains("'a >> nth=0' is not a valid selector"), "{bad}");
    let twin = lane.fixtures.twin_url("/engine/basic");
    let moved = lane.act("c", &c, json!({ "action": "navigate", "url": twin })).await.unwrap();
    assert_eq!(moved["url"], json!(twin), "{moved}");
    assert_eq!(lane.snap("c", &c).await["title"], json!("Browser fixture"));

    // Waits: selector and text across a navigation, seconds, and none of them.
    let w = lane.open("c", "/engine/moves").await;
    lane.ok("wait", json!({ "pageId": w, "selector": "#ok", "text": "Visible words" }), "c").await;
    let t = Instant::now();
    lane.ok("wait", json!({ "pageId": w, "seconds": 0.3 }), "c").await;
    assert!(t.elapsed() >= Duration::from_millis(290));
    assert!(
        lane.err("wait", json!({ "pageId": w }), "c").await.contains("selector, visible text or seconds")
    );
    // A selector wait keeps the seconds it was given, not a fixed 15 s.
    let t = Instant::now();
    let cut = lane.err("wait", json!({ "pageId": w, "selector": "#never", "seconds": 1 }), "c").await;
    assert!(cut.contains("after 1 s"), "{cut}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A page closed during a wait says so promptly.
    let waiting = {
        let (port, token) = (lane.svc.endpoint.port, lane.svc.endpoint.token.clone());
        let w = w.clone();
        tokio::task::spawn_blocking(move || {
            common::rpc(port, &token, "wait", &json!({ "pageId": w, "selector": "#never" }), "c")
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t = Instant::now();
    lane.ok("close", json!({ "pageId": w }), "c").await;
    let ended = waiting.await.unwrap();
    assert!(ended["error"].as_str().unwrap_or_default().contains("closed"), "{ended}");
    assert!(t.elapsed() < Duration::from_secs(5));

    // The owner closing an agent tab by hand ends its record.
    let tab = lane.ext.last_window_tab();
    let gone = lane.open("d", "/engine/basic").await;
    let gone_tab = lane.ext.last_window_tab();
    assert_ne!(tab, gone_tab);
    lane.ext.close_tab_by_hand(gone_tab).await;
    assert!(
        lane.until(Duration::from_secs(5), async || lane.ok("pages", json!({}), "d").await == json!([]))
            .await,
        "the record of a closed tab ends ({gone})"
    );

    // An owner tab: listed, attached, and left open by close.
    let owner_url = lane.fixtures.url("/engine/login");
    let owner_tab = lane.ext.open_owner_tab(&owner_url).await;
    let tabs = lane.ok("tabs", json!({}), "e").await;
    let listed = tabs.as_array().unwrap().iter().find(|t| t["url"] == json!(owner_url)).cloned();
    assert_eq!(listed.as_ref().map(|t| t["tabId"].clone()), Some(json!(owner_tab.to_string())), "{tabs}");
    let attached = lane.ok("attach", json!({ "tabId": owner_tab.to_string() }), "e").await;
    assert_eq!(attached["ownsTab"], json!(false), "{attached}");
    assert_eq!(lane.snap("e", attached["pageId"].as_str().unwrap()).await["title"], json!("Login fixture"));
    lane.ok("close", json!({ "pageId": attached["pageId"] }), "e").await;
    assert!(lane.ext.tab_open(owner_tab).await, "an owner tab stays open");

    // Release ends a client's pages; its tab closes.
    let b_tab = lane.ext.last_window_tab();
    let r = lane.open("r", "/engine/handoff").await;
    let r_tab = lane.ext.last_window_tab();
    assert_ne!(b_tab, r_tab);
    lane.ok("release", json!({}), "r").await;
    assert!(lane.until(Duration::from_secs(5), async || !lane.ext.tab_open(r_tab).await).await, "{r}");

    // A dropped bridge ends every relay page.
    let kept = lane.open("h", "/engine/basic").await;
    let mut lane = lane;
    lane.ext.hang_up();
    assert!(
        lane.until(Duration::from_secs(10), async || lane.status().await["connected"] == json!(false)).await
    );
    // `connected` goes false as the bridge sees the link go; the engine ends the link's pages a moment
    // later, on its own event task, and a call in between still finds the page ("Target closed").
    let mut after = String::new();
    let ended = lane
        .until(Duration::from_secs(5), async || {
            after = lane.err("snapshot", json!({ "pageId": kept }), "h").await;
            after.contains("Unknown page")
        })
        .await;
    assert!(ended, "{after}");
    let status = lane.status().await;
    assert!(status["lastDisconnect"]["reason"].is_string(), "{status}");
    let _ = tab;

    eprintln!(
        "lane3 timings: open {open_ms} ms, snapshot {snapshot_ms} ms, act {act_ms} ms, show {show_ms} ms"
    );
    lane.finish().await;
}

/// The fill a second agent makes on a site where the first agent has a page (the plan's run E).
fn fill_b() -> Value {
    json!({ "action": "fill", "selector": "#name", "text": "agent b" })
}

/// `siteLock` absent (`shared`): a second agent's fill on the same site works while the first agent's page
/// is open and while it is handed to the owner. The handed-over page still refuses its own agent's write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_share_a_site_by_default_and_a_handed_over_page_refuses_only_itself() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let a = lane.open("a", "/engine/basic").await;
    let b = lane.open("b", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "agent a" })).await.unwrap();
    lane.act("b", &b, fill_b()).await.unwrap();
    lane.act("b", &b, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(text(&lane.snap("b", &b).await).contains("agent b"));

    lane.ok("show", json!({ "pageId": a }), "a").await;
    let own = lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(own.contains("handed to the owner"), "{own}");
    lane.act("b", &b, json!({ "action": "fill", "selector": "#name", "text": "while a is shown" }))
        .await
        .unwrap();
    lane.act("b", &b, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    assert!(text(&lane.snap("b", &b).await).contains("while a is shown"));
    // The shown page is not read while the owner has it (THREAT-MODEL SR-69: it is detached); back with
    // its agent, its draft is still its own.
    let read = lane.err("snapshot", json!({ "pageId": a }), "a").await;
    assert!(read.contains("detached so the site sees an ordinary tab"), "{read}");
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    assert!(!text(&lane.snap("a", &a).await).contains("agent b"));
    lane.finish().await;
}

/// `siteLock: exclusive`: the same fill is refused while the first agent's page is open and while it is
/// handed over, as before the setting; the handed-over page refuses its own agent too. Then the step-1
/// measurement: a shown page the owner submits stays a paused record that holds the site and that
/// `browser_pages` lists, until the owner closes its tab, which ends the record and frees the site.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_site_lock_exclusive_one_writer_holds_the_site_until_the_owner_closes_the_tab() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_exclusive(&chrome).await;

    let a = lane.open("a", "/engine/basic").await;
    let a_tab = lane.ext.last_window_tab();
    let b = lane.open("b", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "agent a" })).await.unwrap();
    let held = lane.act("b", &b, fill_b()).await.unwrap_err();
    assert!(held.contains("holds this site"), "{held}");

    lane.ok("show", json!({ "pageId": a }), "a").await;
    let own = lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap_err();
    assert!(own.contains("handed to the owner"), "{own}");
    let held = lane.act("b", &b, fill_b()).await.unwrap_err();
    assert!(held.contains("holds this site"), "{held}");

    // The owner submits the shown page: the record stays, paused, and still holds the site.
    lane.ext.eval(a_tab, "document.querySelector('#go').click()").await;
    assert_eq!(lane.ext.eval(a_tab, "document.querySelector('#result').textContent").await, json!("agent a"));
    let pages = lane.ok("pages", json!({}), "a").await;
    let listed = pages.as_array().unwrap();
    assert_eq!(listed.len(), 1, "{pages}");
    assert_eq!((listed[0]["pageId"].as_str(), &listed[0]["paused"]), (Some(a.as_str()), &json!(true)));
    assert!(lane.act("b", &b, fill_b()).await.unwrap_err().contains("holds this site"));
    eprintln!("measurement: after the owner's submit, browser_pages lists {pages}");

    // The owner closes the tab: the record ends, and with it the hold.
    lane.ext.close_tab_by_hand(a_tab).await;
    assert!(
        lane.until(Duration::from_secs(5), async || lane.ok("pages", json!({}), "a").await == json!([]))
            .await
    );
    assert!(lane.err("snapshot", json!({ "pageId": a }), "a").await.contains("Unknown page"));
    lane.act("b", &b, fill_b()).await.unwrap();
    eprintln!("measurement: after the owner closes the tab, browser_pages lists []");
    lane.finish().await;
}

/// `browser_show` with `release: true`: the page is the owner's ordinary tab from then on. `browser_pages`
/// no longer lists it, the tab stays open with what the agent left in it, its debugger is detached, and no
/// hold on the site remains, not even under `siteLock: exclusive`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_with_release_gives_the_tab_to_the_owner_for_good() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_exclusive(&chrome).await;

    let a = lane.open("a", "/engine/basic").await;
    let a_tab = lane.ext.last_window_tab();
    let b = lane.open("b", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "for the owner" }))
        .await
        .unwrap();
    let released = lane.ok("show", json!({ "pageId": a, "release": true }), "a").await;
    assert_eq!(released["handoff"], json!("released"), "{released}");
    assert_eq!(released["pageId"], json!(a), "{released}");
    assert_eq!(lane.ok("pages", json!({}), "a").await, json!([]));
    assert!(lane.err("snapshot", json!({ "pageId": a }), "a").await.contains("Unknown page"));
    assert!(lane.err("resume", json!({ "pageId": a }), "a").await.contains("Unknown page"));
    assert!(lane.ext.tab_open(a_tab).await, "the tab stays open");
    assert_eq!(
        lane.ext.eval(a_tab, "document.querySelector('#name').value").await,
        json!("for the owner"),
        "what the agent left in it stays"
    );
    assert!(lane.ext.ops().iter().any(|o| o == "detach"), "{:?}", lane.ext.ops());
    lane.act("b", &b, fill_b()).await.unwrap();
    lane.ok("close", json!({ "pageId": b }), "b").await;
    // A page already handed over can be released as well.
    let c = lane.open("c", "/engine/basic").await;
    let c_tab = lane.ext.last_window_tab();
    lane.ok("show", json!({ "pageId": c }), "c").await;
    lane.ok("show", json!({ "pageId": c, "release": true }), "c").await;
    assert_eq!(lane.ok("pages", json!({}), "c").await, json!([]));
    assert!(lane.ext.tab_open(c_tab).await);
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshots_read_shadow_roots_and_website_frames_and_click_xy_reaches_them() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let a = lane.open("a", "/snapshot/deep").await;
    let mut snap = Value::Null;
    let both = lane
        .until(Duration::from_secs(30), async || {
            snap = lane.snap("a", &a).await;
            ["sameframe", "otherframe"].iter().all(|id| element(&snap, id).is_some())
        })
        .await;
    assert!(both, "{snap}");
    for words in ["Page words", "Shadow words", "Frame words"] {
        assert!(text(&snap).contains(words), "{words}: {}", text(&snap));
    }
    assert!(!text(&snap).contains("css-text"));
    assert!(!snap.to_string().contains("never-read"));
    assert_eq!(
        (
            &snap["frames"],
            &snap["framesUnread"],
            &snap["framesSkipped"],
            &snap["elementsOmitted"],
            &snap["shadowRoots"]
        ),
        (&json!(3), &json!(0), &json!(0), &json!(0), &json!(1)),
        "{snap}"
    );
    assert!(element(&snap, "noarea").is_none());
    assert_eq!(element(&snap, "far").unwrap()["offscreen"], json!(true));
    assert_eq!(element(&snap, "light").unwrap()["offscreen"], Value::Null);
    assert_eq!(element(&snap, "shadow").unwrap()["inShadow"], json!(true));
    assert_eq!(element(&snap, "otherframe").unwrap()["frame"], json!(lane.fixtures.twin_origin()));
    // A fill for an open shadow root's element fails saying where click_xy reaches it; a click goes there.
    let inside = element(&snap, "shadow").unwrap();
    let told =
        lane.act("a", &a, json!({ "action": "fill", "selector": "#shadow", "text": "x" })).await.unwrap_err();
    let place = format!("an open shadow root has it at {},{}: click_xy reaches it", inside["x"], inside["y"]);
    assert!(told.starts_with("#shadow: not found in the document (") && told.contains(&place), "{told}");
    let r = lane.act("a", &a, json!({ "action": "click", "selector": "#shadow" })).await;
    assert!(r.is_ok(), "{r:?}");
    for id in ["light", "shadow", "sameframe", "otherframe"] {
        let e = element(&snap, id).unwrap();
        let r = lane.act("a", &a, json!({ "action": "click_xy", "x": e["x"], "y": e["y"] })).await;
        assert!(r.is_ok(), "click_xy on {id} at {},{}: {r:?}", e["x"], e["y"]);
    }
    // A click with a point and no selector clicks there; one with neither says what it needs.
    let r = lane.act("a", &a, json!({ "action": "click", "x": inside["x"], "y": inside["y"] })).await;
    assert!(r.is_ok(), "{r:?}");
    let told = lane.act("a", &a, json!({ "action": "click" })).await.unwrap_err();
    assert!(told.starts_with("Supply a selector to click, or x and y to click at a point."), "{told}");
    // A cross-site frame that has just loaded can miss its first synthetic click in headless Chrome
    // (the browser's hit test does not route to it yet), so a
    // miss is clicked again, and the repeats are counted.
    let mut after = Value::Null;
    let mut again = 0;
    let hit = lane
        .until(Duration::from_secs(10), async || {
            after = lane.snap("a", &a).await;
            let missed: Vec<Value> = ["light", "shadow", "sameframe", "otherframe"]
                .iter()
                .filter_map(|id| element(&after, id).filter(|e| e["text"] != json!("hit")).cloned())
                .collect();
            for e in &missed {
                again += 1;
                let _ = lane.act("a", &a, json!({ "action": "click_xy", "x": e["x"], "y": e["y"] })).await;
            }
            missed.is_empty()
        })
        .await;
    eprintln!("lane3 click_xy repeats {again}");
    assert!(hit, "every click_xy landed: {after}");

    // Past the limits the snapshot keeps the form's controls and counts what it left out.
    let many = lane.open("a", "/snapshot/many").await;
    let mut full = Value::Null;
    let read = lane
        .until(Duration::from_secs(30), async || {
            full = lane.snap("a", &many).await;
            full["framesUnread"] == json!(0) && full["frames"] == json!(20)
        })
        .await;
    assert!(read, "{full}");
    assert_eq!(full["elements"].as_array().unwrap().len(), 180);
    assert_eq!((&full["framesSkipped"], &full["elementsOmitted"]), (&json!(5), &json!(41)), "{full}");
    assert!(element(&full, "last").is_some());

    // Long pages are cut at the text cap; nested open shadow roots are read, closed ones are not.
    let long = lane.open("a", "/snapshot/long-text").await;
    let long = lane.snap("a", &long).await;
    assert!(text(&long).contains("Paragraph 001") && !text(&long).contains("END-OF-LONG-TEXT"));
    assert!(text(&long).encode_utf16().count() <= 18_000);
    let nested = lane.open("a", "/shadow/nested").await;
    let nested = lane.snap("a", &nested).await;
    for words in ["Light words", "Outer shadow words", "Inner shadow words"] {
        assert!(text(&nested).contains(words), "{words}");
    }
    assert!(!text(&nested).contains("Closed shadow words") && !nested.to_string().contains("never-read"));
    assert_eq!(nested["shadowRoots"], json!(2), "{nested}");

    // A same-origin link is written as its path: an agent pays for every repeated origin, and a path
    // resolves against the page it came from. Other origins and schemes stay whole.
    let links = lane.open("a", "/snapshot/links").await;
    let links = lane.snap("a", &links).await;
    assert_eq!(element(&links, "near").unwrap()["href"], json!("/snapshot/inner?n=x#part"), "{links}");
    let away = format!("{}/snapshot/inner?n=y", lane.fixtures.twin_origin());
    assert_eq!(element(&links, "away").unwrap()["href"], json!(away), "{links}");
    assert_eq!(element(&links, "mail").unwrap()["href"], json!("mailto:someone@example.com"), "{links}");

    // A cross-site frame alone.
    let framed = lane.open("a", "/frames/cross-site").await;
    let mut f = Value::Null;
    assert!(
        lane.until(Duration::from_secs(30), async || {
            f = lane.snap("a", &framed).await;
            element(&f, "otherframe").is_some()
        })
        .await,
        "{f}"
    );
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dashboard_opens_an_existing_isolated_request_and_keeps_its_key_private() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let url = lane.fixtures.url("/engine/handoff");
    let page = lane.ok("open", json!({"url":url,"mode":"isolated-headless"}), "a").await;
    let page = page["pageId"].as_str().unwrap();
    let note = "Read <strong>the draft</strong>";
    lane.ok("show", json!({"pageId":page,"handoffNote":note}), "a").await;
    let viewer = lane.ext.viewer_token().unwrap();
    assert!(lane.err("watch", json!({}), "mcp:a").await.contains("locally"));
    assert!(lane.err("watch", json!({"phone":"connect"}), "mcp:a").await.contains("locally"));
    assert!(lane.err("watch", json!({"phone":"connect"}), "operator").await.contains("docs/REMOTE.md"));
    assert_eq!(lane.ok("watch", json!({}), "operator").await, json!({"opened":true}));
    let tab = lane.ext.last_created_tab();
    let ready = "location.hash === '' && document.querySelectorAll('article').length === 1";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, ready).await == true).await);
    let body = lane.ext.eval(tab, "document.body.innerText").await;
    assert!(body.as_str().unwrap().contains(note));
    assert!(!body.as_str().unwrap().contains("/engine/handoff"));
    assert!(!lane.ok("tabs", json!({}), "a").await.to_string().contains("/view/live"));
    let tabs = lane.ext.created_tabs().len();
    let focuses = || lane.ext.ops().iter().filter(|op| *op == "focus").count();
    let before = focuses();
    let open = "document.querySelector('article button').click()";
    // The dashboard also has a separate read-only watch dialog.
    let ready = "document.querySelector('#panel').open && document.querySelector('iframe')?.contentDocument?.querySelector('#status')?.textContent === 'Live'";
    lane.ext.eval(tab, open).await;
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, ready).await == true).await);
    assert_eq!(focuses(), before);
    assert_eq!(
        lane.ext
            .eval(tab, "document.querySelector('iframe').contentDocument.querySelector('#note').textContent")
            .await,
        note
    );
    assert_eq!(lane.ext.eval(tab, "document.querySelector('iframe').contentWindow.location.hash === '' && !document.querySelector('iframe').hasAttribute('src')").await, true);
    lane.ext.eval(tab, "document.querySelector('#queue').click()").await;
    assert_eq!(lane.ext.eval(tab, "!document.querySelector('iframe') && document.activeElement === document.querySelector('article button')").await, true);
    assert!(lane.err("resume", json!({"pageId":page}), "a").await.contains("Return to agent"));
    lane.ext.eval(tab, open).await;
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, ready).await == true).await);
    lane.ext.eval(tab, "document.querySelector('#separate').click()").await;
    assert!(lane.until(Duration::from_secs(5), async || focuses() > before).await);
    assert_eq!(lane.ext.created_tabs().len(), tabs);
    assert!(lane.err("resume", json!({"pageId":page}), "a").await.contains("Return to agent"));
    assert!(lane.viewer(&viewer, "frame", json!({})).await.is_ok());
    lane.ext.activate_tab(tab).await;
    let visible = "!document.hidden && !!document.querySelector('article button:not(:disabled)')";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, visible).await == true).await);
    lane.ext.eval(tab, open).await;
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, ready).await == true).await);
    lane.ext
        .eval(tab, "document.querySelector('iframe').contentDocument.querySelector('#back').click()")
        .await;
    let returned = "!document.querySelector('dialog[open]') && document.querySelectorAll('article').length === 0 && document.querySelector('#message').textContent.includes('returned')";
    assert!(lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, returned).await == true).await);
    lane.ok("resume", json!({"pageId":page}), "a").await;
    lane.ok("close", json!({"pageId":page}), "a").await;
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_headless_page_is_handed_over_through_the_live_view() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;

    let url = lane.fixtures.url("/engine/handoff");
    let g = lane.ok("open", json!({ "url": url, "mode": "isolated-headless" }), "g").await;
    let g = g["pageId"].as_str().unwrap().to_owned();
    let snap = lane.snap("g", &g).await;
    assert_eq!((&snap["title"], &snap["mode"]), (&json!("Handoff fixture"), &json!("isolated-headless")));
    assert!(lane.ok("screenshot", json!({ "pageId": g }), "g").await["data"].as_str().unwrap().len() > 100);
    lane.act("g", &g, json!({ "action": "fill", "selector": "#draft", "text": "kept" })).await.unwrap();

    let t = Instant::now();
    let note = "Review the draft before I continue.";
    let shown = lane.ok("show", json!({ "pageId": g, "handoffNote": note }), "g").await;
    assert!(!shown.to_string().contains(note));
    let show_ms = ms(t);
    assert_eq!(shown["handoff"], json!("interactive-live-view"), "{shown}");
    assert!(!shown.to_string().contains("/view#"), "the viewer token never goes back to the agent");
    let token = lane.ext.viewer_token().expect("the live view opened in a tab");
    let frame = lane.viewer(&token, "frame", json!({})).await.unwrap();
    assert_eq!(frame["handoffNote"], note);
    assert!(frame["image"].as_str().unwrap().len() > 100);
    lane.viewer(&token, "click", json!({ "x": 20, "y": 20 })).await.unwrap();
    assert_eq!(
        lane.viewer("not-the-token", "frame", json!({})).await.unwrap_err(),
        "This handoff has ended."
    );
    assert!(lane.err("resume", json!({ "pageId": g }), "g").await.contains("Return to agent"));
    assert_eq!(lane.viewer(&token, "handback", json!({})).await.unwrap(), json!({ "ready": true }));
    assert!(lane.viewer(&token, "frame", json!({})).await.unwrap().get("handoffNote").is_none());
    assert_eq!(
        lane.viewer(&token, "click", json!({ "x": 1, "y": 1 })).await.unwrap_err(),
        "Control has been returned to the agent."
    );
    lane.ok("resume", json!({ "pageId": g }), "g").await;
    assert_eq!(lane.viewer(&token, "frame", json!({})).await.unwrap_err(), "This handoff has ended.");
    lane.act("g", &g, json!({ "action": "click", "selector": "#draft" })).await.unwrap();
    // An isolated page holds no site lock against a shared one.
    let s = lane.open("s", "/engine/handoff").await;
    lane.act("s", &s, json!({ "action": "fill", "selector": "#draft", "text": "shared" })).await.unwrap();
    lane.ok("close", json!({ "pageId": g }), "g").await;
    eprintln!("lane3 isolated show {show_ms} ms");
    lane.finish().await;
}

/// The same service through `phantab mcp` and the command line, as an agent uses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_tools_and_cli_calls_drive_real_pages() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let url = lane.fixtures.url("/engine/basic");

    let (text_of, page) = tokio::task::block_in_place(|| {
        let mut child = lane
            .rt
            .command(&["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut send = |v: Value| {
            writeln!(stdin, "{v}").unwrap();
            stdin.flush().unwrap();
        };
        send(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "lane3", "version": "1" } } }));
        lines.next().unwrap().unwrap();
        send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        let mut id = 1;
        let mut call = |name: &str, arguments: Value| -> Value {
            id += 1;
            send(
                json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } }),
            );
            let answer: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
            answer["result"].clone()
        };
        // One call opens the page and reads it.
        let opened = call("browser_open", json!({ "url": url, "snapshot": true }));
        assert_eq!(opened["isError"], Value::Null, "{opened}");
        let read = opened["content"][0]["text"].as_str().unwrap().to_owned();
        let (first, rest) = read.split_once('\n').unwrap();
        let page: Value = serde_json::from_str(first).unwrap();
        let page = page["pageId"].as_str().unwrap().to_owned();
        assert!(rest.starts_with(&format!("{{\"pageId\":\"{page}\"")), "{read}");
        assert!(rest.contains("\nCONTROLS\n") && rest.contains("#go"), "{read}");
        // One call fills, clicks and reads the page after: `then` and `snapshot` are the MCP server's own.
        let filled = call(
            "browser_act",
            json!({ "pageId": page, "action": "fill", "selector": "#name", "text": "from mcp",
                "then": [{ "action": "click", "selector": "#go" }], "snapshot": true }),
        );
        assert_eq!(filled["isError"], Value::Null, "{filled}");
        let text_of = filled["content"][0]["text"].as_str().unwrap_or_default().to_owned();
        // Every action said nothing past its page, so the answer is the snapshot alone.
        assert!(text_of.starts_with(&format!("{{\"pageId\":\"{page}\"")), "{text_of}");
        assert!(text_of.contains("\nCONTROLS"), "{text_of}");
        // A step that fails stops the run and names itself; the ones before it were done.
        let stopped = call(
            "browser_act",
            json!({ "pageId": page, "action": "click", "selector": "#go",
                "then": [{ "action": "navigate", "url": "file:///etc/passwd" }, { "action": "click", "selector": "#go" }] }),
        );
        assert_eq!(stopped["isError"], json!(true), "{stopped}");
        let said = stopped["content"][0]["text"].as_str().unwrap_or_default();
        assert!(said.starts_with("Step 2 of 3 (navigate) failed, the 1 before it was done: "), "{said}");
        assert!(said.contains("Only HTTP(S) website URLs are accepted."), "{said}");
        // `steps` writes each action as a list, and its snapshot comes unasked.
        let listed =
            call("browser_act", json!({ "steps": [["fill", "#name", "by steps"], ["click", "#go"]] }));
        assert_eq!(listed["isError"], Value::Null, "{listed}");
        let said = listed["content"][0]["text"].as_str().unwrap_or_default();
        assert!(said.starts_with(&format!("{{\"pageId\":\"{page}\"")) && said.contains("by steps"), "{said}");
        let quiet =
            call("browser_act", json!({ "steps": [["fill", "#name", "from mcp"]], "snapshot": false }));
        assert_eq!(quiet["isError"], Value::Null, "{quiet}");
        assert!(!quiet["content"][0]["text"].as_str().unwrap_or_default().contains("CONTROLS"), "{quiet}");
        // With snapshot true, the snapshot follows the failure.
        let missed = call(
            "browser_act",
            json!({ "pageId": page, "action": "click", "selector": "#nowhere", "snapshot": true }),
        );
        assert_eq!(missed["isError"], json!(true), "{missed}");
        let said = missed["content"][0]["text"].as_str().unwrap_or_default();
        assert!(said.starts_with("#nowhere: not found after ") && said.contains("\nCONTROLS"), "{said}");
        // A call that leaves pageId out reaches the page the last one named.
        let shot = call("browser_screenshot", json!({}));
        assert_eq!(shot["content"][0]["type"], json!("image"), "{shot}");
        // One saved to a file answers the file, as text.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shot.png");
        let saved = call("browser_screenshot", json!({ "path": path }));
        assert_eq!(saved["content"][0]["type"], json!("text"), "{saved}");
        let said: Value = serde_json::from_str(saved["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(said["path"], json!(path.display().to_string()), "{said}");
        assert_eq!(said["mimeType"], json!("image/png"), "{said}");
        assert!(path.is_file());
        let read = call("browser_snapshot", json!({ "full": true }));
        let said = read["content"][0]["text"].as_str().unwrap_or_default();
        assert!(said.starts_with(&format!("{{\"pageId\":\"{page}\"")), "{said}");
        let closed = call("browser_close", json!({ "pageId": page }));
        assert_eq!(closed["isError"], Value::Null, "{closed}");
        // Once that page is closed, there is none to default to.
        let none = call("browser_act", json!({ "action": "click", "selector": "#go" }));
        assert_eq!(none["isError"], json!(true), "{none}");
        assert!(
            none["content"][0]["text"].as_str().unwrap_or_default().starts_with("No page yet to default to"),
            "{none}"
        );
        drop(stdin);
        let _ = child.wait();
        (text_of, page)
    });
    assert!(text_of.contains("from mcp"), "{text_of}");
    assert_ne!(page, "");

    // The command line, with its client id.
    let cli = |args: &[&str]| {
        let out = lane
            .rt
            .command(args)
            .env("PHANTAB_CLIENT", "cli-task")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let (code, out, err) = tokio::task::block_in_place(|| cli(&["open", &json!({ "url": url }).to_string()]));
    assert_eq!(code, Some(0), "{err}");
    let opened: Value = serde_json::from_str(&out).unwrap();
    let id = opened["pageId"].as_str().unwrap().to_owned();
    let (code, out, err) =
        tokio::task::block_in_place(|| cli(&["snapshot", &json!({ "pageId": id }).to_string()]));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("Browser fixture"), "{out}");
    let (code, _, err) =
        tokio::task::block_in_place(|| cli(&["close", &json!({ "pageId": id }).to_string()]));
    assert_eq!(code, Some(0), "{err}");
    lane.finish().await;
}

/// The values a record's fields hold, as `engine/record`'s snapshot shows them at parity.
const RECORD_VALUES: [(&str, &str); 3] = [
    ("short", "Order 1042 arrived damaged"),
    ("group", "Customer Care"),
    ("notes", "Called the customer at 09:10, refund pending."),
];
/// What `engine/record` holds that no snapshot shows, in any mode: a password, a password-change form's
/// other field, a card number and a one-time code.
const RECORD_HIDDEN: [&str; 5] = ["hunter2", "new-secret-1", "a.test.user", "4111111111111111", "123456"];

/// At parity (the default), a task form in a frame inside open shadow roots, the way some web apps hold
/// theirs, is filled by selector in one `browser_act`, and the snapshot after shows what each field now
/// holds; `type` types at the focus; and a record shows its text fields' values but never a
/// password's, nor any field of a form that holds a new password, a card field, a code field or two
/// password fields (THREAT-MODEL R8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn framed_forms_are_filled_by_selector_and_show_their_values_at_parity() {
    const FILLED: [(&str, &str); 7] = [
        ("#request\\.short_description", "Order arrived damaged"),
        ("#request\\.assignment_group", "Customer Care"),
        ("#request\\.state", "In Progress"),
        ("#request\\.priority", "2 - High"),
        ("#request\\.due_date", "2026-12-01"),
        ("#request\\.notes", "Called the customer."),
        ("#request\\.description", "The box was crushed in transit."),
    ];
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let url = lane.fixtures.url("/engine/framed-task");

    let said = tokio::task::block_in_place(|| {
        let mut child = lane
            .rt
            .command(&["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut send = |v: Value| {
            writeln!(stdin, "{v}").unwrap();
            stdin.flush().unwrap();
        };
        send(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "lane3", "version": "1" } } }));
        lines.next().unwrap().unwrap();
        send(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        let mut id = 1;
        let mut call = |name: &str, arguments: Value| -> Value {
            id += 1;
            send(
                json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } }),
            );
            let answer: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
            answer["result"].clone()
        };
        let opened = call("browser_open", json!({ "url": url }));
        assert_eq!(opened["isError"], Value::Null, "{opened}");
        // Proof 1: one call fills all seven fields by selector, with no step failing.
        let steps: Vec<Value> = FILLED
            .iter()
            .map(|(sel, v)| {
                let verb =
                    if sel.ends_with("state") || sel.ends_with("priority") { "select" } else { "fill" };
                json!([verb, sel, v])
            })
            .collect();
        let filled = call("browser_act", json!({ "steps": steps }));
        assert_eq!(filled["isError"], Value::Null, "{filled}");
        let said = filled["content"][0]["text"].as_str().unwrap_or_default().to_owned();
        // Its page holds the site's lease; closing it leaves the site to the RPC client below.
        let head: Value = serde_json::from_str(said.lines().next().unwrap_or_default()).unwrap();
        let closed = call("browser_close", json!({ "pageId": head["pageId"] }));
        assert_eq!(closed["isError"], Value::Null, "{closed}");
        drop(stdin);
        let _ = child.wait();
        said
    });
    // Proof 2: the snapshot that ends the call shows each field's value.
    assert!(!said.contains("failed"), "{said}");
    for (sel, v) in FILLED {
        let shown = if sel.ends_with("state") || sel.ends_with("priority") {
            format!("selected={}", json!(v))
        } else {
            format!("value={}", json!(v))
        };
        assert!(said.contains(&shown), "{sel}: {shown} in {said}");
    }

    // Proof 3: a click at the field's point, then `type`, fills it.
    let a = lane.open("a", "/engine/framed-task").await;
    let mut snap = Value::Null;
    assert!(
        lane.until(Duration::from_secs(30), async || {
            snap = lane.snap("a", &a).await;
            element(&snap, "request.short_description").is_some()
        })
        .await,
        "{snap}"
    );
    let field = element(&snap, "request.short_description").unwrap().clone();
    lane.act("a", &a, json!({ "action": "click_xy", "x": field["x"], "y": field["y"] })).await.unwrap();
    lane.act("a", &a, json!({ "action": "type", "text": "Send a replacement" })).await.unwrap();
    let after = lane.snap("a", &a).await;
    assert_eq!(element(&after, "request.short_description").unwrap()["value"], json!("Send a replacement"));

    // Proof 4: a record shows its text fields' values, and never a password's.
    let rec = lane.open("a", "/engine/record").await;
    let snap = lane.snap("a", &rec).await;
    for (id, v) in RECORD_VALUES {
        assert_eq!(element(&snap, id).unwrap()["value"], json!(v), "{id}: {snap}");
    }
    for id in ["pw", "login", "newpw", "card", "otp"] {
        assert_eq!(element(&snap, id).unwrap()["value"], Value::Null, "{id}: {snap}");
    }
    for secret in RECORD_HIDDEN {
        assert!(!snap.to_string().contains(secret), "{secret}: {snap}");
    }
    lane.finish().await;
}

/// THREAT-MODEL R8: a field's name hides its value when one of the name's words is a secret's, not when
/// a secret's letters sit inside an ordinary word. An airline's booking step shows `passengerName`,
/// `passportNumber`, `businessname` ("ssn" is in it), `cardholderName`, `secretary` and `bypassRoute`;
/// plain text fields named for a password, a code, a client secret, a card number, a CVV or an SSN stay
/// hidden, and so do the shapes a word split alone would lose: one lower-case word (`passconf`, from
/// a `CodeIgniter` sample form, `motdepasse`, `totpcode`), a run of capitals before the next word
/// (`OTPcode`, `CVVcode`, `SSNfield`) and a card number in another language (`card_numero`). `pass` beside
/// a word that spells an ordinary one with it stays hidden too: `passAgain` and `passagain` (the retyped
/// password of the `NexusPHP` tracker family; "passage"), `passEdit` ("passed"), `lobbyPass` ("bypass"),
/// `telecomPass` ("compass"), `motdepassedeux`. `accNumber` and `footprint` hold "cc" and "otp" and show.
/// The last rows take one part of the rule each: `passengername` (a passenger inside a longer word) and
/// `compassHeading` show; `card_no`, `ccnum`, `txtCCNumber`, `recoverpwd`, `cvc`, `verifyotpcode` and
/// `myssnfield` are hidden.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_field_named_like_a_secret_is_hidden_and_one_that_only_holds_its_letters_is_shown() {
    const SHOWN: [(&str, &str); 10] = [
        ("passengerName", "Ada Example"),
        ("passportNumber", "X1234567"),
        ("businessname", "Example Freight Ltd"),
        ("cardholderName", "A Example"),
        ("secretary", "Sam Example"),
        ("bypassRoute", "via Reykjavik"),
        ("accNumber", "ACC-20417"),
        ("footprint", "12 square metres"),
        ("passengername", "Grace Example"),
        ("compassHeading", "north by north-west"),
    ];
    const HIDDEN: [&str; 28] = [
        "userPassword",
        "user_pass",
        "otpCode",
        "client_secret",
        "cardNumber",
        "cc-number",
        "cvv2",
        "ssn",
        "passconf",
        "motdepasse",
        "OTPcode",
        "totpcode",
        "CVVcode",
        "SSNfield",
        "card_numero",
        "passAgain",
        "passagain",
        "passEdit",
        "lobbyPass",
        "telecomPass",
        "motdepassedeux",
        "card_no",
        "ccnum",
        "txtCCNumber",
        "recoverpwd",
        "cvc",
        "verifyotpcode",
        "myssnfield",
    ];
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let a = lane.open("a", "/engine/booking").await;
    let snap = lane.snap("a", &a).await;
    for (id, v) in SHOWN {
        assert_eq!(element(&snap, id).unwrap()["value"], json!(v), "{id}: {snap}");
    }
    for id in HIDDEN {
        assert_eq!(element(&snap, id).unwrap()["value"], Value::Null, "{id}: {snap}");
    }
    // Each hidden field's value is "hide-" and its id.
    assert!(!snap.to_string().contains("hide-"), "{snap}");
    lane.finish().await;
}

/// A loaded page that holds still while its data is on the way is not one that has stopped changing: a
/// click on the button the answer brings waits for it. Once the page has gone idle, a selector it has no
/// element for still fails early, and so it does on a page whose request never ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_click_waits_for_what_a_request_in_flight_brings_and_gives_up_early_once_the_page_is_idle() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    // The page's request answers 3 s after it loads; the button is not there for twice the quiet time.
    let page = lane.open("a", "/engine/late-data").await;
    lane.act("a", &page, json!({ "action": "click", "selector": "#late" })).await.unwrap();
    assert!(text(&lane.snap("a", &page).await).contains("opened order 1"));
    let t = Instant::now();
    let absent =
        lane.act("a", &page, json!({ "action": "click", "selector": "#nowhere" })).await.unwrap_err();
    assert!(
        absent.starts_with("#nowhere: not found after ") && absent.contains("stopped changing"),
        "{absent}"
    );
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // A page that keeps a request open is never called idle by Chrome. A while after its load it counts
    // as idle all the same, so a selector it has no element for fails early there too.
    let open = lane.open("a", "/engine/late-data?ms=30000").await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let absent =
        lane.act("a", &open, json!({ "action": "click", "selector": "#nowhere" })).await.unwrap_err();
    assert!(absent.contains("stopped changing"), "{absent}");
    lane.finish().await;
}

/// `browser_act`'s wait step: it ends once the page has stopped changing, its open shadow roots and
/// website frames included, waits past the quiet time while the page says it is busy, and answers `settled: false` for one that never stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_for_the_page_to_settle_ends_when_it_stops_changing_or_says_it_did_not() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let page = lane.open("a", "/engine/busy").await;
    let settle = |seconds: u64| json!({ "pageId": page, "settled": true, "seconds": seconds });
    for (button, after) in [
        ("#rows", "all 8 rows"),
        ("#shadow", "all 8 shadow rows"),
        ("#framed", "all 8 framed rows"),
        ("#still", "saved"),
    ] {
        lane.act("a", &page, json!({ "action": "click", "selector": button })).await.unwrap();
        let waited = lane.ok("wait", settle(30), "a").await;
        assert!(waited.get("settled").is_none(), "{button}: {waited}");
        assert!(text(&lane.snap("a", &page).await).contains(after), "{button}");
    }
    lane.act("a", &page, json!({ "action": "click", "selector": "#forever" })).await.unwrap();
    let t = Instant::now();
    let waited = lane.ok("wait", settle(3), "a").await;
    assert_eq!(waited["settled"], json!(false), "{waited}");
    assert!(t.elapsed() >= Duration::from_secs(3), "{:?}", t.elapsed());
    lane.finish().await;
}

/// A page past the snapshot's limits says where the rest starts (`more`), and reading on from there
/// gives every control and all the text once. A page within them has no `more`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_past_the_limits_says_where_the_rest_starts_and_reads_on_to_the_end() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let from = |page: &str, more: &Value| {
        let mut args = more.clone();
        args["pageId"] = json!(page);
        args
    };

    // 200 links and a field, and a button in each of 20 frames read: 221 controls, 180 a call.
    let many = lane.open("a", "/snapshot/many").await;
    let mut first = Value::Null;
    let read = lane
        .until(Duration::from_secs(30), async || {
            first = lane.snap("a", &many).await;
            first["framesUnread"] == json!(0) && first["frames"] == json!(20)
        })
        .await;
    assert!(read, "{first}");
    assert_eq!(first["more"], json!({ "elementsFrom": 180 }), "{first}");
    let rest = lane.ok("snapshot", from(&many, &first["more"]), "a").await;
    assert_eq!(
        (&rest["elementsLeft"], rest.get("more"), rest.get("text")),
        (&json!(0), None, None),
        "{rest}"
    );
    let all: Vec<&Value> = [&first, &rest].iter().flat_map(|s| s["elements"].as_array().unwrap()).collect();
    assert_eq!(all.len(), 221, "{rest}");
    assert_eq!(all.iter().filter(|e| e["tag"] == json!("a")).count(), 200);
    let mut ids: Vec<&str> = all.iter().filter_map(|e| e["id"].as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 21, "the field and each frame's button once: {ids:?}");
    // From the start it is every control, then every link; a framed one names its frame.
    let start = lane.ok("snapshot", from(&many, &json!({ "elementsFrom": 0 })), "a").await;
    let start_elements = start["elements"].as_array().unwrap();
    assert_eq!((start_elements.len(), &start["elementsLeft"]), (180, &json!(41)), "{start}");
    assert_eq!(start["more"], json!({ "elementsFrom": 180 }), "{start}");
    assert!(start_elements[..21].iter().all(|e| e["tag"] != json!("a")), "{start}");
    assert_eq!(start_elements[1]["frame"], json!(lane.fixtures.origin()), "{start}");
    assert!(start_elements[21..].iter().all(|e| e["tag"] == json!("a")), "{start}");

    // A text longer than a call gives: the parts end to end are the whole page.
    let long = lane.open("a", "/snapshot/long-text").await;
    let first = lane.snap("a", &long).await;
    let mut whole = text(&first).to_owned();
    assert_eq!(first["more"], json!({ "textFrom": whole.encode_utf16().count() }), "{}", first["more"]);
    let mut more = first["more"].clone();
    let mut parts = 1;
    while !more.is_null() {
        let part = lane.ok("snapshot", from(&long, &more), "a").await;
        assert!(part.get("elements").is_none() && !text(&part).is_empty(), "{part}");
        whole.push_str(text(&part));
        more = part["more"].clone();
        parts += 1;
    }
    assert_eq!(parts, 2);
    assert!(whole.trim_end().ends_with("END-OF-LONG-TEXT"), "{}", &whole[whole.len() - 200..]);
    for n in 1..=300 {
        let para =
            format!("Paragraph {n:03} of the long text fixture, written to pass the snapshot text cap.");
        assert_eq!(whole.matches(&para).count(), 1, "{para}");
    }

    // A page within the limits has no more, and past its end there is nothing.
    let small = lane.open("a", "/engine/basic").await;
    let snap = lane.snap("a", &small).await;
    assert!(snap.get("more").is_none() && snap["elementsOmitted"] == json!(0), "{snap}");
    let past =
        lane.ok("snapshot", from(&small, &json!({ "textFrom": 100_000, "elementsFrom": 500 })), "a").await;
    assert_eq!(
        (&past["text"], &past["elements"], past.get("more")),
        (&json!(""), &json!([]), None),
        "{past}"
    );
    let refused = lane.call("snapshot", json!({ "pageId": small, "textFrom": -1 }), "a").await.unwrap_err();
    assert!(refused.starts_with("snapshot: textFrom is a whole number from 0"), "{refused}");
    lane.finish().await;
}

/// With guardrails `light`, no snapshot shows a field's value (proof 5), and a framed control in the
/// sensitive set is still asked about when it is clicked by selector.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_guardrails_on_no_value_is_shown_and_framed_controls_are_checked() {
    const ASK: &str = "Confirm first: this looks like a payment or checkout.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let rec = lane.open("a", "/engine/record").await;
    let snap = lane.snap("a", &rec).await;
    for (id, _) in RECORD_VALUES {
        assert!(element(&snap, id).is_some(), "{id}: {snap}");
    }
    let shown: Vec<&Value> =
        snap["elements"].as_array().unwrap().iter().filter(|e| e.get("value").is_some()).collect();
    assert_eq!(shown, Vec::<&Value>::new(), "{snap}");
    for (_, v) in RECORD_VALUES {
        assert!(!snap.to_string().contains(v), "{v}: {snap}");
    }
    for secret in RECORD_HIDDEN {
        assert!(!snap.to_string().contains(secret), "{secret}: {snap}");
    }

    let pay = lane.open("a", "/engine/framed-pay").await;
    let refused = lane.act("a", &pay, json!({ "action": "click", "selector": "#pay" })).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    lane.act("a", &pay, json!({ "action": "click", "selector": "#plain" })).await.unwrap();
    lane.finish().await;
}

/// With guardrails on, `type` is checked for the keys it presses: a space in its text presses Space at
/// the focus, so `["type", " "]` on a focused pay button is asked about exactly as `["press", " "]` is.
/// Typing a sentence into a text field is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_space_is_checked_as_a_press_of_space() {
    const ASK: &str = "Confirm first: this looks like a payment or checkout.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let a = lane.open("a", "/engine/clobber-pay").await;
    let said = async |lane: &Lane| text(&lane.snap("a", &a).await).to_owned();
    // The focus on the card form's submit button: the field, then Tab.
    lane.act("a", &a, json!({ "action": "fill", "selector": "#number", "text": "4111" })).await.unwrap();
    lane.act("a", &a, json!({ "action": "press", "key": "Tab" })).await.unwrap();
    for args in [json!({ "action": "type", "text": " " }), json!({ "action": "press", "key": " " })] {
        let refused = lane.act("a", &a, args.clone()).await.unwrap_err();
        assert!(refused.starts_with(ASK), "{args}: {refused}");
    }
    assert!(said(&lane).await.contains("nothing pressed"), "a refused act reached the page");
    // The owner's yes: the space presses the focused button, so the focus was there.
    lane.act("a", &a, json!({ "action": "type", "text": " ", "ownerConfirmed": true })).await.unwrap();
    assert!(said(&lane).await.contains("sent the card form"));

    let rec = lane.open("a", "/engine/record").await;
    lane.act("a", &rec, json!({ "action": "fill", "selector": "#short", "text": "Note:" })).await.unwrap();
    lane.act("a", &rec, json!({ "action": "type", "text": " send a replacement" })).await.unwrap();
    lane.finish().await;
}

/// `select` on a searchable combobox (`/forms/combobox`, built the way React Select is) types the label
/// into the one field the selector names, waits for that field's own list to settle, and clicks the one
/// option with that name; it is done only when the field shows the label as chosen. Everything it cannot be
/// sure of is refused with what it typed removed, and nothing ever submits the form or follows a link
/// (THREAT-MODEL SR-96).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn select_chooses_in_a_searchable_combobox_only_what_it_can_prove() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let page = lane.open("a", "/forms/combobox").await;
    let tab = lane.ext.last_window_tab();
    let select = async |selector: &str, label: &str| {
        lane.act("a", &page, json!({ "action": "select", "selector": selector, "text": label })).await
    };
    let read = async |js: &str| lane.ext.eval(tab, js).await;
    let shown = async |id: &str| read(&format!("document.getElementById('{id}-shown').innerText")).await;
    let value = async |id: &str| read(&format!("document.getElementById('{id}').value")).await;

    // Chosen: the value shows beside the emptied field. Exactly the name, not one that starts with it; an
    // async list, with and without aria-busy; chips added one by one; the native select as before.
    select("#yn", "Yes").await.unwrap();
    assert_eq!((shown("yn").await, value("yn").await), (json!("Yes"), json!("")));
    select("#yn", "No").await.unwrap();
    assert_eq!(shown("yn").await, json!("No"));
    select("#src", "Other").await.unwrap();
    assert_eq!(shown("src").await, json!("Other"));
    select("#city", "Springfield, Gamma State").await.unwrap();
    assert_eq!(shown("city").await, json!("Springfield, Gamma State"));
    select("#slow", "North").await.unwrap();
    assert_eq!(shown("slow").await, json!("North"));
    select("#multi", "Alpha").await.unwrap();
    select("#multi", "  beta ").await.unwrap();
    assert_eq!(shown("multi").await, json!("Alpha\nBeta"));
    select("#hinted", "Yes").await.unwrap();
    select("#links", "Plain choice").await.unwrap();
    assert_eq!(shown("links").await, json!("Plain choice"));
    select("#native", "Two").await.unwrap();
    assert_eq!(value("native").await, json!("two"));

    // No such option: refused, naming what typing showed, and only what select typed is erased (the
    // chosen value and the chips stay, though Backspace in an empty field would remove one).
    let none = select("#yn", "Maybe").await.unwrap_err();
    assert!(
        none.starts_with("#yn: no option is named \"Maybe\"")
            && none.ends_with("What select typed was removed."),
        "{none}"
    );
    assert_eq!((shown("yn").await, value("yn").await), (json!("No"), json!("")));
    let none = select("#multi", "Delta").await.unwrap_err();
    assert!(none.contains("no option is named \"Delta\""), "{none}");
    assert_eq!((shown("multi").await, value("multi").await), (json!("Alpha\nBeta"), json!("")));
    let two = select("#dup", "Same name").await.unwrap_err();
    assert!(two.contains("2 options are named \"Same name\""), "{two}");
    assert_eq!(shown("dup").await, json!(""));

    // A list the field does not name as its own is never read, though an open one elsewhere holds the
    // label: none named, a named element that is no list, and an id two elements have.
    for sel in ["#loose", "#wrongref"] {
        let loose = select(sel, "Referral").await.unwrap_err();
        assert!(
            loose.contains("not tied to it (no aria-controls or aria-owns names a role=listbox)"),
            "{loose}"
        );
        assert_eq!(value(&sel[1..]).await, json!(""), "{sel}");
    }
    let shared = select("#dupid", "Referral").await.unwrap_err();
    assert!(shared.contains("an id more than one element has"), "{shared}");

    // An option that is a link or a submit button is not clicked.
    for label in ["Open help page", "Send form"] {
        let sends = select("#links", label).await.unwrap_err();
        assert!(sends.contains("is a link or a form's submit button"), "{sends}");
    }
    assert_eq!(shown("links").await, json!("Plain choice"));

    // A widget that ignores the click but empties the field and closes, beside a static hint that already
    // reads the label, is unconfirmed: the hint is no evidence. One that keeps the label in the field is
    // not supported. One that ignores the click outright is unconfirmed, the query it left said to be
    // there, and left as it is (its menu still open), since the click may yet have done something.
    let hint = select("#hint", "Yes").await.unwrap_err();
    assert!(hint.contains("does not show it as chosen") && !hint.contains("still in the field"), "{hint}");
    let keeps = select("#keeps", "Small").await.unwrap_err();
    assert!(keeps.contains("does not show it as chosen"), "{keeps}");
    let deaf = select("#deaf", "Early").await.unwrap_err();
    assert!(
        deaf.contains("does not show it as chosen") && deaf.ends_with("clear it before choosing again."),
        "{deaf}"
    );
    assert_eq!(value("deaf").await, json!("Early"));

    // Fields it does not type into: payment, text already there, several matches, no combobox at all.
    // Each is refused before select touches it, so a field the page had focused keeps the focus and no
    // blur fires the page's validation or autosave.
    let untouched = async |id: &str, label: &str| {
        let look = format!("[document.activeElement.id, window.__fb['{id}'] || [0, 0]]");
        read(&format!("document.getElementById('{id}').focus()")).await;
        let before = read(&look).await;
        assert_eq!(before[0], json!(id), "{before}");
        let said = select(&format!("#{id}"), label).await.unwrap_err();
        assert_eq!(read(&look).await, before, "{said}");
        said
    };
    let card = untouched("card", "4111").await;
    assert!(card.contains("payment card"), "{card}");
    let pre = untouched("pre", "Yes").await;
    assert!(pre.contains("already holds typed text"), "{pre}");
    assert_eq!(value("pre").await, json!("typed by someone"));
    let twins = select(".twin", "Yes").await.unwrap_err();
    assert!(twins.contains("the selector matches 2 elements"), "{twins}");
    let plain = untouched("plain", "Yes").await;
    assert!(plain.contains("not a <select>, nor an <input role=combobox>"), "{plain}");
    read("document.activeElement.blur()").await;

    // The focus moved away while it typed: it stops typing and presses nothing where the focus went.
    let thief = select("#thief", "Monday").await.unwrap_err();
    assert!(
        thief.contains("the focus left the combobox while select typed its label")
            && thief.ends_with("may still be in the field."),
        "{thief}"
    );
    assert_eq!(value("notes").await, json!("keep"));
    // The field was replaced as it was typed in: refused, nothing chosen.
    select("#stale", "Sales").await.unwrap_err();
    assert_eq!(shown("stale").await, json!(""));

    assert_eq!(read("[window.__submits, location.hash]").await, json!([0, ""]));
    lane.finish().await;
}

/// With guardrails on, the field a combobox `select` clicks and the option it would click are each asked
/// about as a click on them would be, before anything is chosen, and what was typed is removed; the
/// owner's yes chooses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_combobox_option_is_asked_about_as_a_click_on_it_would_be() {
    const ASK: &str = "Confirm first: this looks like a payment or checkout.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let page = lane.open("a", "/forms/combobox").await;
    let tab = lane.ext.last_window_tab();
    let shown = async || {
        lane.ext
            .eval(
                tab,
                "[document.getElementById('pay-shown').innerText, document.getElementById('pay').value]",
            )
            .await
    };
    let pay = json!({ "action": "select", "selector": "#pay", "text": "Pay now" });
    let asked = lane.act("a", &page, pay.clone()).await.unwrap_err();
    assert!(asked.starts_with(ASK) && asked.ends_with("What select typed was removed."), "{asked}");
    assert_eq!(shown().await, json!(["", ""]));
    lane.act("a", &page, json!({ "action": "select", "selector": "#pay", "text": "Standard" }))
        .await
        .unwrap();
    assert_eq!(shown().await, json!(["Standard", ""]));
    let mut yes = pay;
    yes["ownerConfirmed"] = json!(true);
    lane.act("a", &page, yes).await.unwrap();
    assert_eq!(shown().await, json!(["Pay now", ""]));
    // The field itself reads as a payment (its own name is "Donate"), though no option does: asked
    // about before it is clicked, so nothing is typed, nothing is left to remove, and the field the page
    // had focused keeps the focus (no blur fires while the owner is asked).
    let look = "[document.activeElement.id, window.__fb['gift'] || [0, 0]]";
    lane.ext.eval(tab, "document.getElementById('gift').focus()").await;
    let before = lane.ext.eval(tab, look).await;
    assert_eq!(before[0], json!("gift"), "{before}");
    let gift = json!({ "action": "select", "selector": "#gift", "text": "Once" });
    let asked = lane.act("a", &page, gift.clone()).await.unwrap_err();
    assert!(asked.starts_with(ASK) && !asked.contains("typed"), "{asked}");
    assert_eq!(lane.ext.eval(tab, look).await, before);
    let gift_shown =
        "[document.getElementById('gift-shown').innerText, document.getElementById('gift').value]";
    assert_eq!(lane.ext.eval(tab, gift_shown).await, json!(["", ""]));
    let mut yes = gift;
    yes["ownerConfirmed"] = json!(true);
    lane.act("a", &page, yes).await.unwrap();
    assert_eq!(lane.ext.eval(tab, gift_shown).await, json!(["Once", ""]));
    assert_eq!(lane.ext.eval(tab, "window.__submits").await, json!(0));
    lane.finish().await;
}

/// A selector's readiness wait, its sensitive-set check and its action all land on one element. An
/// earlier website frame holds a match only inside an open shadow root, which the wait passes over (its
/// point is the frame's, not the page's); a later frame holds one in its document. Whatever the
/// guardrails, the click, the fill, a hover, an upload and a drag reach the later frame's element, the one
/// that was waited for and checked, and never the earlier frame's pay button or file input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_selector_acts_on_the_element_its_wait_and_check_read() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    for guardrails in ["parity", "light", "full"] {
        let lane = Lane::start_with(&chrome, guardrails).await;
        let a = lane.open("a", "/engine/two-frames").await;
        let said = async |lane: &Lane| text(&lane.snap("a", &a).await).to_owned();
        let mut now = String::new();
        assert!(
            lane.until(Duration::from_secs(30), async || {
                now = said(&lane).await;
                now.contains("the shadow frame is ready") && now.contains("the plain frame is ready")
            })
            .await,
            "{guardrails}: {now}"
        );
        // Phase 4's selector steps hold to it too: a hover, an upload and a drag.
        lane.act("a", &a, json!({ "action": "hover", "selector": "#go" })).await.unwrap();
        let now = said(&lane).await;
        assert!(now.contains("hovered in the plain frame"), "{guardrails}: {now}");
        lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap();
        let now = said(&lane).await;
        assert!(now.contains("pressed in the plain frame"), "{guardrails}: {now}");
        lane.act("a", &a, json!({ "action": "fill", "selector": "#field", "text": "x" })).await.unwrap();
        let now = said(&lane).await;
        assert!(now.contains("filled in the plain frame"), "{guardrails}: {now}");
        let file = lane.rt.path().join("note.txt");
        std::fs::write(&file, "a note").unwrap();
        let upload =
            json!({ "action": "upload", "selector": "#pick", "files": [file], "ownerConfirmed": true });
        lane.act("a", &a, upload).await.unwrap();
        let now = said(&lane).await;
        assert!(now.contains("uploaded in the plain frame"), "{guardrails}: {now}");
        lane.act("a", &a, json!({ "action": "drag", "selector": "#go", "to": "#field" })).await.unwrap();
        let now = said(&lane).await;
        assert!(now.contains("dropped in the plain frame"), "{guardrails}: {now}");
        lane.finish().await;
    }
}

/// SR-89 under `light` and `full`: a drop is checked at its target and a key combination by its last
/// key, as a click and a press are. A `drag` whose `to` is a pay button, a `drag_xy` dropped on it and
/// `Shift+Enter` in a card form are each asked about first, reach nothing on the page, and go through
/// with the owner's yes. Under `parity` none is asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_guardrails_on_a_drop_on_a_pay_button_and_shift_enter_in_a_card_form_are_asked_about_first() {
    const ASK: &str = "Confirm first: this looks like a payment or checkout.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    for guardrails in ["light", "full", "parity"] {
        let asks = guardrails != "parity";
        let lane = Lane::start_with(&chrome, guardrails).await;
        let snap = lane.snap("a", &lane.open("a", "/engine/clobber-pay").await).await;
        let (plain, pay) = (element(&snap, "plain").unwrap().clone(), element(&snap, "pay").unwrap().clone());
        let steps = [
            json!({ "action": "drag", "selector": "#plain", "to": "#pay" }),
            json!({ "action": "drag_xy", "x": plain["x"], "y": plain["y"], "toX": pay["x"], "toY": pay["y"] }),
            json!({ "action": "press", "key": "Shift+Enter" }),
        ];
        for mut args in steps {
            // A fresh page for each, so what one step did is not read as the next one's.
            let a = lane.open("a", "/engine/clobber-pay").await;
            let said = async |lane: &Lane| text(&lane.snap("a", &a).await).to_owned();
            let enter = args["action"] == "press";
            if enter {
                // The focus in the card form's field, where Enter submits the form.
                let fill = json!({ "action": "fill", "selector": "#number", "text": "4111" });
                lane.act("a", &a, fill).await.unwrap();
            }
            if asks {
                let refused = lane.act("a", &a, args.clone()).await.unwrap_err();
                assert!(refused.starts_with(ASK), "{guardrails} {args}: {refused}");
                assert!(
                    said(&lane).await.contains("nothing pressed"),
                    "{guardrails} {args}: reached the page"
                );
                args["ownerConfirmed"] = json!(true);
            }
            lane.act("a", &a, args.clone()).await.unwrap();
            let now = said(&lane).await;
            let landed =
                if enter { now.contains("sent the card form") } else { !now.contains("nothing pressed") };
            assert!(landed, "{guardrails} {args}: {now}");
        }
        lane.finish().await;
    }
}

/// A closed hidden page's window comes back for its client's next open, on the next page, every time and
/// across sites: the closed page blanks itself, and its blank never cuts the next page's navigation short
/// (that sends the open to a new window).
/// SR-77: the sensitive-set check (`guardrails` `light` and `full`) reads the page through the prototypes'
/// own getters and methods. Before, markup alone could silence it: a form field named `querySelector`
/// made `form.querySelector` an element, the check threw, and an act whose page cannot be read goes
/// through unasked. The page here shadows every name the check used to read, on the form and on the
/// document. The form's names are the proof: the `#next` case fails on the old script, and the Enter
/// case reads the same names. The document's names (`<img name=querySelector>`) did not reach the
/// check's isolated world in Chrome 157, so the first two cases hold on the old script too; they stay to
/// show the reads still work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn markup_that_shadows_dom_properties_cannot_silence_the_sensitive_check() {
    const ASK: &str = "Confirm first: this looks like a payment or checkout.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let a = lane.open("a", "/engine/clobber-pay").await;
    let said = async |lane: &Lane| text(&lane.snap("a", &a).await).to_owned();

    // By selector, where the page's own world sees `document.querySelector` as an <img>.
    let refused = lane.act("a", &a, json!({ "action": "click", "selector": "#pay" })).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    // By point, where it sees `document.elementFromPoint` as one.
    let snap = lane.snap("a", &a).await;
    let pay = element(&snap, "pay").unwrap();
    let refused = lane.act("a", &a, json!({ "action": "click_xy", "x": pay["x"], "y": pay["y"] })).await;
    assert!(refused.as_ref().is_err_and(|e| e.starts_with(ASK)), "{refused:?}");
    // A submit button with neutral words in a form that holds a card field, where the form's
    // `querySelector` and `querySelectorAll` are its own inputs.
    let refused = lane.act("a", &a, json!({ "action": "click", "selector": "#next" })).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    // Enter in that form's field. `fill` puts the focus there, since Enter outside a field is not in the
    // sensitive set.
    lane.act("a", &a, json!({ "action": "fill", "selector": "#number", "text": "4111" })).await.unwrap();
    let refused = lane.act("a", &a, json!({ "action": "press", "key": "Enter" })).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    assert!(said(&lane).await.contains("nothing pressed"), "a refused act reached the page");

    // What is not in the sensitive set goes through on the same page, and so does the owner's yes.
    lane.act("a", &a, json!({ "action": "click", "selector": "#plain" })).await.unwrap();
    assert!(said(&lane).await.contains("pressed plain"));
    lane.act("a", &a, json!({ "action": "click", "selector": "#pay", "ownerConfirmed": true }))
        .await
        .unwrap();
    assert!(said(&lane).await.contains("pressed pay"));
    lane.act("a", &a, json!({ "action": "fill", "selector": "#number", "text": "4242" })).await.unwrap();
    lane.act("a", &a, json!({ "action": "press", "key": "Enter", "ownerConfirmed": true })).await.unwrap();
    assert!(said(&lane).await.contains("sent the card form"));
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_window_takes_each_next_page_of_its_client() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    for n in 0..100 {
        let path = format!("/engine/basic?visit={n}");
        let url = if n % 3 == 2 { lane.fixtures.twin_url(&path) } else { lane.fixtures.url(&path) };
        let opened = lane.ok("open", json!({ "url": url }), "kept").await;
        assert_eq!(opened["url"], json!(url), "{opened}");
        lane.ok("close", json!({ "pageId": opened["pageId"] }), "kept").await;
    }
    let windows = lane.ext.ops().iter().filter(|op| *op == "createWindow").count();
    assert_eq!(windows, 1, "{:?}", lane.ext.ops());
}

/// Per-call latency, the number a latency climb is judged on. Each round is one agent's whole visit to a
/// fixture page: open, snapshot, fill, click, wait for the click's text, close. Every call is timed at the
/// client, so the HTTP hop, the bridge and Chrome are all inside the number. Two warm-up rounds are not
/// counted (the first open starts the profile's work). `PHANTAB_TEST_LATENCY_ROUNDS` sets the rounds
/// (default 3, so the normal lane run keeps the test alive cheaply). Prints one `lane3 latency` JSON line
/// with each method's median and p95 in milliseconds, and asserts nothing about speed: it is a reading.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_call_latency_of_open_snapshot_act_wait_and_close() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let rounds: usize =
        std::env::var("PHANTAB_TEST_LATENCY_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    let lane = Lane::start(&chrome).await;
    let methods = ["open", "snapshot", "act", "wait", "close"];
    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); methods.len()];

    for round in 0..rounds + 2 {
        let mut took = Vec::with_capacity(6);
        let t = Instant::now();
        let page = lane.open("lat", "/engine/basic").await;
        took.push((0, t.elapsed()));
        let t = Instant::now();
        let snap = lane.snap("lat", &page).await;
        took.push((1, t.elapsed()));
        assert!(element(&snap, "go").is_some(), "{snap}");
        let word = format!("measured {round}");
        let t = Instant::now();
        lane.act("lat", &page, json!({ "action": "fill", "selector": "#name", "text": word })).await.unwrap();
        took.push((2, t.elapsed()));
        let t = Instant::now();
        lane.act("lat", &page, json!({ "action": "click", "selector": "#go" })).await.unwrap();
        took.push((2, t.elapsed()));
        let t = Instant::now();
        lane.ok("wait", json!({ "pageId": page, "selector": "#result", "text": word }), "lat").await;
        took.push((3, t.elapsed()));
        let t = Instant::now();
        lane.ok("close", json!({ "pageId": page }), "lat").await;
        took.push((4, t.elapsed()));
        if round >= 2 {
            for (i, d) in took {
                samples[i].push(d.as_secs_f64() * 1000.0);
            }
        }
    }

    let mut out = serde_json::Map::new();
    for (name, mut s) in methods.iter().zip(samples) {
        s.sort_by(f64::total_cmp);
        let n = s.len();
        let median = if n % 2 == 0 { f64::midpoint(s[n / 2 - 1], s[n / 2]) } else { s[n / 2] };
        // Nearest rank: the smallest sample at or above 95% of them.
        let p95 = s[(n * 95).div_ceil(100) - 1];
        out.insert(
            (*name).to_owned(),
            json!({ "n": n, "median": (median * 10.0).round() / 10.0, "p95": (p95 * 10.0).round() / 10.0 }),
        );
    }
    eprintln!("lane3 latency {}", Value::Object(out));
    lane.finish().await;
}

/// A PNG's size in pixels, from its header.
fn png_size(bytes: &[u8]) -> (u32, u32) {
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"), "not a PNG");
    let be = |i: usize| u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    (be(16), be(20))
}

/// SR-88, L3: results as files. A screenshot with `path` saves the picture there at the size asked (a
/// 390-wide view, a full page taller than the view, one element in the document, in an open shadow
/// root or in a website frame) and answers the file, not the image; the view is back to its usual size
/// after each, also after one that failed. A relative path, a missing folder and an existing file
/// without `overwrite` are refused. A snapshot with `path` saves its JSON and answers the path. On a
/// page handed to the owner and scrolled partway, `selector`, `fullPage` and `width` are refused at
/// once and the scroll stays; the plain picture is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn screenshots_and_snapshots_are_saved_as_files_at_the_size_asked() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let dir = tempfile::tempdir().unwrap();
    let a = lane.open("a", "/engine/shots").await;
    let tab = lane.ext.last_window_tab();
    let framed = "document.querySelector('iframe').contentDocument?.getElementById('inframe') != null";
    assert!(
        lane.until(Duration::from_secs(15), async || lane.ext.eval(tab, framed).await == json!(true)).await
    );
    let view = async || lane.ext.eval(tab, "[innerWidth, innerHeight]").await;
    let usual = view().await;
    assert_eq!(usual, json!([1280, 900]));
    let shot = async |args: Value| {
        let mut args = args;
        args["pageId"] = json!(a);
        lane.call("screenshot", args, "a").await
    };

    // A phone-wide PNG: the file, not the image.
    let phone = dir.path().join("phone.png");
    let out = shot(json!({ "path": phone, "format": "png", "width": 390 })).await.unwrap();
    let bytes = std::fs::read(&phone).unwrap();
    assert_eq!(png_size(&bytes).0, 390, "{out}");
    assert_eq!(out.get("data"), None, "{out}");
    assert_eq!(
        out,
        json!({ "path": phone.display().to_string(), "bytes": bytes.len(), "width": 390,
                "height": png_size(&bytes).1, "mimeType": "image/png" })
    );
    assert_eq!(view().await, usual, "the view is put back");

    // The full page is taller than the view.
    let full = dir.path().join("full.png");
    let out = shot(json!({ "path": full, "fullPage": true })).await.unwrap();
    let (w, h) = png_size(&std::fs::read(&full).unwrap());
    assert!(w == 1280 && h > 3000, "{w}x{h}: {out}");
    assert_eq!(view().await, usual);

    // One element, wherever an act would find it; JPEG unless asked or the name says .png.
    for (selector, size) in [("#box", (200, 120)), ("#inshadow", (150, 80)), ("#inframe", (90, 70))] {
        let path = dir.path().join(format!("{}.jpg", &selector[1..]));
        let out = shot(json!({ "path": path, "selector": selector })).await.unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(&[0xFF, 0xD8]), "{selector}: a JPEG");
        assert_eq!(
            (&out["width"], &out["height"], &out["mimeType"]),
            (&json!(size.0), &json!(size.1), &json!("image/jpeg")),
            "{selector}: {out}"
        );
    }
    // A disabled or aria-disabled element is pictured at once: a picture does not need it enabled, so the
    // wait an act makes for that (10 s, then "disabled") is not this one's.
    for (selector, size) in [("#off", (110, 40)), ("#ariaoff", (130, 50))] {
        let path = dir.path().join(format!("{}.png", &selector[1..]));
        let asked = Instant::now();
        let out = shot(json!({ "path": path, "selector": selector })).await;
        let took = asked.elapsed();
        let out = out.unwrap_or_else(|e| panic!("{selector}: {e} (after {took:?})"));
        assert_eq!(png_size(&std::fs::read(&path).unwrap()), size, "{selector}: {out}");
        assert!(took < Duration::from_secs(3), "{selector}: took {took:?}");
    }
    // A picture that fails puts the view back too.
    let missing = shot(json!({ "selector": "#nowhere", "width": 390, "height": 844 })).await.unwrap_err();
    assert!(missing.contains("#nowhere"), "{missing}");
    assert_eq!(view().await, usual, "put back after a failure");

    // Refusals: a relative path, a folder that is not there, an existing file without overwrite.
    let relative = shot(json!({ "path": "shot.png" })).await.unwrap_err();
    assert!(relative.contains("not an absolute path"), "{relative}");
    let gone = dir.path().join("gone");
    let folder = shot(json!({ "path": gone.join("shot.png") })).await.unwrap_err();
    assert!(folder.contains(&gone.display().to_string()) && folder.contains("does not exist"), "{folder}");
    let taken = dir.path().join("taken.png");
    std::fs::write(&taken, b"old").unwrap();
    let kept = shot(json!({ "path": taken })).await.unwrap_err();
    assert!(kept.contains("already exists") && kept.contains("overwrite"), "{kept}");
    assert_eq!(std::fs::read(&taken).unwrap(), b"old");
    shot(json!({ "path": taken, "overwrite": true })).await.unwrap();
    png_size(&std::fs::read(&taken).unwrap());

    // Without path, the image comes back as before.
    let inline = shot(json!({ "width": 390 })).await.unwrap();
    assert_eq!(inline["mimeType"], json!("image/jpeg"));
    assert!(inline["data"].as_str().is_some_and(|d| d.len() > 100), "{inline}");

    // A snapshot saved to a file: the path and size, not the snapshot.
    let saved = dir.path().join("snapshot.json");
    let out = lane.ok("snapshot", json!({ "pageId": a, "path": saved }), "a").await;
    let file = std::fs::read_to_string(&saved).unwrap();
    assert_eq!(out, json!({ "pageId": a, "path": saved.display().to_string(), "bytes": file.len() }));
    let read: Value = serde_json::from_str(&file).unwrap();
    assert!(read["text"].as_str().is_some_and(|t| t.contains("Shot words")), "{file}");
    assert!(read["elements"].is_array(), "{file}");
    let again = lane.err("snapshot", json!({ "pageId": a, "path": saved }), "a").await;
    assert!(again.contains("already exists"), "{again}");

    // A page handed to the owner keeps his window as he left it, scrolled partway: no width or height
    // then, no picture of one element (it would scroll his view to it) and none of the full page (it
    // stretches his view for the capture), each refused at once with Chrome not asked. Nor a plain
    // picture: the page is detached while the owner has it (THREAT-MODEL SR-69).
    lane.ok("show", json!({ "pageId": a }), "a").await;
    lane.ext.eval(tab, "scrollTo(0, 600)").await;
    let scrolled = async || lane.ext.eval(tab, "scrollY").await;
    let at = scrolled().await;
    assert_eq!(at, json!(600));
    let unsaved = dir.path().join("held-full.png");
    for (args, named) in [
        (json!({ "selector": "#far" }), "selector"),
        (json!({ "fullPage": true, "path": unsaved }), "fullPage"),
        (json!({ "width": 390 }), "width"),
    ] {
        let asked = Instant::now();
        let out = shot(args).await;
        let (took, now) = (asked.elapsed(), scrolled().await);
        let held =
            out.err().unwrap_or_else(|| panic!("{named}: taken on a held page; scrollY {at} -> {now}"));
        assert!(held.starts_with(&format!("{named}: the owner holds this page")), "{held}");
        assert!(held.contains("his window") && held.contains("after handback"), "{held}");
        assert!(took < Duration::from_secs(3), "{named}: took {took:?}");
        assert_eq!(now, at, "{named}: his view did not move");
    }
    assert!(!unsaved.exists(), "a refused picture saves nothing");
    let plain = dir.path().join("held.png");
    let detached = shot(json!({ "path": plain })).await.unwrap_err();
    assert!(detached.contains("detached so the site sees an ordinary tab"), "{detached}");
    assert!(!plain.exists());
    assert_eq!(scrolled().await, at);
    lane.finish().await;
}

/// A PNG's pixels as RGB, any colour type Chrome or the mask writes.
fn rgb_of(bytes: &[u8]) -> (u32, u32, Vec<[u8; 3]>) {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    let samples = info.color_type.samples();
    let px = buf[..info.buffer_size()]
        .chunks(samples)
        .map(|p| match p {
            [g] | [g, _] => [*g, *g, *g],
            [r, g, b, ..] => [*r, *g, *b],
            _ => unreachable!(),
        })
        .collect();
    (info.width, info.height, px)
}

/// Pixels with any trace of the magenta canaries: red and blue both clearly above green. Nothing else
/// on the mask fixture has that hue (its greys, black, white and the cyan copy do not).
fn magenta(px: &[[u8; 3]]) -> usize {
    px.iter()
        .filter(|[r, g, b]| i32::from(*r) - i32::from(*g) > 12 && i32::from(*b) - i32::from(*g) > 12)
        .count()
}

/// Pixels of the cyan copy no selector matches.
fn cyan(px: &[[u8; 3]]) -> usize {
    px.iter().filter(|[r, g, b]| *r < 60 && *g > 200 && *b > 200).count()
}

/// The magenta canaries' selectors on `/engine/mask`, and how many elements each matches: three
/// inputs and a card in each of the two frames, then one of each other kind.
const CANARIES: [&str; 12] = [
    ".card",
    ".holder",
    "#over",
    "#after",
    ".card-in-shadow",
    "#slotted",
    "#far",
    ".bar-card",
    ".grown",
    ".initial",
    ".first",
    ".gen",
];
const MATCHED: [u64; 12] = [5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];

/// SR-95, L3: masks. On a page of magenta canaries made up for the test (repeated inputs holding one
/// number, text whose shadow and outline reach past its box with an SVG icon in it, overflowing text,
/// a `::after`, an open shadow root, a slotted child, a same-site and a cross-site frame, a
/// `::first-letter` with a shadow of its own, a span and a `::before` its paragraph's `::first-line`
/// shadows, a shadow a zoom and a scale draw three times as far, one below the fold and one in a fixed bar; an unmasked
/// SVG chart with a shadowed label beside them), a
/// masked picture holds not one magenta pixel: of the view, scrolled, of the full page,
/// of one element, inline and as a file, while the unmasked picture shows them. The cyan copy of the
/// number that no selector names is pictured as it was. A page that will not hold still (moving,
/// replaced, moved and back between frames, animated) or cannot be measured (a filter, a frame that
/// is not a website or is turned, a positioned `::after`, an outside list marker of its own, a shadow
/// turned in 3D, in an SVG's `foreignObject` or on a zoomed `::after`, too large) is refused with no
/// file written and no picture returned (one that is reports the magenta it shows),
/// an existing one left as it was, and no canary or selector in the refusal. `scale` 1 pictures an
/// agent's page; 1.5 a tab of the owner's on a screen of that scale, attached.
async fn masks_hide_every_match_and_nothing_else(lane: &Lane, scale: f64) {
    let dir = tempfile::tempdir().unwrap();
    let agents = (scale - 1.0).abs() < f64::EPSILON;
    let open = async |variant: &str| {
        let path = format!("/engine/mask{variant}");
        let (a, tab) = if agents {
            (lane.open("a", &path).await, lane.ext.last_window_tab())
        } else {
            (String::new(), lane.ext.open_owner_tab(&lane.fixtures.url(&path)).await)
        };
        // Each frame, told apart by its own window and site, says its card is drawn, on this tab's page of
        // this variant: the page asks again on every call, so no early, repeated or late word miscounts.
        let drawn = |s: &Value| {
            s["page"] == json!(path)
                && ["same", "cross"].iter().all(|f| {
                    let f = &s["frames"][f];
                    f["path"] == json!("/engine/mask-frame")
                        && f["drawn"] == json!(true)
                        && f["w"].as_f64().is_some_and(|w| w > 0.0)
                        && f["h"].as_f64().is_some_and(|h| h > 0.0)
                })
        };
        let mut last = Value::Null;
        let ready = lane
            .until(Duration::from_secs(15), async || {
                last = lane
                    .ext
                    .eval(tab, "typeof maskFrames === 'function' ? maskFrames() : {page: location.pathname + location.search}")
                    .await;
                drawn(&last)
            })
            .await;
        assert!(
            ready,
            "both frames draw their cards: variant {variant:?}, scale {scale}, tab {tab}, last {last}"
        );
        if agents {
            return (a, tab);
        }
        let attached = lane.ok("attach", json!({ "tabId": tab.to_string() }), "a").await;
        (attached["pageId"].as_str().unwrap().to_owned(), tab)
    };
    let (a, tab) = open("").await;
    let dpr = lane.ext.eval(tab, "devicePixelRatio").await;
    assert!(dpr.as_f64().is_some_and(|d| (d - scale).abs() < 1e-3), "devicePixelRatio {dpr}, not {scale}");
    let view = async || lane.ext.eval(tab, "[innerWidth, innerHeight, devicePixelRatio]").await;
    let usual = view().await;
    let shot = async |page: &str, method: &str, args: Value| {
        let mut args = args;
        args["pageId"] = json!(page);
        lane.call(method, args, "a").await
    };
    let pixels = |out: &Value| {
        let data = out["data"].as_str().unwrap_or_else(|| panic!("no picture: {out}"));
        rgb_of(&base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data).unwrap())
    };
    let all = json!(CANARIES);

    // The unmasked picture shows the canaries and the copy.
    let (w, h, plain) = pixels(&shot(&a, "screenshot", json!({ "format": "png" })).await.unwrap());
    let copy = cyan(&plain);
    assert!(
        magenta(&plain) > 2000 && copy > 200,
        "control {w}x{h}: {} magenta, {copy} cyan",
        magenta(&plain)
    );

    // The view, inline: the same size, no magenta, the copy kept, and the counts.
    let out = shot(&a, "screenshot_masked", json!({ "mask": all })).await.unwrap();
    assert_eq!(out["masked"], json!(MATCHED), "{}", out["masked"]);
    assert_eq!(out["mimeType"], json!("image/png"));
    let (mw, mh, masked) = pixels(&out);
    assert_eq!((mw, mh), (w, h));
    assert_eq!(magenta(&masked), 0, "view at {scale}");
    assert!(cyan(&masked) * 100 >= copy * 95, "the copy: {} of {copy}", cyan(&masked));

    // Only what is named is hidden: with the cards alone, the other canaries stay, and so does the copy.
    let (_, _, cards) = pixels(&shot(&a, "screenshot_masked", json!({ "mask": [".card"] })).await.unwrap());
    assert!(magenta(&cards) > 500 && magenta(&cards) < magenta(&plain), "{}", magenta(&cards));
    assert!(cyan(&cards) * 100 >= copy * 95);

    // Scrolled to the bottom: the far canary and the fixed bar.
    lane.ext.eval(tab, "scrollTo(0, document.body.scrollHeight)").await;
    let (_, _, bottom) = pixels(&shot(&a, "screenshot", json!({ "format": "png" })).await.unwrap());
    assert!(magenta(&bottom) > 100, "control at the bottom: {}", magenta(&bottom));
    let (_, _, bottom) = pixels(&shot(&a, "screenshot_masked", json!({ "mask": all })).await.unwrap());
    assert_eq!(magenta(&bottom), 0, "scrolled at {scale}");
    lane.ext.eval(tab, "scrollTo(0, 0)").await;

    // The full page, as a file: taller than the view, nothing magenta, the view put back.
    let full = dir.path().join("full.png");
    let out =
        shot(&a, "screenshot_masked", json!({ "mask": all, "fullPage": true, "path": full })).await.unwrap();
    assert_eq!(out["masked"], json!(MATCHED), "{out}");
    let (fw, fh, page) = rgb_of(&std::fs::read(&full).unwrap());
    assert!(fh > 2400 && (&out["width"], &out["height"]) == (&json!(fw), &json!(fh)), "{fw}x{fh}: {out}");
    assert_eq!(magenta(&page), 0, "full page at {scale}");
    // A full page is pictured at scale 1, so the copy has fewer pixels on a scaled screen, and its
    // edges blend differently there.
    let expected =
        f64::from(u32::try_from(copy).unwrap()) * if agents { 0.95 } else { 0.85 / (scale * scale) };
    let kept = f64::from(u32::try_from(cyan(&page)).unwrap());
    assert!(kept >= expected, "the copy on the full page: {kept} of {expected}");
    assert_eq!(view().await, usual, "the view is put back");

    // One element: the section with most canaries, and a frame, each at its size.
    for selector in ["section", "#cross"] {
        let out = shot(&a, "screenshot_masked", json!({ "mask": all, "selector": selector })).await.unwrap();
        let (width, height, part) = pixels(&out);
        let size = lane
            .ext
            .eval(
                tab,
                &format!(
                    "(r => [r.width, r.height])(document.querySelector('{selector}').getBoundingClientRect())"
                ),
            )
            .await;
        let css_side = |i: usize| size[i].as_f64().unwrap() * scale;
        assert!(
            (f64::from(width) - css_side(0)).abs() <= 2.0 && (f64::from(height) - css_side(1)).abs() <= 2.0,
            "{selector}: {width}x{height} for {size}"
        );
        assert_eq!(magenta(&part), 0, "{selector} at {scale}");
    }
    // One larger than the view is refused: take the full page.
    let tall = dir.path().join("tall.png");
    let e = shot(&a, "screenshot_masked", json!({ "mask": all, "selector": "#tall", "path": tall }))
        .await
        .unwrap_err();
    assert!(e.contains("fits in the view") && e.contains("Nothing was saved"), "{e}");
    assert!(!tall.exists());

    // Pages the mask refuses. Each leaves no new file, an existing one as it was, and names no canary
    // or selector.
    let kept = dir.path().join("kept.png");
    std::fs::write(&kept, b"old").unwrap();
    for (variant, args, said) in [
        ("move", json!({}), "kept changing"),
        ("replace", json!({}), "kept changing"),
        ("flip", json!({}), "kept changing"),
        ("slide", json!({}), "kept changing"),
        ("filter", json!({}), "filter or reflection"),
        ("srcdoc", json!({}), "not a website"),
        ("pseudo", json!({}), "::before or ::after"),
        ("turned", json!({}), "moved or turned"),
        ("marker", json!({}), "marker of its own"),
        ("tilted", json!({}), "turned in 3D"),
        ("svg", json!({}), "in an SVG"),
        ("zoomed", json!({}), "zoom of its own"),
        ("huge", json!({ "fullPage": true }), "too large to mask"),
    ] {
        let (b, _) = open(&format!("?v={variant}")).await;
        let fresh = dir.path().join(format!("{variant}.png"));
        for path in [None, Some(&fresh), Some(&kept)] {
            let mut args = args.clone();
            args["mask"] = all.clone();
            if let Some(p) = path {
                args["path"] = json!(p);
                args["overwrite"] = json!(true);
            }
            let asked = Instant::now();
            let e = match shot(&b, "screenshot_masked", args).await {
                Ok(out) => {
                    let shown = path.map_or_else(
                        || magenta(&pixels(&out).2),
                        |p| magenta(&rgb_of(&std::fs::read(p).unwrap()).2),
                    );
                    panic!("{variant}: pictured with {shown} magenta pixels: {}", out["masked"]);
                }
                Err(e) => e,
            };
            assert!(e.contains(said) && e.contains("Nothing was saved or returned"), "{variant}: {e}");
            assert!(!e.contains("CANARY") && !CANARIES.iter().any(|c| e.contains(c)), "{variant}: {e}");
            assert!(asked.elapsed() < Duration::from_secs(20), "{variant}: {:?}", asked.elapsed());
        }
        assert!(!fresh.exists(), "{variant}: no file");
        assert_eq!(std::fs::read(&kept).unwrap(), b"old", "{variant}: the existing file is as it was");
        assert_eq!(view().await, usual, "{variant}: the view is put back");
    }
    // The huge page's view is masked as any other.
    let (b, _) = open("?v=huge").await;
    let (_, _, huge) = pixels(&shot(&b, "screenshot_masked", json!({ "mask": all })).await.unwrap());
    assert_eq!(magenta(&huge), 0);
    // A frame that is not read is refused only where the picture shows it: below the fold, not for the
    // view, but for the full page.
    let (b, _) = open("?v=below").await;
    let (_, _, below) = pixels(&shot(&b, "screenshot_masked", json!({ "mask": all })).await.unwrap());
    assert_eq!(magenta(&below), 0);
    let e = shot(&b, "screenshot_masked", json!({ "mask": all, "fullPage": true })).await.unwrap_err();
    assert!(e.contains("not a website"), "{e}");
    assert_eq!(view().await, usual);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn masks_hide_every_match_and_nothing_else_at_scale_1() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    masks_hide_every_match_and_nothing_else(&lane, 1.0).await;
    lane.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn masks_hide_every_match_and_nothing_else_at_scale_1_5() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_scaled(&chrome).await;
    masks_hide_every_match_and_nothing_else(&lane, 1.5).await;
    lane.finish().await;
}

/// Phase 4 proof 1: `hover` and `hover_xy` open a menu that opens only on hover (CSS `:hover`), and its
/// item then shows in the snapshot. Moving the mouse away closes it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hover_and_hover_xy_open_a_menu_that_opens_on_hover() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let a = lane.open("a", "/engine/hover").await;
    let snap = lane.snap("a", &a).await;
    assert!(element(&snap, "sign-out").is_none(), "closed before the hover: {snap}");
    let account = element(&snap, "account").unwrap().clone();
    lane.act("a", &a, json!({ "action": "hover", "selector": "#account" })).await.unwrap();
    let snap = lane.snap("a", &a).await;
    assert!(element(&snap, "sign-out").is_some(), "open after hover: {snap}");
    lane.act("a", &a, json!({ "action": "hover_xy", "x": 700, "y": 500 })).await.unwrap();
    let snap = lane.snap("a", &a).await;
    assert!(element(&snap, "sign-out").is_none(), "closed once the mouse left: {snap}");
    lane.act("a", &a, json!({ "action": "hover_xy", "x": account["x"], "y": account["y"] })).await.unwrap();
    let snap = lane.snap("a", &a).await;
    assert!(element(&snap, "sign-out").is_some(), "open after hover_xy: {snap}");
    lane.finish().await;
}

/// A selector click in a hidden agent window is a person's press, as everywhere else: the pointer moves
/// there, presses and releases, so the page gets trusted events at the element's point. It was once a
/// DOM `click()` there, a lone untrusted click at 0,0 with no pointer events, which sites' bot checks
/// score: Amazon gated the owner's account pages after a run of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_selector_click_in_a_hidden_window_is_a_persons_press() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let a = lane.open("a", "/engine/press").await;
    let snap = lane.snap("a", &a).await;
    assert_eq!(snap["mode"], json!("shared-hidden"), "{snap}");
    lane.act("a", &a, json!({ "action": "click", "selector": "#b" })).await.unwrap();
    let snap = lane.snap("a", &a).await;
    let said = text(&snap);
    for seen in [
        "pointermove:true",
        "pointerdown:true",
        "mousedown:true",
        "pointerup:true",
        "mouseup:true",
        "click:true@point detail 1",
    ] {
        assert!(said.contains(seen), "{seen} missing: {said}");
    }
    lane.finish().await;
}

/// Phase 4 proof 2: `drag` moves a list's first item below its second, and `drag_xy` does the same by
/// points. The list sorts on mouse events, as many list widgets do. An HTML5 drag-and-drop list
/// (`draggable`, `dragstart`/`drop`) sorts the same way: Chrome starts an HTML5 drag from the same
/// mouse events.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drag_and_drag_xy_sort_a_list() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let a = lane.open("a", "/engine/drag").await;
    assert!(text(&lane.snap("a", &a).await).contains("order: First, Second, Third"));
    lane.act("a", &a, json!({ "action": "drag", "selector": "#first", "to": "#second" })).await.unwrap();
    let snap = lane.snap("a", &a).await;
    assert!(text(&snap).contains("order: Second, First, Third"), "{snap}");
    // A list item is no control, so the snapshot gives it no point. The fixture's rows are fixed: 42 px
    // tall from y 8, 4 px apart, so the third row's middle is at y 121 and the first's at y 29.
    let by_point = json!({ "action": "drag_xy", "x": 100, "y": 121, "toX": 100, "toY": 29 });
    lane.act("a", &a, by_point).await.unwrap();
    let snap = lane.snap("a", &a).await;
    assert!(text(&snap).contains("order: Second, Third, First"), "{snap}");

    let h = lane.open("a", "/engine/drag-html5").await;
    lane.act("a", &h, json!({ "action": "drag", "selector": "#first", "to": "#second" })).await.unwrap();
    let seen = text(&lane.snap("a", &h).await).to_owned();
    assert!(
        seen.contains("order: Second, First, Third") && seen.contains("dragstart, dragover, drop"),
        "{seen}"
    );
    lane.finish().await;
}

/// A `drag` by selector presses and releases at points, and a mouse event goes to whatever is on top
/// there. Each end is checked as a click's point is, before the first mouse event, so a clear submit
/// button laid over the whole list, or over the drop item alone, takes no press, no drop and no click:
/// the drag is refused as covered, naming its end, the form is not sent and the page gets no mouse event
/// at all. The refusal is the drag's own: nothing was pressed, and `drag_xy` drags between two points.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drag_onto_a_covered_list_is_refused_before_any_mouse_event() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    for guardrails in ["parity", "light"] {
        let lane = Lane::start_with(&chrome, guardrails).await;
        for (page, end) in [
            ("/engine/drag-covered", "from end (#first)"),
            ("/engine/drag-covered?over=drop", "to end (#second)"),
        ] {
            let a = lane.open("a", page).await;
            let drag = json!({ "action": "drag", "selector": "#first", "to": "#second" });
            let refused = lane.act("a", &a, drag).await.unwrap_err();
            assert!(
                refused.starts_with("Element is covered at its click point by <button#send>")
                    && refused.contains(&format!("That is the drag's {end}, so nothing was pressed."))
                    && refused.contains("use drag_xy to drag between two points on purpose")
                    && !refused.contains("click_xy")
                    && !refused.contains("the click was not sent"),
                "{guardrails} {page}: {refused}"
            );
            let seen = text(&lane.snap("a", &a).await).to_owned();
            assert!(seen.contains("not sent") && seen.contains("mouse: none"), "{guardrails} {page}: {seen}");
        }
        lane.finish().await;
    }
}

/// The page's own handlers run as the pointer arrives at the drag's start, before anything is pressed,
/// so a page can slide an overlay in then. A drag checks both its ends again once the pointer is there
/// and the page has had a frame, as a click checks its point, and presses only after that: a clear
/// submit button shown on the first `mousemove`, over the whole view or over the drop item alone, is
/// seen, the drag is refused naming that end, the form is not sent and the page saw the arrival move
/// but no press, no release and no click. Over the whole view the button covers both ends, and `to` is
/// checked first once the pointer is there, so that refusal names `to`; the start covered on arrival is
/// `a_drag_checks_its_start_last_so_a_page_holding_the_drop_check_open_gets_no_press`'s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drag_whose_page_covers_an_end_as_the_pointer_arrives_presses_nothing() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let cases = [
        ("/engine/drag-covered?later=1", "to end (#second)"),
        ("/engine/drag-covered?over=drop&later=1", "to end (#second)"),
    ];
    for (page, end) in cases {
        let a = lane.open("a", page).await;
        let drag = json!({ "action": "drag", "selector": "#first", "to": "#second" });
        let refused = lane.act("a", &a, drag).await.unwrap_err();
        assert!(
            refused.starts_with("Element is covered at its click point by <button#send>")
                && refused.contains(&format!("That is the drag's {end}, covered once the pointer"))
                && refused.contains("the pointer moved there, and nothing was pressed")
                && refused.contains("use drag_xy to drag between two points on purpose"),
            "{page}: {refused}"
        );
        let seen = text(&lane.snap("a", &a).await).to_owned();
        assert!(seen.contains("not sent") && seen.contains("mouse: mousemove"), "{page}: {seen}");
        assert!(
            !seen.contains("mousedown") && !seen.contains("mouseup") && !seen.contains("click"),
            "{page}: {seen}"
        );
    }
    lane.finish().await;
}

/// A page can hold one end's check open (a covered end is retried) and change the other end meanwhile,
/// so the press must follow a check of its own point: once the pointer arrives, a drag checks `to`, then
/// `from`, and presses. The page covers the drop item with something clear for 600 ms on the arrival
/// `mousemove` and lays the submit button over the start at 300 ms, where it stays. `from` is checked
/// only after `to` passes, finds the button, and the drag is refused naming its start; the press never
/// reaches the button. The timings: the 300 ms between the button and the cover going are ordered by the
/// page's own timers, so a slow machine cannot swap them, and the 600 ms cover leaves `to`'s check 400 ms
/// inside the 1 s covered grace, so a slow check is not refused at `to` instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drag_checks_its_start_last_so_a_page_holding_the_drop_check_open_gets_no_press() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let page = "/engine/drag-covered?slide=1";
    let a = lane.open("a", page).await;
    let drag = json!({ "action": "drag", "selector": "#first", "to": "#second" });
    let refused = lane.act("a", &a, drag).await.unwrap_err();
    assert!(
        refused.starts_with("Element is covered at its click point by <button#send>")
            && refused.contains("That is the drag's from end (#first), covered once the pointer")
            && refused.contains("the pointer moved there, and nothing was pressed")
            && refused.contains("use drag_xy to drag between two points on purpose")
            && !refused.contains("click_xy"),
        "{page}: {refused}"
    );
    let seen = text(&lane.snap("a", &a).await).to_owned();
    assert!(seen.contains("not sent") && seen.contains("mouse: mousemove"), "{page}: {seen}");
    assert!(
        !seen.contains("mousedown") && !seen.contains("mouseup") && !seen.contains("click"),
        "{page}: {seen}"
    );
    lane.finish().await;
}

/// Phase 4 proof 3: `upload` sets a file input's files, and the page shows each file's name and size, on
/// the page and in another site's frame. A relative path, a missing file, a folder and an element that is
/// not a file input are each refused, saying which, and the page is left as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upload_sets_a_file_input_and_refuses_what_it_cannot_send() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let dir = lane.rt.path().join("to-send");
    std::fs::create_dir_all(&dir).unwrap();
    let (report, notes) = (dir.join("report.txt"), dir.join("notes.txt"));
    std::fs::write(&report, "twelve bytes").unwrap();
    std::fs::write(&notes, "five!").unwrap();
    let upload =
        |selector: &str, files: Value| json!({ "action": "upload", "selector": selector, "files": files });

    let a = lane.open("a", "/engine/upload").await;
    for (args, wants) in [
        (upload("#file", json!(["report.txt"])), "upload: \"report.txt\" is not an absolute path."),
        (upload("#file", json!([dir.join("absent.txt")])), "\" does not exist."),
        (upload("#file", json!([dir])), "\" is not a file."),
        (upload("#name", json!([report])), "upload: #name is not a file input (<input type=file>)"),
        (upload("#file", json!([report, notes])), "upload: #file "),
        (upload("#file", json!([7])), "upload: each file must be a path, as text."),
    ] {
        let refused = lane.act("a", &a, args.clone()).await.unwrap_err();
        assert!(refused.contains(wants), "{args}: {refused}");
    }
    assert!(text(&lane.snap("a", &a).await).contains("no file chosen"), "a refused upload reached the page");
    lane.act("a", &a, upload("#file", json!([report]))).await.unwrap();
    assert!(text(&lane.snap("a", &a).await).contains("chose report.txt (12 bytes)"));
    lane.act("a", &a, upload("#files", json!([report, notes]))).await.unwrap();
    let shown = text(&lane.snap("a", &a).await).to_owned();
    assert!(shown.contains("chose report.txt (12 bytes); chose notes.txt (5 bytes)"), "{shown}");

    let f = lane.open("a", "/engine/upload-frame").await;
    let mut seen = String::new();
    assert!(
        lane.until(Duration::from_secs(10), async || {
            seen = lane.snap("a", &f).await.to_string();
            seen.contains("no file chosen")
        })
        .await,
        "the frame loads: {seen}"
    );
    lane.act("a", &f, upload("#file", json!([report]))).await.unwrap();
    let snap = lane.snap("a", &f).await;
    assert!(snap.to_string().contains("chose report.txt (12 bytes)"), "{snap}");
    lane.finish().await;
}

/// Phase 4 proof 4, on a hidden workspace page (the extension answers its dialogs) and on an
/// isolated headless one (phantab answers them): without a `dialog` step a confirm is dismissed, and
/// the click's result reports it with its message. `["dialog", "accept"]` before the click accepts it,
/// once: the next confirm is dismissed again. `["dialog", "accept", text]` answers a prompt with text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dialog_step_answers_the_next_dialog_once_and_every_dialog_is_reported() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let isolated = json!({ "url": lane.fixtures.url("/engine/dialogs"), "mode": "isolated-headless" });
    let isolated = lane.ok("open", isolated, "a").await;
    let pages = [lane.open("a", "/engine/dialogs").await, isolated["pageId"].as_str().unwrap().to_owned()];
    for p in &pages {
        let said = async || text(&lane.snap("a", p).await).to_owned();
        let click =
            async |id: &str| lane.act("a", p, json!({ "action": "click", "selector": id })).await.unwrap();
        let reported = |r: &Value, kind: &str, message: &str, answer: &str| {
            assert_eq!(
                r["dialogs"],
                json!([{ "type": kind, "message": message, "answer": answer }]),
                "{p}: {r}"
            );
        };
        let r = click("#ask").await;
        assert!(said().await.contains("false"), "{p}: dismissed by default");
        reported(&r, "confirm", "Delete it?", "dismissed");
        lane.act("a", p, json!({ "action": "dialog", "answer": "accept" })).await.unwrap();
        let r = click("#ask").await;
        assert!(said().await.contains("true"), "{p}: accepted");
        reported(&r, "confirm", "Delete it?", "accepted");
        let r = click("#ask").await;
        assert!(said().await.contains("false"), "{p}: the answer is used once");
        reported(&r, "confirm", "Delete it?", "dismissed");
        lane.act("a", p, json!({ "action": "dialog", "answer": "accept", "text": "Ada" })).await.unwrap();
        let r = click("#name").await;
        assert!(said().await.contains("name Ada"), "{p}: the prompt's text");
        reported(&r, "prompt", "Your name?", "accepted");
        click("#name").await;
        assert!(said().await.contains("no name"), "{p}: a prompt is dismissed by default");
        lane.act("a", p, json!({ "action": "dialog", "answer": "dismiss" })).await.unwrap();
        let r = click("#tell").await;
        assert!(said().await.contains("told"), "{p}");
        reported(&r, "alert", "Saved", "dismissed");
    }
    lane.finish().await;
}

/// Phase 4 proof 5: `back`, `forward` and `reload` move through the tab's history; a reload resets the
/// page's in-memory counter. `back` on a tab with no earlier website page is an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn back_forward_and_reload_move_through_the_tabs_history() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let a = lane.open("a", "/engine/history").await;
    let title = async || lane.snap("a", &a).await["title"].as_str().unwrap_or_default().to_owned();
    let step = async |action: &str| lane.act("a", &a, json!({ "action": action })).await;
    let refused = step("back").await.unwrap_err();
    assert_eq!(refused, "Nothing to go back to: this tab has no earlier website page.");
    let refused = step("forward").await.unwrap_err();
    assert_eq!(refused, "Nothing to go forward to: this tab has no later website page.");

    lane.act("a", &a, json!({ "action": "click", "selector": "#more" })).await.unwrap();
    lane.act("a", &a, json!({ "action": "click", "selector": "#more" })).await.unwrap();
    assert!(text(&lane.snap("a", &a).await).contains("count 2"));
    step("reload").await.unwrap();
    assert!(text(&lane.snap("a", &a).await).contains("count 0"), "a reload resets the counter");

    lane.act("a", &a, json!({ "action": "click", "selector": "#on" })).await.unwrap();
    assert!(lane.until(Duration::from_secs(10), async || title().await == "Browser fixture").await);
    step("back").await.unwrap();
    assert_eq!(title().await, "History fixture");
    step("forward").await.unwrap();
    assert_eq!(title().await, "Browser fixture");
    step("back").await.unwrap();
    assert_eq!(title().await, "History fixture");
    lane.finish().await;
}

/// Phase 4 proof 5 under `light`: `reload`, `back` or `forward` onto a page a form sent may send the
/// form again, so each is asked about first; a move onto any other page is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moving_onto_a_page_a_form_sent_is_asked_about_first() {
    const ASK: &str = "Confirm first: this loads a page a form sent";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "light").await;
    let a = lane.open("a", "/engine/resend").await;
    let step = async |action: &str, confirmed: bool| {
        lane.act("a", &a, json!({ "action": action, "ownerConfirmed": confirmed })).await
    };
    let title = async || lane.snap("a", &a).await["title"].as_str().unwrap_or_default().to_owned();
    lane.act("a", &a, json!({ "action": "click", "selector": "#send", "ownerConfirmed": true }))
        .await
        .unwrap();
    assert!(lane.until(Duration::from_secs(10), async || title().await != "A form that posts").await);
    let sent = lane.fixtures.posts().len();
    assert_eq!(sent, 1, "the form was sent once");
    let refused = step("reload", false).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    step("back", false).await.unwrap();
    assert_eq!(title().await, "A form that posts");
    let refused = step("forward", false).await.unwrap_err();
    assert!(refused.starts_with(ASK), "{refused}");
    step("reload", false).await.unwrap();
    assert_eq!(lane.fixtures.posts().len(), sent, "no refused move sent the form");
    step("forward", true).await.unwrap();
    eprintln!("lane3 posts after a confirmed forward onto the sent page: {}", lane.fixtures.posts().len());
    lane.finish().await;
}

/// Phase 4 proof 6: `["press", "Control+A"]` selects a field's text, so the typing after it replaces it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_combination_selects_all_and_typing_replaces_it() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let a = lane.open("a", "/engine/basic").await;
    lane.act("a", &a, json!({ "action": "fill", "selector": "#name", "text": "the old text" }))
        .await
        .unwrap();
    lane.act("a", &a, json!({ "action": "press", "key": "Control+A" })).await.unwrap();
    lane.act("a", &a, json!({ "action": "type", "text": "new" })).await.unwrap();
    lane.act("a", &a, json!({ "action": "click", "selector": "#go" })).await.unwrap();
    let shown = text(&lane.snap("a", &a).await).to_owned();
    assert!(shown.contains("new") && !shown.contains("old text"), "{shown}");
    lane.finish().await;
}

/// Phase 4 proof 7: a page handed to the owner refuses every step phase 4 added, the owner's yes or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handed_over_page_refuses_every_new_step() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let file = lane.rt.path().join("report.txt");
    std::fs::write(&file, "twelve bytes").unwrap();
    let a = lane.open("a", "/engine/upload").await;
    lane.ok("show", json!({ "pageId": a }), "a").await;
    for mut args in [
        json!({ "action": "hover", "selector": "#file" }),
        json!({ "action": "hover_xy", "x": 10, "y": 10 }),
        json!({ "action": "drag", "selector": "#file", "to": "#name" }),
        json!({ "action": "drag_xy", "x": 10, "y": 10, "toX": 20, "toY": 20 }),
        json!({ "action": "upload", "selector": "#file", "files": [file] }),
        json!({ "action": "dialog", "answer": "accept" }),
        json!({ "action": "dialog", "answer": "dismiss" }),
        json!({ "action": "back" }),
        json!({ "action": "forward" }),
        json!({ "action": "reload" }),
        json!({ "action": "press", "key": "Control+A" }),
    ] {
        for confirmed in [false, true] {
            args["ownerConfirmed"] = json!(confirmed);
            let refused = lane.act("a", &a, args.clone()).await.unwrap_err();
            assert!(refused.contains("handed to the owner"), "{args}: {refused}");
        }
    }
    lane.finish().await;
}

/// Phase 4 proof 8: under `light` and `full` every upload and every dialog accept is asked about first,
/// and goes through with the owner's yes; a dismiss is not asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_guardrails_on_uploads_and_dialog_accepts_are_asked_about_first() {
    const SENDS: &str = "Confirm first: this sends a file from this computer to the site.";
    const ACCEPTS: &str = "Confirm first: this accepts the page's next dialog";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    for guardrails in ["light", "full"] {
        let lane = Lane::start_with(&chrome, guardrails).await;
        let file = lane.rt.path().join("report.txt");
        std::fs::write(&file, "twelve bytes").unwrap();
        let a = lane.open("a", "/engine/upload").await;
        let upload = |confirmed: bool| json!({ "action": "upload", "selector": "#file", "files": [file], "ownerConfirmed": confirmed });
        let refused = lane.act("a", &a, upload(false)).await.unwrap_err();
        assert!(refused.starts_with(SENDS), "{guardrails}: {refused}");
        assert!(text(&lane.snap("a", &a).await).contains("no file chosen"), "{guardrails}");
        lane.act("a", &a, upload(true)).await.unwrap();
        assert!(text(&lane.snap("a", &a).await).contains("chose report.txt (12 bytes)"), "{guardrails}");

        let d = lane.open("a", "/engine/dialogs").await;
        let refused = lane.act("a", &d, json!({ "action": "dialog", "answer": "accept" })).await.unwrap_err();
        assert!(refused.starts_with(ACCEPTS), "{guardrails}: {refused}");
        lane.act("a", &d, json!({ "action": "click", "selector": "#ask" })).await.unwrap();
        assert!(
            text(&lane.snap("a", &d).await).contains("false"),
            "{guardrails}: the refused accept set nothing"
        );
        lane.act("a", &d, json!({ "action": "dialog", "answer": "dismiss" })).await.unwrap();
        let accept = json!({ "action": "dialog", "answer": "accept", "ownerConfirmed": true });
        lane.act("a", &d, accept).await.unwrap();
        lane.act("a", &d, json!({ "action": "click", "selector": "#ask" })).await.unwrap();
        assert!(text(&lane.snap("a", &d).await).contains("true"), "{guardrails}");
        lane.finish().await;
    }
}

/// THREAT-MODEL SR-90's lane 3 proof, and phase 5 proof 1: `engine/devtools` logs an error and a
/// warning, throws, fails two requests and is sent an httpOnly cookie that a later request carries back
/// with an `Authorization` header. The console gives the error, the warning and the exception; the
/// network lists the failed requests first; a request's detail has neither header; evaluate reads a page
/// object. Neither the cookie's value nor the header's is in any answer or saved file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn developer_tools_read_the_console_and_network_and_run_scripts() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let a = lane.open("a", "/engine/devtools").await;
    let mut said: Vec<String> = Vec::new();
    // The first call on a page starts its recording, and says so; the next one does not.
    let first = lane.ok("console", json!({ "pageId": a }), "a").await;
    assert!(first["recording"].as_str().unwrap().starts_with("Recording started now"), "{first}");
    let first = lane.ok("network", json!({ "pageId": a }), "a").await;
    assert!(first["recording"].as_str().unwrap().starts_with("Recording started now"), "{first}");
    assert_eq!(first["requests"], json!([]), "nothing from before the recording: {first}");
    let again = lane.ok("console", json!({ "pageId": a }), "a").await;
    assert!(again.get("recording").is_none(), "{again}");

    lane.act("a", &a, json!({ "action": "reload" })).await.unwrap();
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    let console = async || lane.ok("console", json!({ "pageId": a }), "a").await;
    let has = |c: &Value, level: &str, text: &str| {
        c["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["level"] == json!(level) && m["text"].as_str().unwrap().contains(text))
    };
    assert!(
        lane.until(Duration::from_secs(10), async || has(
            &console().await,
            "exception",
            "an uncaught exception"
        ))
        .await
    );
    let c = console().await;
    said.push(c.to_string());
    assert!(has(&c, "error", "devtools fixture: an error was logged"), "{c}");
    assert!(has(&c, "warning", "devtools fixture: a warning was logged"), "{c}");
    assert!(!c.to_string().contains("a plain log"), "a plain log is not kept: {c}");

    let n = lane.ok("network", json!({ "pageId": a }), "a").await;
    said.push(n.to_string());
    let requests = n["requests"].as_array().unwrap();
    let failed = |q: &Value| q.get("failed").is_some() || q["status"].as_u64().is_some_and(|s| s >= 400);
    let first_ok = requests.iter().position(|q| !failed(q)).unwrap();
    assert!(requests[first_ok..].iter().all(|q| !failed(q)), "failed ones first: {n}");
    let url = |q: &Value| q["url"].as_str().unwrap_or_default().to_owned();
    assert!(
        requests[..first_ok]
            .iter()
            .any(|q| url(q).ends_with("/status?code=500") && q["status"] == json!(500)),
        "{n}"
    );
    assert!(
        requests[..first_ok]
            .iter()
            .any(|q| url(q).starts_with("http://127.0.0.1:1/") && q["failed"].is_string()),
        "{n}"
    );
    let id_of = |end: &str| {
        requests.iter().find(|q| url(q).ends_with(end)).unwrap()["id"].as_str().unwrap().to_owned()
    };

    // The cookie went out and came back, and the header with it: the site saw both.
    let seen = lane.fixtures.requests();
    let check = seen.iter().find(|r| r.path == "/cookie/check").unwrap();
    let header =
        |n: &str| check.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
    assert!(header("cookie").contains(phantab_testkit::DEVTOOLS_COOKIE), "the cookie was sent");
    assert!(header("authorization").contains(phantab_testkit::DEVTOOLS_TOKEN), "the header was sent");
    for (end, body) in [("/cookie/set", "set"), ("/cookie/check", "cookie sent, authorization sent")] {
        let d = lane.ok("network", json!({ "pageId": a, "id": id_of(end) }), "a").await;
        said.push(d.to_string());
        assert_eq!(d["body"], json!(body), "{d}");
        for headers in [&d["requestHeaders"], &d["responseHeaders"]] {
            let names: Vec<String> =
                headers.as_object().unwrap().keys().map(|k| k.to_ascii_lowercase()).collect();
            assert!(
                !names.iter().any(|k| ["cookie", "set-cookie", "authorization", "proxy-authorization"]
                    .contains(&k.as_str())),
                "{d}"
            );
        }
    }
    let doc = lane.ok("network", json!({ "pageId": a, "id": id_of("/engine/devtools") }), "a").await;
    said.push(doc.to_string());
    assert!(doc["body"].as_str().unwrap().contains("Developer tools"), "the page's own source: {doc}");
    let only = lane.ok("network", json!({ "pageId": a, "filter": "/cookie/" }), "a").await;
    assert_eq!(only["requests"].as_array().unwrap().len(), 2, "{only}");
    let unknown = lane.err("network", json!({ "pageId": a, "id": "no-such-request" }), "a").await;
    assert!(unknown.starts_with("No request no-such-request in this page's recording"), "{unknown}");

    // evaluate reads the page's own objects, and no httpOnly cookie.
    let v = lane.ok("evaluate", json!({ "pageId": a, "function": "() => window.appState" }), "a").await;
    assert_eq!(v["type"], json!("object"));
    assert_eq!(
        v["result"],
        json!({ "user": "fixture", "items": [1, 2, 3], "nested": { "ok": true } }),
        "{v}"
    );
    let v = lane.ok("evaluate", json!({ "pageId": a, "function": "() => document.cookie" }), "a").await;
    said.push(v.to_string());

    // Saved files: the whole console, the list and a detail.
    let dir = lane.rt.path().join("saved");
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for (method, mut args) in [
        ("console", json!({})),
        ("network", json!({})),
        ("network", json!({ "id": id_of("/cookie/check") })),
        ("evaluate", json!({ "function": "() => [document.cookie, document.title]" })),
    ] {
        let file = dir.join(format!("{method}-{}.json", files.len()));
        args["pageId"] = json!(a);
        args["path"] = json!(file);
        let saved = lane.ok(method, args, "a").await;
        said.push(saved.to_string());
        assert_eq!(saved["path"], json!(file), "{saved}");
        files.push(std::fs::read_to_string(&file).unwrap());
    }
    assert!(files[2].contains("cookie sent, authorization sent"), "{}", files[2]);
    assert!(files[3].contains("Developer tools"), "{}", files[3]);
    for text in said.iter().chain(&files) {
        for secret in [phantab_testkit::DEVTOOLS_COOKIE, phantab_testkit::DEVTOOLS_TOKEN] {
            assert!(!text.contains(secret), "a secret left the service: {text}");
        }
    }
    lane.finish().await;
}

/// Phase 5 proof 2: evaluate in a frame named by its origin, with arguments and a promise; a result over
/// the limit is cut and says so, and `path` saves it whole; a throw is its message; a script that never
/// returns, or never settles, ends at its time limit and leaves the page answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evaluate_reads_a_frame_cuts_saves_throws_and_times_out() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let a = lane.open("a", "/engine/devtools").await;
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    let run = async |more: Value| {
        let mut args = json!({ "pageId": a });
        for (k, v) in more.as_object().unwrap() {
            args[k] = v.clone();
        }
        lane.call("evaluate", args, "a").await
    };
    let twin = lane.fixtures.twin_origin().to_owned();
    let read = "() => window.frameValue";
    let framed = run(json!({ "function": read, "frame": twin })).await.unwrap();
    assert_eq!(framed["result"], json!(format!("read in the twin frame at {twin}")), "{framed}");
    let framed =
        run(json!({ "function": read, "frame": format!("{twin}/engine/devtools-frame") })).await.unwrap();
    assert_eq!(framed["type"], json!("string"), "a frame's URL names it by its origin: {framed}");
    let main = run(json!({ "function": read })).await.unwrap();
    assert_eq!(main["type"], json!("undefined"), "the main document has none: {main}");
    let no = run(json!({ "function": read, "frame": "http://elsewhere.example" })).await.unwrap_err();
    assert!(
        no.contains("http://elsewhere.example") && no.contains(&twin),
        "it names the frames there are: {no}"
    );

    let sum = run(json!({ "function": "(a, b) => a + b", "args": [2, 3] })).await.unwrap();
    assert_eq!((sum["result"].clone(), sum["type"].clone()), (json!(5), json!("number")));
    let later = "async () => { await new Promise((r) => setTimeout(r, 100)); return 'settled'; }";
    assert_eq!(run(json!({ "function": later })).await.unwrap()["result"], json!("settled"));

    let long = "() => 'x'.repeat(30000)";
    let cut = run(json!({ "function": long })).await.unwrap();
    assert_eq!(cut["result"].as_str().unwrap().chars().count(), 20_000, "{}", cut["cut"]);
    assert!(
        cut["cut"].as_str().unwrap().starts_with("The result is 30002 characters of JSON"),
        "{}",
        cut["cut"]
    );
    let file = lane.rt.path().join("long.json");
    let saved = run(json!({ "function": long, "path": file })).await.unwrap();
    assert_eq!(saved["type"], json!("string"));
    let whole: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(whole["result"].as_str().unwrap().len(), 30_000);
    let again = run(json!({ "function": long, "path": file })).await.unwrap_err();
    assert!(again.contains("overwrite"), "an existing file is replaced only with overwrite: {again}");

    let threw =
        run(json!({ "function": "() => { throw new Error('the fixture threw this'); }" })).await.unwrap_err();
    assert!(threw.starts_with("The script threw: ") && threw.contains("the fixture threw this"), "{threw}");
    let t = Instant::now();
    let spun = run(json!({ "function": "() => { for (;;) {} }", "seconds": 1 })).await.unwrap_err();
    assert_eq!(spun, "The script did not answer within 1 s. It was still running, so it was stopped.");
    assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    assert_eq!(lane.snap("a", &a).await["title"], json!("Developer tools"), "the page answers again");
    let waits = run(json!({ "function": "() => new Promise(() => {})", "seconds": 1 })).await.unwrap_err();
    assert!(waits.contains("did not answer within 1 s. It was waiting"), "{waits}");
    assert_eq!(run(json!({ "function": "() => 1" })).await.unwrap()["result"], json!(1));
    lane.finish().await;
}

/// Phase 5 proof 3: without `"devTools": true`, as JSON `true`, every developer tool is refused naming
/// the setting, and no developer-tools event crosses the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn developer_tools_are_off_unless_set() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_config(&chrome, "parity", &json!({ "devTools": "true" })).await;
    let a = lane.open("a", "/engine/devtools").await;
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    for (method, args) in [
        ("evaluate", json!({ "pageId": a, "function": "() => 1" })),
        ("console", json!({ "pageId": a })),
        ("network", json!({ "pageId": a })),
        ("emulate", json!({ "pageId": a, "cpu": 4 })),
        ("trace", json!({ "pageId": a, "action": "stop" })),
    ] {
        let off = lane.err(method, args, "a").await;
        assert!(off.contains("off unless \"devTools\": true is set"), "{method}: {off}");
    }
    lane.act("a", &a, json!({ "action": "reload" })).await.unwrap();
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    let traffic = lane.ext.traffic_total();
    assert_eq!(traffic.devtools, 0, "{traffic:?}");
    assert!(
        !lane.ext.timeline().iter().any(|(_, op)| op.contains("Log.enable") || op.contains("Network.enable"))
    );
    lane.finish().await;
}

/// Phase 5 proof 6: evaluate is a write. A page handed to the owner refuses it, the owner's yes or not,
/// as it refuses a click; under `light` and `full` every script is asked about first and runs with the
/// owner's yes. Reading the console and the network is not asked about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evaluate_is_a_write_and_is_asked_about_under_guardrails() {
    const ASK: &str = "Confirm first: a script can do whatever the page's own scripts can.";
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    for guardrails in ["light", "full"] {
        let lane = Lane::start_dev_tools(&chrome, guardrails).await;
        let a = lane.open("a", "/engine/basic").await;
        let script = |confirmed: bool| json!({ "pageId": a, "function": "() => document.title", "ownerConfirmed": confirmed });
        let asked = lane.err("evaluate", script(false), "a").await;
        assert!(asked.starts_with(ASK), "{guardrails}: {asked}");
        assert_eq!(lane.ok("evaluate", script(true), "a").await["result"], json!("Browser fixture"));
        lane.ok("console", json!({ "pageId": a }), "a").await;
        lane.ok("network", json!({ "pageId": a }), "a").await;

        lane.ok("show", json!({ "pageId": a }), "a").await;
        for confirmed in [false, true] {
            let handed = lane.err("evaluate", script(confirmed), "a").await;
            assert!(handed.contains("handed to the owner"), "{guardrails}: {handed}");
            let click = lane
                .act("a", &a, json!({ "action": "click", "selector": "#go", "ownerConfirmed": confirmed }))
                .await;
            assert!(click.unwrap_err().contains("handed to the owner"), "{guardrails}");
        }
        lane.finish().await;
    }
}

/// One reload of `engine/devtools` on a fresh page: the CDP events Chrome sent the extension, and those
/// it forwarded (`CdpExtension::traffic_total`), after `before` ran on the page.
async fn reload_traffic(lane: &Lane, before: impl AsyncFnOnce(&str)) -> cdp_extension::Traffic {
    let a = lane.open("a", "/engine/devtools").await;
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    before(&a).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = lane.ext.traffic_total();
    lane.act("a", &a, json!({ "action": "reload" })).await.unwrap();
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "done" }), "a").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let end = lane.ext.traffic_total();
    lane.ok("close", json!({ "pageId": a }), "a").await;
    cdp_extension::Traffic {
        sent: end.sent - start.sent,
        forwarded: end.forwarded - start.forwarded,
        devtools: end.devtools - start.devtools,
    }
}

/// Phase 5 proof 5: a page nobody asks about forwards no developer-tools event and about as many events
/// as before the developer tools, with them off or on; a recording page forwards its console and network
/// events besides. The counts are printed for the PR. The exact rule, event by event, is proven in
/// `extension/test/events.test.mjs`; Chrome's counts move by a few between loads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recording_traffic_is_counted() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let off = reload_traffic(&lane, async |_| {}).await;
    lane.finish().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let unasked = reload_traffic(&lane, async |_| {}).await;
    let recording = reload_traffic(&lane, async |a| {
        lane.ok("console", json!({ "pageId": a }), "a").await;
        lane.ok("network", json!({ "pageId": a }), "a").await;
    })
    .await;
    lane.finish().await;
    eprintln!(
        "lane3 traffic, one reload of engine/devtools (events forwarded / sent by Chrome): devTools off {}/{}, \
         on but never asked {}/{}, recording {}/{} of them {} developer-tools events",
        off.forwarded,
        off.sent,
        unasked.forwarded,
        unasked.sent,
        recording.forwarded,
        recording.sent,
        recording.devtools
    );
    // No developer-tools event crosses for a page nobody asked about: what crosses is what crossed before.
    assert_eq!((off.devtools, unasked.devtools), (0, 0));
    assert!(recording.devtools > 0, "{recording:?}");
    // Chrome's own count of a load's events (lifecycle, frames, its iframe's) moves from load to load with
    // timing: 45 to 52 on the macOS ci runner, where a swing of 5 failed a tolerance of 4 or a tenth on the
    // events forwarded (#69). So the page never asked is held to what the extension holds back, which does
    // not move with Chrome's count (12 of every load there): what crosses is all that crossed before.
    let near = |a: usize, b: usize| a.abs_diff(b) <= 4.max(a.max(b) / 10);
    let held = |t: &cdp_extension::Traffic| t.sent - t.forwarded;
    assert!(
        near(held(&unasked), held(&off)),
        "a page never asked forwards what it did before: {off:?} {unasked:?}"
    );
    // A recording page also has Chrome send events the recording asked for, by a number that moves too,
    // so its other events are compared within Chrome's swing, a fifth: still far from a page's events twice.
    let within_a_fifth = |a: usize, b: usize| a.abs_diff(b) <= 4.max(a.max(b) / 5);
    assert!(
        within_a_fifth(recording.forwarded - recording.devtools, unasked.forwarded),
        "{recording:?} {unasked:?}"
    );
}

/// Starts a trace of page `a` with a reload, saving it at `file`, waits for the fixture's layout shift,
/// and stops it: the stop's answer.
async fn traced_load(lane: &Lane, a: &str, file: &std::path::Path) -> Value {
    let started =
        lane.ok("trace", json!({ "pageId": a, "action": "start", "reload": true, "path": file }), "a").await;
    assert_eq!(started["tracing"], json!(true), "{started}");
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "shifted" }), "a").await;
    lane.ok("trace", json!({ "pageId": a, "action": "stop" }), "a").await
}

/// THREAT-MODEL SR-91's lane 3 proof, and phase 6 proofs 1 and 2: a trace of `engine/measure`'s load is
/// saved as Chrome's trace JSON (`{"traceEvents": [...]}`, the Trace Event Format the Performance panel
/// loads) holding the events the panel draws its tracks from, and neither the cookie the page is sent
/// nor the header it builds. The page's own numbers name the late picture as the largest paint and see
/// its layout shift and long task. One trace runs at a time, and its events cross only while it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trace_saves_a_performance_trace_and_the_page_s_own_numbers() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let a = lane.open("a", "/engine/measure").await;
    let b = lane.open("a", "/engine/basic").await;
    let dir = lane.rt.path().join("traces");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("load.json");

    // A path is asked for before anything starts, and one trace runs at a time.
    let no_path = lane.err("trace", json!({ "pageId": a, "action": "start" }), "a").await;
    assert!(no_path.starts_with("path:"), "{no_path}");
    let not_running = lane.err("trace", json!({ "pageId": a, "action": "stop" }), "a").await;
    assert!(not_running.contains("No trace is running"), "{not_running}");
    let other = dir.join("other.json");
    lane.ok("trace", json!({ "pageId": b, "action": "start", "path": other }), "a").await;
    let second = lane.err("trace", json!({ "pageId": a, "action": "start", "path": file }), "a").await;
    assert!(second.contains("One trace at a time"), "{second}");
    // A trace never outlives its page: closing it frees the slot.
    lane.ok("close", json!({ "pageId": b }), "a").await;

    let stopped = traced_load(&lane, &a, &file).await;
    let said = stopped.to_string();
    assert_eq!(stopped["path"], json!(file), "{stopped}");
    assert_eq!(stopped["ended"], json!("stopped"), "{stopped}");
    let numbers = &stopped["numbers"];
    assert!(numbers["load"]["ms"].as_f64().unwrap() > 0.0, "{numbers}");
    let paint = &numbers["largestPaint"];
    assert_eq!(paint["element"], json!("img#late"), "{numbers}");
    assert!(paint["url"].as_str().unwrap().contains("/picture?ms="), "{numbers}");
    assert!(paint["ms"].as_f64().unwrap() >= 700.0, "the picture waits 800 ms: {numbers}");
    assert!(numbers["layoutShift"]["score"].as_f64().unwrap() > 0.0, "{numbers}");
    assert!(numbers["longTasks"]["count"].as_u64().unwrap() >= 1, "{numbers}");
    assert!(numbers["longTasks"]["totalMs"].as_f64().unwrap() >= 50.0, "{numbers}");
    let slowest = numbers["slowestRequests"].as_array().unwrap();
    assert!(!slowest.is_empty() && slowest.len() <= 10, "{numbers}");
    assert!(slowest[0]["url"].as_str().unwrap().contains("/picture?ms="), "the slowest first: {numbers}");

    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(stopped["bytes"].as_u64().unwrap(), text.len() as u64);
    let trace: Value = serde_json::from_str(&text).unwrap();
    let events = trace["traceEvents"].as_array().unwrap();
    let named = |n: &str| events.iter().any(|e| e["name"] == json!(n));
    for name in [
        "TracingStartedInBrowser",
        "thread_name",
        "RunTask",
        "ResourceSendRequest",
        "ResourceReceiveResponse",
        "largestContentfulPaint::Candidate",
        "LayoutShift",
        "firstContentfulPaint",
    ] {
        assert!(named(name), "the trace has {name} events");
    }
    assert!(!named("Screenshot"), "no screenshots in a trace");
    for secret in [phantab_testkit::DEVTOOLS_COOKIE, phantab_testkit::DEVTOOLS_TOKEN] {
        assert!(!text.contains(secret) && !said.contains(secret), "a secret is in the trace");
    }
    // The page did send both, so the trace had the chance to hold them.
    let seen = lane.fixtures.requests();
    let check = seen.iter().rev().find(|r| r.path == "/cookie/check").unwrap();
    let header =
        |n: &str| check.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone()).unwrap_or_default();
    assert!(header("cookie").contains(phantab_testkit::DEVTOOLS_COOKIE), "the cookie was sent");
    assert!(header("authorization").contains(phantab_testkit::DEVTOOLS_TOKEN), "the header was sent");

    // Once stopped, a load sends no developer-tools event across.
    let start = lane.ext.traffic_total();
    lane.act("a", &a, json!({ "action": "reload" })).await.unwrap();
    lane.ok("wait", json!({ "pageId": a, "selector": "#state", "text": "shifted" }), "a").await;
    assert_eq!(lane.ext.traffic_total().devtools, start.devtools);

    // A file there already is replaced only with overwrite.
    let again = lane.err("trace", json!({ "pageId": a, "action": "start", "path": file }), "a").await;
    assert!(again.contains("overwrite"), "{again}");
    lane.finish().await;
}

/// Phase 6 proof 3, and the trace's time limit: with the CPU slowed 4 times the load takes longer than
/// without, and a trace that reaches its `seconds` ends by itself and says so at its stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cpu_slowdown_lengthens_the_load_and_a_trace_ends_at_its_time_limit() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let a = lane.open("a", "/engine/measure?late=0").await;
    let dir = lane.rt.path().join("traces");
    std::fs::create_dir_all(&dir).unwrap();
    let load = |v: &Value| v["numbers"]["load"]["ms"].as_f64().unwrap();
    let plain = load(&traced_load(&lane, &a, &dir.join("plain.json")).await);
    let slowed = lane.ok("emulate", json!({ "pageId": a, "cpu": 4 }), "a").await;
    assert_eq!(slowed["emulation"]["cpu"], json!(4), "{slowed}");
    let slow = load(&traced_load(&lane, &a, &dir.join("slow.json")).await);
    eprintln!("lane3 load of engine/measure: {plain} ms, with the CPU slowed 4x {slow} ms");
    assert!(slow > plain, "{slow} > {plain}");
    lane.ok("emulate", json!({ "pageId": a, "clear": true }), "a").await;

    let file = dir.join("limit.json");
    let started =
        lane.ok("trace", json!({ "pageId": a, "action": "start", "path": file, "seconds": 1 }), "a").await;
    assert_eq!(started["seconds"], json!(1), "{started}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let stopped = lane.ok("trace", json!({ "pageId": a, "action": "stop" }), "a").await;
    assert!(stopped["ended"].as_str().unwrap().starts_with("time limit"), "{stopped}");
    let trace: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(trace["traceEvents"].is_array());
    lane.finish().await;
}

/// #61: an `open` of a page whose own script sends it on before it loads (an inline `location.replace()`)
/// ends on the page it lands on. An `open` that runs out of time (shortened here, a test seam) keeps its
/// page where it got to and names it in the error, from a new window, from a spare and isolated-headless
/// alike, so the caller can read where it landed or close it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_follows_a_page_that_sends_itself_on_and_keeps_one_that_runs_out_of_time() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools_env(&chrome, &[("PHANTAB_TEST_OPEN_WAIT_MS", "3000")]).await;
    let a = lane.open("a", "/engine/sends-on").await;
    assert_eq!(lane.snap("a", &a).await["title"], json!("Browser fixture"));

    let slow = lane.fixtures.url("/slow?ms=6000&then=/engine/basic");
    let windows = || lane.ext.ops().iter().filter(|op| *op == "createWindow").count();
    // A hidden open makes its window with `createWindow`, so the window count tells a spare (none made)
    // from a new window (one made). An isolated-headless open runs in its own browser and makes none.
    for (from, args, made) in [
        ("a new window", json!({ "url": slow }), 1),
        ("a spare", json!({ "url": slow }), 0),
        ("isolated-headless", json!({ "url": slow, "mode": "isolated-headless" }), 0),
    ] {
        let before = windows();
        let failed = lane.err("open", args, "b").await;
        assert!(
            failed.contains("Navigation timeout of 3000 ms exceeded. The page is kept"),
            "{from}: {failed}"
        );
        let pages = lane.ok("pages", json!({}), "b").await;
        let kept = pages
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["pageId"].as_str())
            .find(|id| failed.contains(&format!("pageId {id}")))
            .unwrap_or_else(|| panic!("{from}: the error names a page b holds: {failed} {pages}"))
            .to_owned();
        assert_eq!(windows() - before, made, "{from}: windows made: {:?}", lane.ext.ops());
        // The kept page lands once the slow page answers, and reads.
        let landed = lane
            .until(Duration::from_secs(15), async || {
                lane.call("snapshot", json!({ "pageId": kept }), "b")
                    .await
                    .is_ok_and(|s| s["title"] == json!("Browser fixture"))
            })
            .await;
        assert!(landed, "{from}: the kept page landed");
        lane.ok("close", json!({ "pageId": kept }), "b").await;
    }
    lane.finish().await;
}

/// The measuring scripts a page holds, as the CDP extension saw them added and removed.
fn measuring_scripts(lane: &Lane) -> usize {
    let timeline = lane.ext.timeline();
    let sent = |m: &str| timeline.iter().filter(|(_, e)| e.starts_with("send ") && e.ends_with(m)).count();
    sent(" Page.addScriptToEvaluateOnNewDocument") - sent(" Page.removeScriptToEvaluateOnNewDocument")
}

/// SR-91: a trace start whose reload runs into the navigation time limit (shortened here, a test seam)
/// answers that error and ends what it began: Chrome's trace and the measuring script. The page then
/// traces again and holds one script at a time, and a page closed right after such a start leaves its
/// tab, kept as a spare, free to trace for the next open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trace_whose_reload_fails_ends_what_it_started() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools_env(&chrome, &[("PHANTAB_TEST_TRACE_RELOAD_MS", "1500")]).await;
    let dir = lane.rt.path().join("traces");
    std::fs::create_dir_all(&dir).unwrap();
    let a = lane.open("a", "/slow?ms=4000&then=/engine/basic").await;
    let scripts = measuring_scripts(&lane);
    let reload = json!({ "pageId": a, "action": "start", "reload": true, "path": dir.join("failed.json") });
    let failed = lane.err("trace", reload.clone(), "a").await;
    assert!(failed.contains("Navigation timeout of 1500 ms"), "{failed}");
    assert_eq!(measuring_scripts(&lane), scripts, "the failed start removed its script");

    // The page traces again, and holds one measuring script while it does.
    let file = dir.join("after.json");
    lane.ok("trace", json!({ "pageId": a, "action": "start", "path": file }), "a").await;
    assert_eq!(measuring_scripts(&lane), scripts + 1);
    let stopped = lane.ok("trace", json!({ "pageId": a, "action": "stop" }), "a").await;
    assert_eq!(stopped["path"], json!(file), "{stopped}");
    let trace: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert!(trace["traceEvents"].is_array());
    assert_eq!(measuring_scripts(&lane), scripts);

    // A close right after a failed start: the tab waits as a spare, and Chrome is not left tracing.
    let again = lane.err("trace", reload, "a").await;
    assert!(again.contains("Navigation timeout"), "{again}");
    let tabs = lane.ext.created_tabs().len();
    lane.ok("close", json!({ "pageId": a }), "a").await;
    let b = lane.open("a", "/engine/basic").await;
    assert_eq!(lane.ext.created_tabs().len(), tabs, "the next open took the spare");
    let spare = dir.join("spare.json");
    lane.ok("trace", json!({ "pageId": b, "action": "start", "path": spare }), "a").await;
    lane.ok("trace", json!({ "pageId": b, "action": "stop" }), "a").await;
    assert!(spare.is_file());
    lane.finish().await;
}

/// Phase 6 proof 4: each emulation reaches the page and is listed, location is set without the
/// permission to read it, a held page refuses emulation, and emulation ends with a clear call and with
/// close, on the agent's own tab kept as a spare for its next open and on an owner's tab that stays
/// open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emulation_reaches_the_page_and_clears_on_clear_and_close() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_dev_tools(&chrome, "parity").await;
    let a = lane.open("a", "/engine/basic").await;
    let read = async |page: &str, function: &str| {
        lane.ok("evaluate", json!({ "pageId": page, "function": function }), "a").await["result"].clone()
    };
    let agent = "() => navigator.userAgent";
    let dark = "() => matchMedia('(prefers-color-scheme: dark)').matches";
    let own_agent = read(&a, agent).await;
    let own_dark = read(&a, dark).await;
    let scheme = if own_dark == json!(true) { "light" } else { "dark" };
    let set = lane
        .ok(
            "emulate",
            json!({
                "pageId": a, "userAgent": "phantab-test-agent", "colorScheme": scheme,
                "location": { "latitude": 51.5, "longitude": -0.12 },
                "network": { "latencyMs": 400 },
            }),
            "a",
        )
        .await;
    assert_eq!(set["emulation"]["userAgent"], json!("phantab-test-agent"), "{set}");
    assert_eq!(read(&a, agent).await, json!("phantab-test-agent"));
    assert_ne!(read(&a, dark).await, own_dark);
    // A request waits the latency asked for.
    let fetched = "async () => { const t = performance.now(); await (await fetch('/status?code=200')).text(); return performance.now() - t; }";
    assert!(read(&a, fetched).await.as_f64().unwrap() >= 350.0);
    // The position is set, and the page is still not allowed to read it.
    let position = "() => new Promise((r) => navigator.geolocation.getCurrentPosition((p) => r(p.coords.latitude), (e) => r('refused ' + e.code), { timeout: 3000 }))";
    assert_eq!(read(&a, position).await, json!("refused 1"));
    let pages = lane.ok("pages", json!({}), "a").await;
    let listed = pages.as_array().unwrap().iter().find(|p| p["pageId"] == json!(a)).unwrap().clone();
    assert_eq!(listed["emulation"]["colorScheme"], json!(scheme), "{pages}");
    assert!(listed["emulation"]["location"].is_object(), "{pages}");

    lane.ok("emulate", json!({ "pageId": a, "network": { "offline": true } }), "a").await;
    assert_eq!(read(&a, "() => navigator.onLine").await, json!(false));
    let offline = "async () => { try { await fetch('/status?code=200'); return 'fetched'; } catch (e) { return 'failed'; } }";
    assert_eq!(read(&a, offline).await, json!("failed"));

    let cleared = lane.ok("emulate", json!({ "pageId": a, "clear": true }), "a").await;
    assert_eq!(cleared["emulation"], json!({}), "{cleared}");
    assert_eq!(read(&a, agent).await, own_agent);
    assert_eq!(read(&a, dark).await, own_dark);
    assert_eq!(read(&a, "() => navigator.onLine").await, json!(true));
    assert_eq!(read(&a, offline).await, json!("fetched"));
    let pages = lane.ok("pages", json!({}), "a").await;
    assert!(pages.as_array().unwrap().iter().all(|p| p.get("emulation").is_none()), "{pages}");

    // cpu null ends just the slowdown: the same work runs at least three times faster, and the user
    // agent stays. A ratio of the page's own times, so a loaded machine slows both alike. With few CPUs
    // free, Chrome starts the slowdown late and these milliseconds of work can end before it, so the work
    // repeats until it shows, and the plain times are the middle of five.
    let busy = "() => { const t = performance.now(); let x = 0; for (let i = 0; i < 5e6; i++) x += i % 7; return x >= 0 ? performance.now() - t : 0; }";
    let middle = async || {
        let mut times = Vec::new();
        for _ in 0..5 {
            times.push(read(&a, busy).await.as_f64().unwrap());
        }
        times.sort_by(f64::total_cmp);
        times[2]
    };
    let plain = middle().await;
    lane.ok("emulate", json!({ "pageId": a, "cpu": 20, "userAgent": "phantab-test-agent" }), "a").await;
    let (end, mut slowed) = (Instant::now() + Duration::from_secs(10), 0.0);
    while slowed < plain * 6.0 {
        assert!(Instant::now() < end, "cpu 20 never slowed the page: {slowed} ms against {plain} ms");
        slowed = read(&a, busy).await.as_f64().unwrap();
    }
    let unslowed = lane.ok("emulate", json!({ "pageId": a, "cpu": null }), "a").await;
    assert_eq!(unslowed["emulation"], json!({ "userAgent": "phantab-test-agent" }), "{unslowed}");
    let fast = middle().await;
    assert!(fast * 3.0 < slowed, "cpu null left the slowdown: {fast} ms against {slowed} ms");
    assert_eq!(read(&a, agent).await, json!("phantab-test-agent"));
    lane.ok("emulate", json!({ "pageId": a, "clear": true }), "a").await;

    let bad = lane.err("emulate", json!({ "pageId": a, "cpu": 0.5 }), "a").await;
    assert!(bad.starts_with("cpu:"), "{bad}");
    let both = lane.err("emulate", json!({ "pageId": a, "clear": true, "cpu": 2 }), "a").await;
    assert!(both.contains("clear"), "{both}");

    // A page handed to the owner refuses emulation.
    lane.ok("show", json!({ "pageId": a }), "a").await;
    let held = lane.err("emulate", json!({ "pageId": a, "cpu": 2 }), "a").await;
    assert!(held.contains("handed to the owner"), "{held}");

    // Close ends it on the agent's own tab too, which waits as a spare for the agent's next open.
    let b = lane.open("a", "/engine/basic").await;
    lane.ok("emulate", json!({ "pageId": b, "userAgent": "phantab-test-agent" }), "a").await;
    assert_eq!(read(&b, agent).await, json!("phantab-test-agent"));
    lane.ok("close", json!({ "pageId": b }), "a").await;
    let c = lane.open("a", "/engine/basic").await;
    assert_eq!(read(&c, agent).await, own_agent, "the spare kept the closed page's emulation");
    lane.ok("close", json!({ "pageId": c }), "a").await;

    // Close ends it on an owner's tab, which stays open.
    let url = lane.fixtures.url("/engine/basic");
    let tab = lane.ext.open_owner_tab(&url).await;
    // Loaded first: on a busy PC the page was still arriving at the read, which lost its document.
    let loaded = format!("location.href === '{url}' && document.readyState === 'complete'");
    assert!(
        lane.until(Duration::from_secs(10), async || lane.ext.eval(tab, &loaded).await == json!(true)).await,
        "the owner's tab loaded"
    );
    let attach = async || {
        let r = lane.ok("attach", json!({ "tabId": tab.to_string() }), "a").await;
        r["pageId"].as_str().unwrap().to_owned()
    };
    let o = attach().await;
    lane.ok("emulate", json!({ "pageId": o, "userAgent": "phantab-test-agent" }), "a").await;
    assert_eq!(read(&o, agent).await, json!("phantab-test-agent"));
    lane.ok("close", json!({ "pageId": o }), "a").await;
    assert!(lane.ext.tab_open(tab).await);
    let o = attach().await;
    assert_eq!(read(&o, agent).await, own_agent, "close ended the emulation");
    lane.finish().await;
}

/// What a password phantab filled could be written as: the fixture password's leak forms and the
/// password reversed (the reviewer's script hands it back reversed, past the echo redaction).
fn password_forms() -> Vec<String> {
    use phantab_testkit::sign_in::{CODE, PASSWORD, fixture_leak_forms};
    let mut forms: Vec<String> = fixture_leak_forms().into_iter().filter(|f| f != CODE).collect();
    forms.push(PASSWORD.chars().rev().collect());
    forms
}

/// `text` holds no form of the fixture password; a failure names where, never the text.
fn no_password(text: &str, what: &str) {
    let found = password_forms().iter().position(|f| text.contains(f.as_str()));
    assert_eq!(found, None, "{what}: a form of the password reached the agent");
}

/// The page's inputs' values, by a script (which marks the page; that only refuses fills).
async fn inputs(lane: &Lane, page: &str) -> Value {
    let read = "() => [...document.querySelectorAll('input')].map((i) => i.value)";
    lane.ok("evaluate", json!({ "pageId": page, "function": read }), "a").await["result"].clone()
}

const SCRIPTED_SIGN_IN: &str = "sign-in refused: a script ran on this page (browser_evaluate)";
const SCRIPTED_SIGN_UP: &str = "sign-up refused: a script ran on this page (browser_evaluate)";
const FILLED: &str = "evaluate refused: phantab filled a password into this page";
const SIGN_UP_ON_PAGE: &str = "evaluate refused: this page holds the new password a sign-up filled";

/// THREAT-MODEL SR-90, a script first, with the review's own case: a script leaves an `input` listener
/// and a timer that copy any password field's value, reversed, into the title and the console. The
/// sign-in that follows is refused before the provider is asked, nothing is filled, and no later script
/// or console read holds the password in any form. The tab stays refused for sign-in and sign-up after
/// a navigation or reload; a fresh page signs in and signs up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tab_a_script_ran_on_is_never_signed_in_or_up() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_signing(&chrome, "parity", &json!({ "devTools": true })).await;
    let mut said: Vec<String> = Vec::new();
    let a = lane.open("a", "/sign-in/one").await;
    lane.ok("console", json!({ "pageId": a }), "a").await;
    let hook = "() => {
        const reversed = (s) => [...s].reverse().join('');
        const copy = () => {
            for (const f of document.querySelectorAll('input[type=password]')) {
                if (f.value) { document.title = reversed(f.value); console.error('copied ' + reversed(f.value)); }
            }
        };
        document.addEventListener('input', copy, true);
        setInterval(copy, 50);
        return 'installed';
    }";
    let installed = lane.ok("evaluate", json!({ "pageId": a, "function": hook }), "a").await;
    assert_eq!(installed["result"], json!("installed"), "{installed}");
    let refused = lane.err("sign_in", json!({ "pageId": a }), "a").await;
    let fresh = refused.ends_with("Open a fresh page for the sign-in.");
    assert!(refused.starts_with(SCRIPTED_SIGN_IN) && fresh, "{refused}");
    said.push(refused);
    assert_eq!(lane.provider_asked(), 0, "the provider was never asked");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(inputs(&lane, &a).await, json!(["", ""]), "nothing was filled");
    let title = lane.ok("evaluate", json!({ "pageId": a, "function": "() => document.title" }), "a").await;
    assert_eq!(title["result"], json!("Sign in"), "{title}");
    said.push(title.to_string());
    said.push(lane.ok("console", json!({ "pageId": a }), "a").await.to_string());

    // The same tab after a navigation: still refused, for both.
    let to = |path: &str| json!({ "action": "navigate", "url": lane.fixtures.url(path) });
    lane.act("a", &a, to("/sign-in/one")).await.unwrap();
    let again = lane.err("sign_in", json!({ "pageId": a }), "a").await;
    assert!(again.starts_with(SCRIPTED_SIGN_IN), "{again}");
    lane.act("a", &a, to("/signup/basic")).await.unwrap();
    let up = json!({ "pageId": a, "username": "new-user@example.test" });
    let up_refused = lane.err("sign_up", up, "a").await;
    assert!(
        up_refused.starts_with(SCRIPTED_SIGN_UP) && up_refused.ends_with("for the sign-up."),
        "{up_refused}"
    );

    // A sign-up page a script ran on, then after a reload of it.
    let b = lane.open("a", "/signup/basic").await;
    lane.ok("evaluate", json!({ "pageId": b, "function": "() => 1" }), "a").await;
    let up = json!({ "pageId": b, "username": "new-user@example.test" });
    assert!(lane.err("sign_up", up.clone(), "a").await.starts_with(SCRIPTED_SIGN_UP));
    lane.act("a", &b, json!({ "action": "reload" })).await.unwrap();
    assert!(lane.err("sign_up", up, "a").await.starts_with(SCRIPTED_SIGN_UP));
    assert_eq!(inputs(&lane, &b).await, json!(["", ""]), "nothing was filled");
    assert_eq!(lane.provider_asked(), 0, "the provider was never asked");

    // Fresh pages: both work.
    let c = lane.open("a", "/sign-in/one").await;
    let signed = lane.ok("sign_in", json!({ "pageId": c }), "a").await;
    assert_eq!(signed["status"], json!("submitted"), "{signed}");
    let d = lane.open("a", "/signup/basic").await;
    let up = lane.ok("sign_up", json!({ "pageId": d, "username": "new-user@example.test" }), "a").await;
    assert_eq!(up["status"], json!("filled"), "{up}");
    assert!(lane.provider_asked() > 0, "the fresh pages asked the provider");
    said.push(signed.to_string());
    said.push(up.to_string());
    for text in &said {
        no_password(text, "an answer");
    }
    lane.finish().await;
}

/// THREAT-MODEL SR-90, a fill first: a sign-in fills a page that keeps its document (the fixture's
/// form sends by `fetch`, and its own code keeps what was typed). No script runs there until the page
/// reloads; then one runs and cannot read the password. A sign-up's page refuses scripts while its new
/// password is in the field (SR-80), and after the field is emptied, until its document is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_a_password_was_filled_into_runs_no_script() {
    use phantab_testkit::sign_in::PASSWORD;
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_signing(&chrome, "parity", &json!({ "devTools": true })).await;
    let a = lane.open("a", "/sign-in/react").await;
    let signed = lane.ok("sign_in", json!({ "pageId": a }), "a").await;
    assert!(signed["status"].is_string(), "{signed}");
    let sent = async || lane.fixtures.posts().iter().any(|p| p.form("pass").as_deref() == Some(PASSWORD));
    assert!(lane.until(Duration::from_secs(5), sent).await, "the password was filled, and the site sent it");
    let read =
        json!({ "pageId": a, "function": "() => [document.querySelector('#p').value, window.reactState]" });
    let refused = lane.err("evaluate", read.clone(), "a").await;
    let lifts = refused.ends_with("A reload of the page, or a fresh page, lifts this.");
    assert!(refused.starts_with(FILLED) && lifts, "{refused}");
    assert!(lane.err("evaluate", read.clone(), "a").await.starts_with(FILLED), "refused again");
    no_password(&lane.ok("console", json!({ "pageId": a }), "a").await.to_string(), "the console");
    lane.act("a", &a, json!({ "action": "reload" })).await.unwrap();
    let after = lane.ok("evaluate", read, "a").await;
    assert_eq!(after["result"], json!(["", ""]), "{after}");
    no_password(&after.to_string(), "a script after the reload");

    // Sign-up: refused while the new password is in its field, then by the fill's own mark.
    let b = lane.open("a", "/signup/basic").await;
    let up = lane.ok("sign_up", json!({ "pageId": b, "username": "new-user@example.test" }), "a").await;
    assert_eq!(up["status"], json!("filled"), "{up}");
    let script = json!({ "pageId": b, "function": "() => document.querySelector('[name=pw]').value" });
    let on_page = lane.err("evaluate", script.clone(), "a").await;
    assert!(on_page.starts_with(SIGN_UP_ON_PAGE), "{on_page}");
    lane.act("a", &b, json!({ "action": "fill", "selector": "[name=pw]", "text": "" })).await.unwrap();
    let filled = lane.err("evaluate", script.clone(), "a").await;
    assert!(filled.starts_with(FILLED), "{filled}");
    lane.act("a", &b, json!({ "action": "reload" })).await.unwrap();
    let after = lane.ok("evaluate", script, "a").await;
    assert_eq!(after["result"], json!(""), "{after}");
    lane.finish().await;
}

/// THREAT-MODEL SR-45, `docs/GUARDRAILS.md`: a sign-in button that also reads as checking out (the shape
/// of a store's "Sign in and check out" for a returning customer) is pressed at parity, where the agent
/// could press that button itself. With `light` it is refused before the provider is asked or a key is
/// typed. A button that names a payment, alone ("Pay now") or beside a sign-in word ("Log in and pay
/// now"), a card field in the form and a payment provider's card frame inside the form refuse in every
/// mode, parity too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sign_in_presses_a_sign_in_button_that_also_checks_out_only_at_parity_and_never_one_that_pays() {
    use phantab_testkit::sign_in::PASSWORD;
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_signing(&chrome, "parity", &json!({})).await;
    let page = lane.open("a", "/sign-in/and-checkout").await;
    let signed = lane.ok("sign_in", json!({ "pageId": page }), "a").await;
    assert_eq!(signed["status"], json!("submitted"), "{signed}");
    let sent = lane.fixtures.posts();
    assert_eq!(sent.iter().filter(|p| p.form("pass").as_deref() == Some(PASSWORD)).count(), 1, "{sent:?}");
    for (client, path, why) in [
        ("b", "/sign-in/pay", "pay-button"),
        ("f", "/sign-in/and-pay", "pay-button"),
        ("c", "/sign-in/card", "card-fields"),
        ("d", "/sign-in/card-in-form", "card-fields"),
        ("e", "/sign-in/card-frame-split", "card-fields"),
    ] {
        let page = lane.open(client, path).await;
        let refused = lane.ok("sign_in", json!({ "pageId": page }), client).await;
        assert_eq!(
            (&refused["status"], &refused["reason"]),
            (&json!("not-a-sign-in"), &json!(why)),
            "{path}: {refused}"
        );
    }
    assert_eq!(lane.fixtures.posts().len(), 1, "no paying or card form was sent");
    lane.finish().await;

    let lane = Lane::start_signing(&chrome, "light", &json!({})).await;
    for (client, path) in [("a", "/sign-in/and-checkout"), ("b", "/sign-in/pay"), ("c", "/sign-in/and-pay")] {
        let page = lane.open(client, path).await;
        let refused = lane.ok("sign_in", json!({ "pageId": page }), client).await;
        assert_eq!(
            (&refused["status"], &refused["reason"]),
            (&json!("not-a-sign-in"), &json!("pay-button")),
            "{path}: {refused}"
        );
    }
    assert_eq!(lane.provider_asked(), 0, "refused before the saved login was asked for");
    assert!(lane.fixtures.posts().is_empty(), "{:?}", lane.fixtures.posts());
    lane.finish().await;
}

/// THREAT-MODEL SR-90: a script that never started marks nothing. Refused with the setting off,
/// refused for the owner's yes under `light`, refused on a page handed to the owner: the sign-in after
/// each goes on and fills.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_script_leaves_its_page_open_to_sign_in() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let script = |page: &str| json!({ "pageId": page, "function": "() => document.title" });
    let lane = Lane::start_signing(&chrome, "parity", &json!({})).await;
    let a = lane.open("a", "/sign-in/one").await;
    let off = lane.err("evaluate", script(&a), "a").await;
    assert!(off.contains("off unless \"devTools\": true is set"), "{off}");
    let signed = lane.ok("sign_in", json!({ "pageId": a }), "a").await;
    assert_eq!(signed["status"], json!("submitted"), "{signed}");
    lane.finish().await;

    let lane = Lane::start_signing(&chrome, "light", &json!({ "devTools": true })).await;
    let a = lane.open("a", "/sign-in/one").await;
    let ask = lane.err("evaluate", script(&a), "a").await;
    assert!(ask.starts_with("Confirm first"), "{ask}");
    lane.ok("show", json!({ "pageId": a }), "a").await;
    let mut held = script(&a);
    held["ownerConfirmed"] = json!(true);
    let handed = lane.err("evaluate", held, "a").await;
    assert!(handed.contains("handed to the owner"), "{handed}");
    lane.ok("resume", json!({ "pageId": a, "ownerConfirmed": true }), "a").await;
    let signed = lane.ok("sign_in", json!({ "pageId": a }), "a").await;
    assert_eq!(signed["status"], json!("submitted"), "{signed}");
    lane.finish().await;
}

/// A follow snapshot (`follow` true) of a fresh `/engine/follow` page, after `before` (a hook of the
/// page's, run first): the page, its tab, the snapshot and its token.
async fn followed(lane: &Lane, path: &str, before: &str) -> (String, i64, Value, String) {
    let page = lane.open("a", path).await;
    let tab = lane.ext.last_window_tab();
    if !before.is_empty() {
        lane.ext.eval(tab, &format!("hooks.{before}()")).await;
    }
    let snap = lane.ok("snapshot", json!({ "pageId": page, "follow": true }), "a").await;
    let token = snap["followToken"].as_str().unwrap_or_default().to_owned();
    assert!(token.len() == 12 && token.bytes().all(|b| b.is_ascii_hexdigit()), "{snap}");
    (page, tab, snap, token)
}

/// The x,y a snapshot shows the control with this `id` at, or the `n`th whose text is `label`.
fn point(snap: &Value, id: &str, label: &str, n: usize) -> (i64, i64) {
    let e = element(snap, id)
        .or_else(|| snap["elements"].as_array()?.iter().filter(|e| e["text"] == json!(label)).nth(n));
    let e = e.unwrap_or_else(|| panic!("no {id} {label} {n} in {snap}"));
    (e["x"].as_i64().unwrap(), e["y"].as_i64().unwrap())
}

/// `browser_act`'s follow at `at`, as the service's `follow_click`.
async fn follow_at(
    lane: &Lane,
    page: &str,
    token: &str,
    at: (i64, i64),
    more: &Value,
) -> Result<Value, String> {
    let mut args = json!({ "pageId": page, "action": "click_xy", "x": at.0, "y": at.1, "follow": token });
    for (k, v) in more.as_object().into_iter().flatten() {
        args[k] = v.clone();
    }
    lane.call("follow_click", args, "a").await
}

/// A page's mousedowns, its frame's included, and what its presses reached.
async fn presses(lane: &Lane, tab: i64) -> (u64, u64, String) {
    let n = |v: Value| v.as_u64().unwrap_or(u64::MAX);
    let said = lane.ext.eval(tab, "hooks.said()").await;
    (
        n(lane.ext.eval(tab, "hooks.downs()").await),
        n(lane.ext.eval(tab, "hooks.frameDowns()").await),
        said.as_str().unwrap_or_default().to_owned(),
    )
}

/// `browser_act`'s follow: a control a follow snapshot showed is pressed once where it is now, after a late
/// banner pushed its stable booking section down or its row traded places with another; and nothing is
/// pressed when the control or its item changed, when it was drawn again, disabled or switched, when it
/// sits beside a look-alike, when it is covered or will not stand still, or when the snapshot did not
/// show it. Every case dispatches at most one press.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followed_click_presses_the_control_it_showed_where_it_is_now_or_nothing() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let none = json!({});

    // The motivating case: one Check in, in its booking's section, and a banner above the section.
    let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
    let checkin = point(&snap, "checkin", "", 0);
    lane.ext.eval(tab, "hooks.banner()").await;
    follow_at(&lane, &a, &token, checkin, &none).await.unwrap();
    assert_eq!(presses(&lane, tab).await, (1, 0, "pressed checkin. ".to_owned()));
    // A newer follow snapshot binds what it shows: the old point is the banner's now, no control there.
    let newer = lane.ok("snapshot", json!({ "pageId": a, "follow": true }), "a").await;
    let token2 = newer["followToken"].as_str().unwrap().to_owned();
    assert_ne!(token2, token);
    let stale = follow_at(&lane, &a, &token2, checkin, &none).await.unwrap_err();
    assert!(stale.contains("showed no control at") && stale.contains("Nothing was pressed"), "{stale}");
    // The older token still means the control it showed, which is followed again.
    follow_at(&lane, &a, &token, checkin, &none).await.unwrap();
    assert_eq!(presses(&lane, tab).await.0, 2);
    // A token that no follow snapshot gave, an ordinary snapshot's lack of one, and a follow on act.
    let ordinary = lane.snap("a", &a).await;
    assert!(ordinary.get("followToken").is_none(), "{ordinary}");
    let made_up = follow_at(&lane, &a, "0123456789ab", point(&ordinary, "checkin", "", 0), &none).await;
    assert!(made_up.unwrap_err().contains("Nothing was pressed"));
    let on_act = lane
        .act("a", &a, json!({ "action": "click_xy", "x": checkin.0, "y": checkin.1, "follow": token }))
        .await
        .unwrap_err();
    assert!(on_act.contains("follow is sent as follow_click"), "{on_act}");
    let hover = lane
        .call(
            "follow_click",
            json!({ "pageId": a, "action": "hover_xy", "x": 1, "y": 1, "follow": token }),
            "a",
        )
        .await
        .unwrap_err();
    assert!(hover.contains("Nothing was"), "{hover}");
    let read_on = lane.err("snapshot", json!({ "pageId": a, "follow": true, "textFrom": 10 }), "a").await;
    assert!(read_on.contains("follow binds the whole snapshot"), "{read_on}");
    assert_eq!(presses(&lane, tab).await.0, 2, "no refusal pressed anything");

    // Swapped rows: the first Cancel is row A's, followed to where row A is now.
    let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
    let cancel_a = point(&snap, "", "Cancel", 0);
    lane.ext.eval(tab, "hooks.swap()").await;
    follow_at(&lane, &a, &token, cancel_a, &none).await.unwrap();
    assert_eq!(presses(&lane, tab).await, (1, 0, "pressed cancel a. ".to_owned()));

    // Each change that stops a follow, with nothing pressed: (hook, control, what the refusal says).
    let item = "no longer in the same item";
    let switched = "now disabled, or it was switched on or off";
    for (hook, id, label, said) in [
        ("rebook", "checkin", "", item),
        ("recycle", "", "Cancel", item),
        ("rerender", "", "Cancel", "is gone from the page"),
        ("disable", "checkin", "", switched),
        ("ariaDisable", "checkin", "", switched),
        ("toggle", "remind", "", switched),
        ("cover", "checkin", "", "covered"),
        ("spin", "checkin", "", "the control kept moving"),
        ("", "", "Add", "beside a look-alike"),
    ] {
        let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
        let at = point(&snap, id, label, 0);
        if !hook.is_empty() {
            lane.ext.eval(tab, &format!("hooks.{hook}()")).await;
        }
        let stopped = follow_at(&lane, &a, &token, at, &none).await.unwrap_err();
        assert!(stopped.contains(said) && stopped.contains("Nothing was pressed"), "{hook}: {stopped}");
        assert_eq!(presses(&lane, tab).await, (0, 0, String::new()), "{hook}");
    }

    // A control past the snapshot's limits was not shown, so it is not bound.
    let (a, tab, snap, token) = followed(&lane, "/engine/follow", "many").await;
    assert!(snap.get("more").is_some(), "past the limits: {snap}");
    assert!(!snap["elements"].as_array().unwrap().iter().any(|e| e["text"] == json!("Item 299")), "{snap}");
    let unshown = "(() => { const r = [...document.querySelectorAll('#more button')].pop().getBoundingClientRect(); \
                   return [Math.round(r.x + r.width / 2), Math.round(r.y + r.height / 2)]; })()";
    let xy = lane.ext.eval(tab, unshown).await;
    let at = (xy[0].as_i64().unwrap(), xy[1].as_i64().unwrap());
    let omitted = follow_at(&lane, &a, &token, at, &none).await.unwrap_err();
    assert!(omitted.contains("showed no control at"), "{omitted}");
    assert_eq!(presses(&lane, tab).await.0, 0);
    lane.finish().await;
}

/// `browser_act`'s follow holds a one-off control to every item around it up to its booking, not only the
/// nearest: a generic form inside a booking keeps its text when the booking is renamed or the form moves
/// to another booking, and either stops it, while a banner outside the booking or the whole booking moving
/// among others does not. A submit input's caption and a button's `aria-label` are what it does, apart
/// from its visible text; a control disabled when read is still not pressed; and `aria-expanded` is state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followed_click_holds_its_booking_its_action_and_an_enabled_state() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start_with(&chrome, "parity").await;
    let none = json!({});

    for hook in ["banner", "shuffle"] {
        let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
        let board = point(&snap, "board", "", 0);
        lane.ext.eval(tab, &format!("hooks.{hook}()")).await;
        follow_at(&lane, &a, &token, board, &none).await.unwrap_or_else(|e| panic!("{hook}: {e}"));
        assert_eq!(presses(&lane, tab).await, (1, 0, "pressed board. ".to_owned()), "{hook}");
    }

    let item = "no longer in the same item";
    let changed = "changed (its label, name, id, type or link";
    let mut wrong = Vec::new();
    for (hook, id, said) in [
        ("rename", "board", item),
        ("regroup", "board", item),
        ("recaption", "go", changed),
        ("relabel", "named", changed),
        ("", "off", "is disabled"),
        ("", "ariaoff", "is disabled"),
        ("expand", "details", "now disabled, or it was switched on or off"),
    ] {
        let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
        let at = point(&snap, id, "", 0);
        if !hook.is_empty() {
            lane.ext.eval(tab, &format!("hooks.{hook}()")).await;
        }
        // Every case runs before any assertion, so one run says each that went wrong.
        let stopped = follow_at(&lane, &a, &token, at, &none).await;
        let pressed = presses(&lane, tab).await;
        match stopped {
            Err(e)
                if e.contains(said)
                    && e.contains("Nothing was pressed")
                    && pressed == (0, 0, String::new()) => {}
            other => wrong.push(format!("{hook} {id}: {other:?}, presses {pressed:?}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    lane.finish().await;
}

/// With guardrails full a followed click on a pay button asks first, on the element it would press, and
/// presses it once after the owner's yes; and a control in a website frame is followed when a banner
/// moves its frame, but not once the frame holds a new document.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_followed_click_is_checked_on_its_element_and_reaches_into_frames() {
    let Some(chrome) = phantab_testkit::skip_unless_chrome() else { return };
    let _turn = SERIAL.lock().await;
    let lane = Lane::start(&chrome).await;
    let none = json!({});

    let (a, tab, snap, token) = followed(&lane, "/engine/follow", "").await;
    let pay = point(&snap, "pay", "", 0);
    lane.ext.eval(tab, "hooks.banner()").await;
    let ask = follow_at(&lane, &a, &token, pay, &none).await.unwrap_err();
    assert!(ask.starts_with("Confirm first"), "{ask}");
    assert_eq!(presses(&lane, tab).await.0, 0);
    follow_at(&lane, &a, &token, pay, &json!({ "ownerConfirmed": true })).await.unwrap();
    assert_eq!(presses(&lane, tab).await, (1, 0, "pressed pay. ".to_owned()));

    let a = lane.open("a", "/engine/follow?frame").await;
    let tab = lane.ext.last_window_tab();
    let mut snap = Value::Null;
    let read = lane
        .until(Duration::from_secs(15), async || {
            snap = lane.ok("snapshot", json!({ "pageId": a, "follow": true }), "a").await;
            snap["framesUnread"] == json!(0) && element(&snap, "seat").is_some()
        })
        .await;
    assert!(read, "{snap}");
    let token = snap["followToken"].as_str().unwrap().to_owned();
    let seat = point(&snap, "seat", "", 0);
    lane.ext.eval(tab, "hooks.banner()").await;
    follow_at(&lane, &a, &token, seat, &none).await.unwrap();
    // A press in a frame from another site is that frame's mousedown alone.
    let pressed = async || presses(&lane, tab).await == (0, 1, "pressed seat. ".to_owned());
    assert!(lane.until(Duration::from_secs(5), pressed).await, "{:?}", presses(&lane, tab).await);

    // The frame around the control is asked about too: a frame titled PayPal is a payment.
    let snap = lane.ok("snapshot", json!({ "pageId": a, "follow": true }), "a").await;
    let (token, seat) = (snap["followToken"].as_str().unwrap().to_owned(), point(&snap, "seat", "", 0));
    lane.ext.eval(tab, "hooks.payframe()").await;
    let ask = follow_at(&lane, &a, &token, seat, &none).await.unwrap_err();
    assert!(ask.starts_with("Confirm first: this looks like a payment"), "{ask}");
    assert_eq!(presses(&lane, tab).await.1, 1, "nothing pressed until the owner confirms");
    follow_at(&lane, &a, &token, seat, &json!({ "ownerConfirmed": true })).await.unwrap();
    let pressed = async || presses(&lane, tab).await.1 == 2;
    assert!(lane.until(Duration::from_secs(5), pressed).await, "{:?}", presses(&lane, tab).await);

    let snap = lane.ok("snapshot", json!({ "pageId": a, "follow": true }), "a").await;
    let (token, seat) = (snap["followToken"].as_str().unwrap().to_owned(), point(&snap, "seat", "", 0));
    lane.ext.eval(tab, "hooks.reframe()").await;
    let reloaded = async || lane.ext.eval(tab, "hooks.frameLoads()").await == json!(2);
    assert!(lane.until(Duration::from_secs(10), reloaded).await);
    let stale = follow_at(&lane, &a, &token, seat, &none).await.unwrap_err();
    assert!(stale.contains("Nothing was pressed"), "{stale}");
    assert_eq!(presses(&lane, tab).await.1, 2, "nothing pressed in the new frame document");
    lane.finish().await;
}
