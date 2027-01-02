//! Lane 4: the real bridge extension in branded Chrome, with the platform's window strategy (`OsHook` on
//! Windows, `ExtensionMinimize` on macOS). open (a hidden agent window), snapshot, act, show, resume and
//! close, through `phantab serve`, the native host (this binary, started by Chrome) and the extension
//! built from `extension/`. A second Chrome profile then gets its own copy of the bridge (SR-76) and is
//! driven through `profile`. Last, the service is killed and the extension's cleanup closes a hidden page.
//!
//! Everything is the test's own: a temp runtime and Chrome user-data dir, a Chrome it starts, and a
//! test-only native host name, `dev.phantab.bridge_test_<pid>_<test>`. On Windows that name is registered under
//! HKCU for the run and deleted after. On macOS its manifest goes in the temp user-data dir's own
//! `NativeMessagingHosts`, which Chrome reads for a custom `--user-data-dir`, so nothing outside the temp
//! dir is written. The owner's `dev.phantab.bridge`, Chrome and profile are never touched.
//!
//! Opt-in: `PHANTAB_TEST_CHROME` (branded Chrome, which still honours `Extensions.loadUnpacked` with
//! `--enable-unsafe-extension-debugging`) and `PHANTAB_TEST_REAL_EXTENSION=1`, since `show` puts a
//! window on the desktop for a moment. Needs `npm` for the extension build.
#![cfg(any(windows, target_os = "macos"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{BIN, Runtime, Service, ViewerPorts};
use phantab_cdp::{Browser, Transport as _, TransportEvent};
use phantab_testkit::FixtureServer;
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

/// Then the process id and the test: they run in parallel, and on Windows one test's registration removed
/// at its end took the others' bridge away when they shared a name.
const TEST_HOST_PREFIX: &str = "dev.phantab.bridge_test_";
#[cfg(windows)]
const HOSTS_KEY: &str = r"HKCU\Software\Google\Chrome\NativeMessagingHosts";

/// The test host's HKCU key, deleted on drop. Refuses any name but a test one.
#[cfg(windows)]
struct HostKey(String);

#[cfg(windows)]
impl HostKey {
    fn register(name: &str, manifest: &Path, _user_data: &Path) -> Self {
        assert!(name.starts_with(TEST_HOST_PREFIX) && name.len() > TEST_HOST_PREFIX.len(), "{name}");
        let key = format!(r"{HOSTS_KEY}\{name}");
        let manifest = manifest.to_str().unwrap();
        let ok = Command::new("reg")
            .args(["add", &key, "/ve", "/t", "REG_SZ", "/d", manifest, "/f"])
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "reg add {key}");
        Self(key)
    }

    fn is_gone(name: &str) -> bool {
        let query = Command::new("reg")
            .args(["query", &format!(r"{HOSTS_KEY}\{name}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        !query.success()
    }
}

#[cfg(windows)]
impl Drop for HostKey {
    fn drop(&mut self) {
        let _ = Command::new("reg")
            .args(["delete", &self.0, "/f"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// macOS: the test host's manifest in the temp user-data dir's `NativeMessagingHosts`, removed on drop.
/// Refuses any name but a test one.
#[cfg(target_os = "macos")]
struct HostKey(PathBuf);

#[cfg(target_os = "macos")]
impl HostKey {
    fn register(name: &str, manifest: &Path, user_data: &Path) -> Self {
        assert!(name.starts_with(TEST_HOST_PREFIX) && name.len() > TEST_HOST_PREFIX.len(), "{name}");
        let dir = user_data.join("NativeMessagingHosts");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{name}.json"));
        std::fs::copy(manifest, &path).unwrap();
        Self(path)
    }

    fn is_gone(_name: &str) -> bool {
        // Drop removed the file and asserted it; nothing outside the temp dir was written.
        true
    }
}

#[cfg(target_os = "macos")]
impl Drop for HostKey {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        assert!(!self.0.exists(), "the test host manifest was removed");
    }
}

/// The Chrome this test started: closed over CDP, then its own process killed if it is still there.
struct Chrome {
    child: Child,
    browser: Option<Arc<Browser>>,
}

impl Chrome {
    async fn close(mut self) {
        if let Some(b) = self.browser.take() {
            let _ = b.close().await;
        }
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end && self.child.try_wait().ok().flatten().is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for Chrome {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn build_extension(host: &str, out: &Path) {
    build_extension_from(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension"), host, out);
}

/// The bridge of release `tag`, from its own `extension/` built with this checkout's npm packages, into
/// `out`: `None` when this clone has no such tag (a shallow one).
fn build_released_extension(tag: &str, host: &str, work: &Path, out: &Path) -> Option<()> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let git = |args: &[&str]| {
        Command::new("git").args(args).current_dir(&repo).stderr(Stdio::null()).output().unwrap()
    };
    let listed = git(&["ls-tree", "-r", "--name-only", tag, "extension"]);
    if !listed.status.success() || listed.stdout.is_empty() {
        return None;
    }
    let src = work.join(format!("extension-{tag}"));
    for file in String::from_utf8(listed.stdout).unwrap().lines() {
        let shown = git(&["show", &format!("{tag}:{file}")]);
        assert!(shown.status.success(), "git show {tag}:{file}");
        let to = src.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(&to, shown.stdout).unwrap();
    }
    let dir = src.join("extension");
    // The packages are a link to this checkout's (the same versions since 0.6.0), removed as a link.
    let link = dir.join("node_modules");
    let modules = repo.join("extension").join("node_modules");
    #[cfg(windows)]
    {
        let mut mklink = Command::new("cmd");
        // cmd reads a `/` in a path as a switch.
        let native = |p: &Path| p.display().to_string().replace('/', "\\");
        mklink.args(["/C", "mklink", "/J", &native(&link), &native(&modules)]).stdout(Stdio::null());
        assert!(mklink.status().unwrap().success(), "mklink /J node_modules");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&modules, &link).unwrap();
    build_extension_from(&dir, host, out);
    #[cfg(windows)]
    std::fs::remove_dir(&link).unwrap();
    #[cfg(unix)]
    std::fs::remove_file(&link).unwrap();
    Some(())
}

fn build_extension_from(dir: &Path, host: &str, out: &Path) {
    // The lane's tests run in parallel, and `npm run build` starts by deleting `dist/`, which another
    // test's build may be writing or copying from: builds take turns. A failed build leaves the lock
    // poisoned; the next one still runs.
    static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = BUILD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // `npm run build:test` in two steps, the path given to node itself: on Windows npm is a batch file,
    // and a path with a space (the second profile's "Profile 2") reached the build through it as
    // `^...Profile^ 2...^`, quoted by `cmd /C npm` and by `npm.cmd` alike.
    let mut npm = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", "npm"]);
        c
    } else {
        Command::new("npm")
    };
    let built = npm.args(["run", "build"]).current_dir(dir).stdout(Stdio::null()).status().unwrap();
    assert!(built.success(), "npm run build in {}", dir.display());
    let ok = Command::new("node")
        .args(["scripts/build-test.mjs", "--host", host, "--out"])
        .arg(out)
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "node scripts/build-test.mjs in {}", dir.display());
}

async fn rpc(svc: &Service, method: &str, args: Value, client: &str) -> Result<Value, String> {
    let (port, token) = (svc.endpoint.port, svc.endpoint.token.clone());
    let (method, client) = (method.to_owned(), client.to_owned());
    let v = tokio::task::spawn_blocking(move || common::rpc(port, &token, &method, &args, &client))
        .await
        .unwrap();
    match v.get("error") {
        Some(e) => Err(e.as_str().unwrap_or_default().to_owned()),
        None => Ok(v["result"].clone()),
    }
}

async fn ok(svc: &Service, method: &str, args: Value) -> Value {
    match rpc(svc, method, args.clone(), "l4").await {
        Ok(v) => v,
        Err(e) => panic!("{method} {args}: {e}"),
    }
}

/// How many pixels of a PNG picture are magenta, and how many there are.
fn magenta_of(shot: &Value) -> (usize, usize) {
    let png =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, shot["data"].as_str().unwrap())
            .unwrap();
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png));
    decoder.set_transformations(png::Transformations::EXPAND);
    let mut reader = decoder.read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    let pixels = buf[..info.buffer_size()].chunks(info.color_type.samples());
    let all = pixels.len();
    let magenta = pixels
        .filter(|p| {
            p.len() >= 3 && i32::from(p[0]) - i32::from(p[1]) > 12 && i32::from(p[2]) - i32::from(p[1]) > 12
        })
        .count();
    (magenta, all)
}

/// SR-95, L4: a masked picture through the real bridge, of the mask fixture's canaries, a card in a
/// cross-site (out-of-process) frame among them. The first try comes right after the page opens, when
/// Chrome has handed back a frame drawn before the page's layout (SR-95 waits for drawn frames). Every
/// try holds no magenta pixel; the frames load in time for one to count both frames' cards.
async fn masked_through_the_bridge(svc: &Service, fixtures: &FixtureServer) {
    let opened = ok(svc, "open", json!({ "url": fixtures.url("/engine/mask") })).await;
    let page = opened["pageId"].as_str().unwrap().to_owned();
    let canaries = [
        ".card",
        ".holder",
        "#over",
        "#after",
        ".card-in-shadow",
        "#slotted",
        "#far",
        ".bar-card",
        ".initial",
        ".first",
        ".gen",
    ];
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let shot =
            ok(svc, "screenshot_masked", json!({ "pageId": page, "format": "png", "mask": canaries })).await;
        let (magenta, _) = magenta_of(&shot);
        assert_eq!(magenta, 0, "a masked canary showed through the bridge: {}", shot["masked"]);
        if shot["masked"] == json!([5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]) {
            break;
        }
        assert!(Instant::now() < until, "both frames' cards were never counted: {}", shot["masked"]);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    ok(svc, "close", json!({ "pageId": page })).await;
}

/// Chrome's own `windowState` for the window holding the page at `url`.
async fn window_state_of(browser: &Browser, url: &str) -> String {
    let targets = browser.connection().send(None, "Target.getTargets", json!({})).await.unwrap();
    let target = targets["targetInfos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["type"] == "page" && t["url"] == url)
        .unwrap_or_else(|| panic!("no page at {url}: {targets}"));
    let window = browser
        .connection()
        .send(None, "Browser.getWindowForTarget", json!({ "targetId": target["targetId"] }))
        .await
        .unwrap();
    window["bounds"]["windowState"].as_str().unwrap_or_default().to_owned()
}

/// The target id of the page at `url`, if one is open.
async fn target_of(browser: &Browser, url: &str) -> Option<String> {
    let targets = browser.connection().send(None, "Target.getTargets", json!({})).await.unwrap();
    targets["targetInfos"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["type"] == "page" && t["url"] == url)
        .and_then(|t| t["targetId"].as_str().map(str::to_owned))
}

/// Chrome's own `windowState` for a window; `None` once the window is gone.
#[cfg(target_os = "macos")]
async fn bounds_state(browser: &Browser, window: &Value) -> Option<String> {
    let bounds =
        browser.connection().send(None, "Browser.getWindowBounds", json!({ "windowId": window })).await;
    bounds.ok().map(|b| b["bounds"]["windowState"].as_str().unwrap_or_default().to_owned())
}

/// A CDP session of the test's own on a page: it sees the page's dialogs and answers none.
async fn watch_dialogs(browser: &Browser, target: &str) -> UnboundedReceiver<TransportEvent> {
    let observer = browser
        .connection()
        .send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))
        .await;
    let observer = phantab_cdp::SessionId(observer.unwrap()["sessionId"].as_str().unwrap().to_owned());
    let events = browser.connection().take_events(&observer);
    browser.connection().send(Some(&observer), "Page.enable", json!({})).await.unwrap();
    events
}

/// The dialogs a `watch_dialogs` session has seen open so far.
fn dialogs_opened(events: &mut UnboundedReceiver<TransportEvent>) -> Vec<Value> {
    let mut opened = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let TransportEvent::Event { method, params, .. } = event
            && method == "Page.javascriptDialogOpening"
        {
            opened.push(params);
        }
    }
    opened
}

/// Watches a hidden page's window through its close: every state it reads, every 20 ms, until it is gone
/// or the returned flag is set.
///
/// A leave on navigation restores the window for a moment, and it is minimized again (the extension's
/// keepMinimized). The state can read minimized before that restore starts and before a minimize animation
/// ends, and a close in either was not seen to restore the window even on the old close path (window
/// server, 2026-11-05). So the watch starts after 3 s of minimized reads in a row.
#[cfg(target_os = "macos")]
async fn watch_close(
    browser: &Arc<Browser>,
    target: &str,
) -> (tokio::task::JoinHandle<Vec<String>>, Arc<AtomicBool>) {
    let window = browser
        .connection()
        .send(None, "Browser.getWindowForTarget", json!({ "targetId": target }))
        .await
        .unwrap()["windowId"]
        .clone();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut since = Instant::now();
    while since.elapsed() < Duration::from_secs(3) {
        if bounds_state(browser, &window).await.as_deref() != Some("minimized") {
            since = Instant::now();
        }
        assert!(Instant::now() < deadline, "the hidden window stays minimized before its close");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (browser, flag) = (Arc::clone(browser), Arc::clone(&stop));
    let polling = tokio::spawn(async move {
        let mut seen = Vec::<String>::new();
        loop {
            let state = bounds_state(&browser, &window).await.unwrap_or_else(|| "gone".to_owned());
            if seen.last() != Some(&state) {
                seen.push(state.clone());
            }
            if state == "gone" || flag.load(Ordering::SeqCst) {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    (polling, stop)
}

/// What the extension itself sees: every window's state and tabs, the window Chrome used last, and its
/// session storage. A macOS agent window that reads normal needs both sides to tell which one is wrong.
#[cfg(any(windows, target_os = "macos"))]
async fn extension_view(browser: &Browser) -> String {
    let targets = browser.connection().send(None, "Target.getTargets", json!({})).await.unwrap();
    // By its id: Chrome lists its own extensions' workers too, in any order.
    let ours = format!("chrome-extension://{}/", phantab::bridge::EXTENSION_ID.as_str());
    let Some(worker) =
        targets["targetInfos"].as_array().unwrap().iter().find(|t| {
            t["type"] == "service_worker" && t["url"].as_str().unwrap_or_default().starts_with(&ours)
        })
    else {
        return format!("no extension worker: {targets}");
    };
    let attached = browser
        .connection()
        .send(None, "Target.attachToTarget", json!({ "targetId": worker["targetId"], "flatten": true }))
        .await;
    let session = match attached {
        Ok(v) => phantab_cdp::SessionId(v["sessionId"].as_str().unwrap_or_default().to_owned()),
        Err(e) => return format!("attach failed: {e}"),
    };
    let expression = r"(async () => JSON.stringify({
        windows: (await chrome.windows.getAll({ populate: true })).map(w => ({
            id: w.id, state: w.state, focused: w.focused, type: w.type,
            tabs: (w.tabs || []).map(t => t.url || t.pendingUrl),
            active: (w.tabs || []).filter(t => t.active && !t.mutedInfo?.muted).map(t => t.url),
        })),
        lastUsed: (await chrome.windows.getLastFocused()).id,
        session: await chrome.storage.session.get(null),
    }))()";
    let value = browser
        .connection()
        .send(
            Some(&session),
            "Runtime.evaluate",
            json!({ "expression": expression, "awaitPromise": true, "returnByValue": true }),
        )
        .await;
    let _ =
        browser.connection().send(None, "Target.detachFromTarget", json!({ "sessionId": session.0 })).await;
    match value {
        Ok(v) => v["result"]["value"].as_str().map_or_else(|| v.to_string(), str::to_owned),
        Err(e) => format!("evaluate failed: {e}"),
    }
}

/// The lane's tests run in parallel and each builds the extension in the one `extension/` folder, whose
/// `npm run build` first deletes `dist/`: one build deleting it while another wrote or copied it failed
/// with `EPERM ... rm 'extension\dist'` on Windows. Builds at once must each give a whole test build.
/// Needs no Chrome, only npm, so it runs with `PHANTAB_TEST_REAL_EXTENSION=1` alone.
#[test]
fn the_lanes_tests_can_build_the_extension_at_the_same_time() {
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let work = phantab_testkit::TempDir::new("phantab-l4-build").unwrap();
    for round in 0..3 {
        let builds: Vec<_> = (0..4u64)
            .map(|i| {
                let host = format!("{TEST_HOST_PREFIX}{}_{round}_{i}", std::process::id());
                let out = work.path().join(format!("extension-{round}-{i}"));
                let (h, o) = (host.clone(), out.clone());
                // Not a wait for a state: the starts are spread so one build's delete of `dist/` lands
                // while another is still writing or copying it, as the lane's own tests' starts are.
                let start = Duration::from_millis(250 * i);
                let build = std::thread::spawn(move || {
                    std::thread::sleep(start);
                    build_extension(&h, &o);
                });
                (host, out, build)
            })
            .collect();
        for (host, out, build) in builds {
            assert!(build.join().is_ok(), "the build for {host} failed");
            let worker = std::fs::read_to_string(out.join("background.js")).unwrap();
            assert!(worker.contains(&host), "{} talks to {host}", out.display());
            assert!(out.join("manifest.json").is_file(), "{} has its manifest", out.display());
        }
    }
}

fn ms(t: Instant) -> u128 {
    t.elapsed().as_millis()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_extension_opens_a_hidden_window_shows_it_and_resumes() {
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let fixtures = FixtureServer::start().unwrap();
    let rt = Runtime::new();
    let host = format!("{TEST_HOST_PREFIX}{}_real", std::process::id());
    let ext_dir = rt.path().join("extension");
    build_extension(&host, &ext_dir);

    let manifest = rt.path().join(format!("{host}.json"));
    let id = phantab::bridge::EXTENSION_ID.as_str();
    let body = json!({
        "name": host, "description": "phantab lane-4 test host", "path": BIN, "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{id}/")],
    });
    std::fs::write(&manifest, body.to_string()).unwrap();
    let user_data = rt.path().join("chrome-l4");
    std::fs::create_dir_all(&user_data).unwrap();
    let key = HostKey::register(&host, &manifest, &user_data);
    // SR-76: Profile 2 is allowed besides the usual Default, with its own copy of the bridge where install
    // puts one: the built bridge and a profile.json naming the folder.
    let other = "Profile 2";
    let other_ext = rt.path().join("extension-profiles").join(other).join("extension");
    build_extension(&host, &other_ext);
    std::fs::write(other_ext.join("profile.json"), json!({ "profile": other }).to_string()).unwrap();
    rt.write_config(&json!({
        "profileDirectory": "Default", "userDataDir": user_data, "chromeExecutable": chrome,
        "otherProfiles": [other],
    }));
    let mut svc = tokio::task::block_in_place(|| rt.serve());

    // Chrome, and the native host it starts, see only the test runtime.
    let env = rt.command(&[]);
    let mut cmd = Command::new(&chrome);
    for (k, v) in env.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    let child = cmd
        .arg(format!("--user-data-dir={}", user_data.display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            "--enable-unsafe-extension-debugging",
            // macOS: Chrome runs with the test's own HOME, where the Keychain holds no "Chrome Safe
            // Storage" key. Without these the network service waits on the Keychain for it, and the
            // first http navigation never commits ("Page.navigate timed out"; a data: page still loads).
            // phantab-cdp's launcher passes the same two.
            "--use-mock-keychain",
            "--password-store=basic",
            "--window-position=-2400,-2400",
            "--window-size=800,600",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut chrome_proc = Chrome { child, browser: None };
    let port_file = user_data.join("DevToolsActivePort");
    let end = Instant::now() + Duration::from_secs(20);
    let ws = loop {
        if let Ok(text) = std::fs::read_to_string(&port_file) {
            let mut lines = text.lines();
            if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                break format!("ws://127.0.0.1:{port}{path}");
            }
        }
        assert!(Instant::now() < end, "Chrome wrote no DevToolsActivePort");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let browser = Arc::new(Browser::connect(&ws).await.unwrap());
    chrome_proc.browser = Some(Arc::clone(&browser));
    let t = Instant::now();
    let loaded =
        browser.connection().send(None, "Extensions.loadUnpacked", json!({ "path": ext_dir })).await.unwrap();
    assert_eq!(loaded["id"], json!(id), "the manifest key keeps the real ID");

    // The extension starts the host, the host joins the service; Chrome writes the profile's
    // extension list a little later.
    let (mut status, mut last_error) = (Value::Null, None);
    let end = Instant::now() + Duration::from_secs(45);
    while Instant::now() < end {
        match rpc(&svc, "connect", json!({}), "l4").await {
            Ok(v) => status = v,
            Err(e) => last_error = Some(e),
        }
        if status["profileVerified"] == json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(
        status["profileVerified"],
        json!(true),
        "{status}; connect's last error: {}",
        last_error.as_deref().unwrap_or("none")
    );
    let connect_ms = ms(t);

    let t = Instant::now();
    let opened = ok(&svc, "open", json!({ "url": fixtures.url("/engine/basic") })).await;
    let open_ms = ms(t);
    let page = opened["pageId"].as_str().unwrap().to_owned();
    assert_eq!(opened["mode"], json!("shared-hidden"), "{opened}");
    // macOS hides by minimizing, so the agent window must be minimized as Chrome itself reports it. A
    // `focused: false` create once left it normal, on the owner's screen.
    if cfg!(target_os = "macos") {
        let state = window_state_of(&browser, &fixtures.url("/engine/basic")).await;
        assert_eq!(state, "minimized", "the agent window is hidden");
    }

    let t = Instant::now();
    let snap = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    let snap_ms = ms(t);
    assert_eq!(snap["title"], json!("Browser fixture"), "{snap}");

    let t = Instant::now();
    ok(&svc, "act", json!({ "pageId": page, "action": "fill", "selector": "#name", "text": "lane four" }))
        .await;
    let act_ms = ms(t);
    let shot = ok(&svc, "screenshot", json!({ "pageId": page })).await;
    assert!(shot["data"].as_str().unwrap().starts_with("/9j/"), "a hidden window still paints");
    masked_through_the_bridge(&svc, &fixtures).await;

    let t = Instant::now();
    let shown = ok(&svc, "show", json!({ "pageId": page })).await;
    let show_ms = ms(t);
    assert_eq!(shown["handoff"], json!("actual-tab"), "{shown}");
    let t = Instant::now();
    ok(&svc, "resume", json!({ "pageId": page, "ownerConfirmed": true })).await;
    let resume_ms = ms(t);
    let after = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert_eq!(after["paused"], json!(false), "{after}");
    let closed = ok(&svc, "close", json!({ "pageId": page })).await;
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");
    eprintln!(
        "lane4 timings: connect {connect_ms} ms, open {open_ms} ms, snapshot {snap_ms} ms, act {act_ms} ms, show {show_ms} ms, resume {resume_ms} ms"
    );

    // SR-94: a hand-off's watch reads the shown page through the built extension's `lookFor`, and wakes a
    // `check_wait` with the category alone once a phrase is new there, never on what the owner types. The
    // test's own CDP session stands in for the owner: it types the phrase into the card field and an editor,
    // then adds the page's answer, as the site would after their payment.
    let cart = fixtures.url("/handoff/cart");
    let page = ok(&svc, "open", json!({ "url": cart })).await["pageId"].as_str().unwrap().to_owned();
    let wake_on = json!({ "confirm": ["Payment received"], "error": ["Payment declined"] });
    let shown = ok(&svc, "show", json!({ "pageId": page, "wakeOn": wake_on })).await;
    assert_eq!(shown["handoffWake"]["state"], json!("watching"), "{shown}");
    let token =
        shown["handoffWake"]["wake"].as_str().unwrap().rsplit_once(" handoff-wait ").unwrap().1.to_owned();
    let waiting = {
        let (port, auth) = (svc.endpoint.port, svc.endpoint.token.clone());
        let ask = json!({ "watch": token, "kind": "handoff" });
        tokio::task::spawn_blocking(move || common::rpc(port, &auth, "check_wait", &ask, "l4"))
    };
    let target = target_of(&browser, &cart).await.expect("the cart page");
    let owner = browser
        .connection()
        .send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))
        .await
        .unwrap();
    let owner = phantab_cdp::SessionId(owner["sessionId"].as_str().unwrap().to_owned());
    let run = async |expression: &str| {
        browser
            .connection()
            .send(Some(&owner), "Runtime.evaluate", json!({ "expression": expression }))
            .await
            .unwrap();
    };
    run("document.getElementById('card').value = 'Payment declined'; \
         document.body.insertAdjacentHTML('beforeend', '<div contenteditable>Payment declined</div>')")
    .await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(!waiting.is_finished(), "what the owner typed is not read");
    run("document.body.insertAdjacentHTML('beforeend', '<h2>Payment declined</h2>')").await;
    let t = Instant::now();
    let woke =
        tokio::time::timeout(Duration::from_secs(10), waiting).await.expect("no wake in 10 s").unwrap();
    assert_eq!(woke["result"], json!({ "kind": "handoff", "state": "error", "pageId": page }), "{woke}");
    eprintln!("lane4 hand-off wake: error {} ms after the page changed", ms(t));
    let still = ok(&svc, "pages", json!({})).await;
    assert!(still.to_string().contains("\"paused\":true"), "the owner keeps the page: {still}");
    ok(&svc, "resume", json!({ "pageId": page, "ownerConfirmed": true })).await;
    ok(&svc, "close", json!({ "pageId": page })).await;

    // A hidden page's dialogs: Chrome drew its "Leave site?" on the owner's screen with no window behind it,
    // and the close or navigation waited for an answer. The extension answers them and the agent is told.
    let opened = ok(&svc, "open", json!({ "url": fixtures.url("/engine/dialogs") })).await;
    // Every new agent window is hidden, also after the owner was shown and closed one.
    if cfg!(target_os = "macos") {
        let state = window_state_of(&browser, &fixtures.url("/engine/dialogs")).await;
        assert_eq!(state, "minimized", "the second agent window is hidden");
    }
    let page = opened["pageId"].as_str().unwrap().to_owned();
    let act = |action: Value| {
        let mut args = action;
        args["pageId"] = json!(page);
        ok(&svc, "act", args)
    };
    let asked = act(json!({ "action": "click", "selector": "#ask" })).await;
    assert_eq!(
        asked["dialogs"],
        json!([{ "type": "confirm", "message": "Delete it?", "answer": "dismissed" }]),
        "{asked}"
    );
    let told = act(json!({ "action": "click", "selector": "#tell" })).await;
    assert_eq!(
        told["dialogs"],
        json!([{ "type": "alert", "message": "Saved", "answer": "accepted" }]),
        "{told}"
    );
    let snap = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert!(snap["text"].as_str().unwrap_or_default().contains("told"), "{snap}");
    assert!(snap.get("dialogs").is_none(), "each dialog is reported once: {snap}");
    // A key press is user activation, which Chrome needs before it asks "Leave site?".
    act(json!({ "action": "press", "key": "a" })).await;
    let t = Instant::now();
    let left = act(json!({ "action": "navigate", "url": fixtures.url("/engine/basic") })).await;
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "the navigation did not wait on Leave site? ({} ms)",
        ms(t)
    );
    assert!(left.get("dialogs").is_none(), "the accepted leave is the navigation asked for: {left}");
    act(json!({ "action": "navigate", "url": fixtures.url("/engine/dialogs") })).await;
    act(json!({ "action": "press", "key": "a" })).await;
    // Closing it must ask nothing: Chrome restored the minimized window to draw that "Leave site?", on the
    // owner's screen until the window went (docs/MAC.md). The extension closes a hidden page without running
    // its beforeunload, so no dialog opens and the window stays minimized all through the close. A CDP
    // session of the test's own sees the page's dialogs; it answers none.
    let dialogs = fixtures.url("/engine/dialogs");
    let target = target_of(&browser, &dialogs).await.expect("the dialogs page");
    let mut page_events = watch_dialogs(&browser, &target).await;
    #[cfg(target_os = "macos")]
    let (polling, stop) = watch_close(&browser, &target).await;
    let t = Instant::now();
    let closed = ok(&svc, "close", json!({ "pageId": page })).await;
    let close_ms = ms(t);
    assert!(t.elapsed() < Duration::from_secs(5), "the close did not wait on Leave site? ({close_ms} ms)");
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");
    let deadline = Instant::now() + Duration::from_secs(2);
    while target_of(&browser, &dialogs).await.is_some() {
        assert!(Instant::now() < deadline, "the dialogs page is still open 2 s after its close");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let opened = dialogs_opened(&mut page_events);
    #[cfg(target_os = "macos")]
    {
        stop.store(true, Ordering::SeqCst);
        let seen = polling.await.unwrap();
        assert!(
            seen.iter().all(|s| s == "minimized" || s == "gone"),
            "the hidden window left minimized during its close: {seen:?}; dialogs {opened:?}"
        );
        eprintln!("lane4 hidden close: {close_ms} ms, window states {seen:?}");
    }
    assert!(opened.is_empty(), "closing the hidden page opened a dialog: {opened:?}");

    // A hidden page's popup was a new top-level window that nothing hid, drawn on the owner's screen. It opens
    // as a tab of the agent's own hidden window instead, its opener intact, and goes with that window. Chrome
    // shows the window a new tab lands in, so the window is kept hidden through that too.
    let opened = ok(&svc, "open", json!({ "url": fixtures.url("/engine/popup") })).await;
    let page = opened["pageId"].as_str().unwrap().to_owned();
    let child = fixtures.url("/engine/popup?child");
    let window_of = |url: String| {
        let browser = browser.clone();
        async move {
            let targets = browser.connection().send(None, "Target.getTargets", json!({})).await.unwrap();
            let target = targets["targetInfos"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["type"] == "page" && t["url"] == url)
                .cloned();
            match target {
                Some(t) => Some(
                    browser
                        .connection()
                        .send(None, "Browser.getWindowForTarget", json!({ "targetId": t["targetId"] }))
                        .await
                        .unwrap()["windowId"]
                        .clone(),
                ),
                None => None,
            }
        }
    };
    let home = window_of(fixtures.url("/engine/popup")).await.expect("the agent page");
    // macOS hides an agent window by minimizing it (docs/MAC.md), and Chrome restores the window a new tab
    // lands in, so the extension minimizes it again: it must read minimized once that has settled.
    #[cfg(target_os = "macos")]
    let window_state = || {
        let browser = browser.clone();
        let home = home.clone();
        async move {
            let bounds = browser
                .connection()
                .send(None, "Browser.getWindowBounds", json!({ "windowId": home }))
                .await
                .unwrap();
            bounds["bounds"]["windowState"].as_str().unwrap_or_default().to_owned()
        }
    };
    // The states the window reads until it reads minimized, for at most 5 s.
    #[cfg(target_os = "macos")]
    let settles_minimized = || async {
        let (deadline, mut seen) = (Instant::now() + Duration::from_secs(5), Vec::<String>::new());
        loop {
            let state = window_state().await;
            if seen.last() != Some(&state) {
                seen.push(state.clone());
            }
            if state == "minimized" || Instant::now() >= deadline {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    #[cfg(target_os = "macos")]
    {
        let seen = settles_minimized().await;
        assert_eq!(
            seen.last().map(String::as_str),
            Some("minimized"),
            "the agent window is hidden: {seen:?}; by target: {}; the extension sees {}; set by CDP it reads {}",
            window_state_of(&browser, &fixtures.url("/engine/popup")).await,
            extension_view(&browser).await,
            {
                let _ = browser
                    .connection()
                    .send(
                        None,
                        "Browser.setWindowBounds",
                        json!({ "windowId": home, "bounds": { "windowState": "minimized" } }),
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(1000)).await;
                window_state().await
            }
        );
    }
    #[cfg(windows)]
    let visible_before = phantab_window::platform().snapshot().await.unwrap().chrome_windows;
    ok(&svc, "act", json!({ "pageId": page, "action": "click", "selector": "#pop" })).await;
    ok(&svc, "wait", json!({ "pageId": page, "text": "Opener kept" })).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    #[cfg(target_os = "macos")]
    {
        let seen = settles_minimized().await;
        assert_eq!(
            seen.last().map(String::as_str),
            Some("minimized"),
            "the popup left the agent window shown: {seen:?}; the extension sees {}",
            extension_view(&browser).await
        );
    }
    #[cfg(windows)]
    {
        let shown: Vec<_> = phantab_window::platform()
            .snapshot()
            .await
            .unwrap()
            .chrome_windows
            .into_iter()
            .filter(|w| !visible_before.contains(w))
            .collect();
        assert!(shown.is_empty(), "the popup showed a window on the desktop: {shown:?}");
    }
    assert_eq!(
        window_of(child.clone()).await,
        Some(home.clone()),
        "the popup is a tab of the agent's window"
    );
    // The popup made the hidden window Chrome's last used one, where Chrome opens a link clicked in another
    // app: it comes to the owner's window instead. A second start of Chrome hands its address over as such a
    // click does. (macOS sends a click as an event to the app, which this cannot make.)
    #[cfg(windows)]
    {
        let view = || async { serde_json::from_str::<Value>(&extension_view(&browser).await).unwrap() };
        let before = view().await;
        assert_eq!(before["lastUsed"], home, "the hidden window is where Chrome opens the link: {before}");
        let clicked = fixtures.url("/engine/basic?clicked-in-another-app");
        let mut second = Command::new(&chrome)
            .arg(format!("--user-data-dir={}", user_data.display()))
            .args(["--single-argument", &clicked])
            .spawn()
            .unwrap();
        // In front in a window that is not the agent's, with its sound.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut after = view().await;
        while !after["windows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] != home && w["id"] == after["lastUsed"] && w["active"][0] == json!(clicked))
        {
            assert!(Instant::now() < deadline, "the clicked link stayed hidden: {after}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            after = view().await;
        }
        // The second Chrome only hands its address over, then exits.
        while second.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = second.kill();
                panic!("the running Chrome did not take the link");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(window_of(child.clone()).await, Some(home.clone()), "the page's own popup stays hidden");
    }
    let shot = ok(&svc, "screenshot", json!({ "pageId": page })).await;
    assert!(shot["data"].as_str().unwrap().starts_with("/9j/"), "the agent page still paints");
    let closed = ok(&svc, "close", json!({ "pageId": page })).await;
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");
    assert_eq!(window_of(child).await, None, "the popup went with the agent's window");

    // A password manager's menu in the field a sign-in page focuses while it loads (Shopify's admin)
    // detached the page during the open, which closed its window: "The page was not opened and its
    // window was closed; open it again", every time. The open now clears the menu and goes on. The
    // stand-in is loaded only for this step: later pages here have fields of their own.
    let menu = browser
        .connection()
        .send(None, "Extensions.loadUnpacked", json!({ "path": phantab_testkit::foreign_extension_dir() }))
        .await
        .unwrap();
    let menu_id = menu["id"].as_str().unwrap().to_owned();
    let t = Instant::now();
    let opened = rpc(&svc, "open", json!({ "url": fixtures.url("/engine/autofocus") }), "l4").await;
    let menu_open_ms = ms(t);
    let opened = opened.unwrap_or_else(|e| panic!("the open with a menu in its focused field failed: {e}"));
    let page = opened["pageId"].as_str().unwrap().to_owned();
    let snap = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert_eq!(snap["title"], json!("Autofocus fixture"), "{snap}");
    let pages = ok(&svc, "pages", json!({})).await;
    let listed = pages.as_array().unwrap().iter().find(|p| p["pageId"] == json!(page)).cloned();
    assert!(listed.as_ref().is_some_and(|p| p["detached"].is_null()), "{pages}");
    let closed = ok(&svc, "close", json!({ "pageId": page })).await;
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");
    // Left loaded, the stand-in's menu would detach an action on a later page here, which fails it
    // (SR-35) far from this cause.
    browser
        .connection()
        .send(None, "Extensions.uninstall", json!({ "id": menu_id }))
        .await
        .expect("Extensions.uninstall: this Chrome cannot remove the stand-in password manager");
    eprintln!("lane4 menu: open {menu_open_ms} ms");

    // SR-76: a second profile, driven by name through the same calls. A second start with the same
    // user-data dir hands its command line to the running Chrome, which opens Profile 2 (made new) and
    // exits; that window's tab is the owner's own. Extensions.loadUnpacked loads into the last-active
    // profile, and the load lasts only for this Chrome run, so the copy is loaded once Profile 2's window is
    // the active one. Opening that window does not make it so: Windows keeps a background process's new
    // window from the foreground, so the usual profile could stay last-active and take the copy, and Profile
    // 2 then never connected (about 3 runs in 27 on Windows, 2026-12). So the test activates the owner's
    // tab itself, and loads once Extensions.getExtensions, which answers for the same last-active profile,
    // no longer lists the usual profile's bridge.
    let owner_tab = fixtures.url("/engine/popup");
    let mut cmd = Command::new(&chrome);
    for (k, v) in env.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    let handed = cmd
        .arg(format!("--user-data-dir={}", user_data.display()))
        .arg(format!("--profile-directory={other}"))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--use-mock-keychain",
            "--password-store=basic",
            "--window-position=-2400,-2400",
            "--window-size=800,600",
        ])
        .arg(&owner_tab)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(handed.success(), "the second start handed Profile 2 to the running Chrome: {handed}");
    // The bridge the last-active profile lists, if any.
    let last_active_bridge = || async {
        let listed = browser.connection().send(None, "Extensions.getExtensions", json!({})).await.unwrap();
        let ours = listed["extensions"].as_array().unwrap().iter().find(|e| e["id"] == json!(id)).cloned();
        ours.map(|e| PathBuf::from(e["path"].as_str().unwrap()))
    };
    let end = Instant::now() + Duration::from_secs(20);
    let owner_target = loop {
        if let Some(target) = target_of(&browser, &owner_tab).await {
            break target;
        }
        assert!(Instant::now() < end, "Chrome opened no {other} window with the owner's tab");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    loop {
        browser
            .connection()
            .send(None, "Target.activateTarget", json!({ "targetId": owner_target }))
            .await
            .unwrap();
        let listed = last_active_bridge().await;
        if listed.is_none() {
            break;
        }
        assert!(
            Instant::now() < end,
            "{other}'s window never became the active one: the last-active profile lists the bridge from {listed:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let t = Instant::now();
    let loaded = browser
        .connection()
        .send(None, "Extensions.loadUnpacked", json!({ "path": other_ext }))
        .await
        .unwrap();
    assert_eq!(loaded["id"], json!(id), "a profile's copy keeps the real ID");
    let (mut status, mut last_error) = (Value::Null, None);
    let end = Instant::now() + Duration::from_secs(45);
    while Instant::now() < end {
        // connect answers with the whole status: the top-level fields are the usual profile's.
        match rpc(&svc, "connect", json!({ "profile": other }), "l4").await {
            Ok(v) => status = v,
            Err(e) => last_error = Some(e),
        }
        if status["otherProfiles"][other]["profileVerified"] == json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let verified = &status["otherProfiles"][other]["profileVerified"];
    assert_eq!(
        verified,
        &json!(true),
        "{other} connects with its own copy: {status}; connect's last error: {}",
        last_error.as_deref().unwrap_or("none")
    );
    let other_connect_ms = ms(t);
    // The load landed where it was meant to: Profile 2 lists its own copy and the usual profile its own.
    for (dir, want) in [(other, &other_ext), ("Default", &ext_dir)] {
        let listed = ["Secure Preferences", "Preferences"].iter().find_map(|f| {
            let prefs: Value =
                serde_json::from_slice(&std::fs::read(user_data.join(dir).join(f)).ok()?).ok()?;
            prefs["extensions"]["settings"][id]["path"].as_str().map(PathBuf::from)
        });
        let listed = listed.unwrap_or_else(|| panic!("{dir} lists no bridge"));
        assert_eq!(
            std::fs::canonicalize(&listed).unwrap(),
            std::fs::canonicalize(want).unwrap(),
            "{dir} lists the bridge from {}",
            listed.display()
        );
    }
    let usual = ok(&svc, "connect", json!({})).await;
    assert_eq!(usual["profileVerified"], json!(true), "the usual profile is still verified: {usual}");
    let both = ok(&svc, "status", json!({})).await;
    assert_eq!(both["otherProfiles"][other]["connected"], json!(true), "{both}");

    let opened = ok(&svc, "open", json!({ "url": fixtures.url("/engine/basic"), "profile": other })).await;
    assert_eq!(opened["mode"], json!("shared-hidden"), "{opened}");
    let page = opened["pageId"].as_str().unwrap().to_owned();
    if cfg!(target_os = "macos") {
        let state = window_state_of(&browser, &fixtures.url("/engine/basic")).await;
        assert_eq!(state, "minimized", "{other}'s agent window is hidden");
    }
    let snap = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert_eq!(snap["title"], json!("Browser fixture"), "{snap}");
    ok(&svc, "act", json!({ "pageId": page, "action": "fill", "selector": "#name", "text": "profile two" }))
        .await;
    // Each profile's tabs are its own: the owner's tab in Profile 2 is listed there and not in the usual
    // profile, and the agent's page is in neither, as an agent holds it.
    let tabs = ok(&svc, "tabs", json!({ "profile": other })).await.to_string();
    assert!(tabs.contains("/engine/popup") && !tabs.contains("/engine/basic"), "{other}'s tabs: {tabs}");
    let tabs = ok(&svc, "tabs", json!({})).await.to_string();
    assert!(!tabs.contains("/engine/popup"), "the usual profile's tabs: {tabs}");
    // Hand-off goes through the page's own link.
    let t = Instant::now();
    let shown = ok(&svc, "show", json!({ "pageId": page })).await;
    let other_show_ms = ms(t);
    assert_eq!(shown["handoff"], json!("actual-tab"), "{other}'s page is shown: {shown}");
    ok(&svc, "resume", json!({ "pageId": page, "ownerConfirmed": true })).await;
    let after = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert_eq!(after["paused"], json!(false), "{after}");
    let closed = ok(&svc, "close", json!({ "pageId": page })).await;
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");

    // Closing every Profile 2 window ends only Profile 2's pages: a usual page still answers. Profile 2
    // is not used again, since its copy, loaded over CDP, leaves with it.
    let usual_url = fixtures.url("/engine/basic?in=usual");
    let other_url = fixtures.url("/engine/basic?in=other");
    let usual_page =
        ok(&svc, "open", json!({ "url": usual_url })).await["pageId"].as_str().unwrap().to_owned();
    let opened = ok(&svc, "open", json!({ "url": other_url, "profile": other })).await;
    let other_page = opened["pageId"].as_str().unwrap().to_owned();
    for url in [&other_url, &owner_tab] {
        let target = target_of(&browser, url).await.unwrap_or_else(|| panic!("no {other} page at {url}"));
        browser.connection().send(None, "Target.closeTarget", json!({ "targetId": target })).await.unwrap();
    }
    let end = Instant::now() + Duration::from_secs(10);
    let mut pages = ok(&svc, "pages", json!({})).await.to_string();
    while pages.contains(&other_page) && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(100)).await;
        pages = ok(&svc, "pages", json!({})).await.to_string();
    }
    assert!(!pages.contains(&other_page), "{other}'s page ended with its window: {pages}");
    assert!(pages.contains(&usual_page), "the usual page is still held: {pages}");
    let snap = ok(&svc, "snapshot", json!({ "pageId": usual_page })).await;
    assert_eq!(snap["title"], json!("Browser fixture"), "the usual page still answers: {snap}");
    // With no window left, Chrome unloads Profile 2 and its host ends (11.5 s in the 2026-11 trials on
    // Windows). Lane 3 asserts what a profile's disconnect ends, so this is a measurement only.
    let t = Instant::now();
    let end = t + Duration::from_secs(20);
    let mut dropped = false;
    while !dropped && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(250)).await;
        dropped = ok(&svc, "status", json!({})).await["otherProfiles"][other]["connected"] == json!(false);
    }
    let drop_note = if dropped {
        format!("link dropped {} ms after its windows", ms(t))
    } else {
        "link still up after 20 s".to_owned()
    };
    let snap = ok(&svc, "snapshot", json!({ "pageId": usual_page })).await;
    assert_eq!(snap["title"], json!("Browser fixture"), "the usual page answers after {other} went: {snap}");
    let closed = ok(&svc, "close", json!({ "pageId": usual_page })).await;
    assert_eq!(closed["closedOwnedTab"], json!(true), "{closed}");
    eprintln!("lane4 {other}: connect {other_connect_ms} ms, show {other_show_ms} ms, {drop_note}");

    // A dropped service link, like a worker start, closes the hidden windows the service left (cleanup in
    // background.ts). cleanup detached the page first and then called chrome.windows.remove, so the page's
    // "Leave site?" had nobody to answer it. Killing the service ends the native host, Chrome drops the
    // extension's port, and the page must close as closeTab closes it: no dialog, the window minimized.
    let opened = ok(&svc, "open", json!({ "url": dialogs })).await;
    let page = opened["pageId"].as_str().unwrap().to_owned();
    ok(&svc, "act", json!({ "pageId": page, "action": "press", "key": "a" })).await;
    let target = target_of(&browser, &dialogs).await.expect("the dialogs page");
    let mut page_events = watch_dialogs(&browser, &target).await;
    #[cfg(target_os = "macos")]
    let (polling, stop) = watch_close(&browser, &target).await;
    let t = Instant::now();
    let mut service = svc.child.take().expect("the service is the test's child");
    service.kill().unwrap();
    service.wait().unwrap();
    // A page left open waits on a dialog; the asserts below name it before the one for the open page.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut gone = false;
    while !gone && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
        gone = target_of(&browser, &dialogs).await.is_none();
    }
    let cleanup_ms = ms(t);
    let opened = dialogs_opened(&mut page_events);
    #[cfg(target_os = "macos")]
    {
        stop.store(true, Ordering::SeqCst);
        let seen = polling.await.unwrap();
        assert!(
            seen.iter().all(|s| s == "minimized" || s == "gone"),
            "the hidden window left minimized during cleanup: {seen:?}; dialogs {opened:?}"
        );
        eprintln!("lane4 cleanup close: {cleanup_ms} ms after the service went, window states {seen:?}");
    }
    assert!(opened.is_empty(), "cleanup opened a dialog: {opened:?}");
    assert!(gone, "the dialogs page is still open {cleanup_ms} ms after the service went");

    chrome_proc.close().await;
    tokio::task::block_in_place(|| drop(svc));
    drop(key);
    assert!(HostKey::is_gone(&host), "the test host registration was removed");
    drop(rt);
    drop(fixtures);
}

/// One test's own service, Chrome and built extension, connected, with no page open yet. The fields drop in
/// this order, so Chrome is gone before the service's folder is.
struct Lane {
    chrome_proc: Chrome,
    browser: Arc<Browser>,
    svc: Service,
    key: HostKey,
    rt: Runtime,
    fixtures: FixtureServer,
    /// Where a paired device reaches Phantab Live ([`live`]), when the test asked for it.
    live: Option<u16>,
}

/// Starts a [`Lane`]; `test` tells its native host from the other tests'.
async fn start_lane(chrome: &Path, test: &str, live: bool) -> Lane {
    start_lane_with(chrome, test, live, false).await
}

/// `signing`: with the fixture provider's login for the fixture site.
async fn start_lane_with(chrome: &Path, test: &str, live: bool, signing: bool) -> Lane {
    let fixtures = FixtureServer::start().unwrap();
    let rt = Runtime::new();
    let host = format!("{TEST_HOST_PREFIX}{}_{test}", std::process::id());
    let ext_dir = rt.path().join("extension");
    build_extension(&host, &ext_dir);
    let manifest = rt.path().join(format!("{host}.json"));
    let id = phantab::bridge::EXTENSION_ID.as_str();
    let body = json!({
        "name": host, "description": "phantab lane-4 test host", "path": BIN, "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{id}/")],
    });
    std::fs::write(&manifest, body.to_string()).unwrap();
    let user_data = rt.path().join("chrome-l4");
    std::fs::create_dir_all(&user_data).unwrap();
    let key = HostKey::register(&host, &manifest, &user_data);
    let mut config =
        json!({ "profileDirectory": "Default", "userDataDir": user_data, "chromeExecutable": chrome });
    let (svc, live) = tokio::task::block_in_place(|| {
        if signing {
            config["signInProviders"] = rt.sign_in_providers(&fixtures.origin());
        }
        if !live {
            rt.write_config(&config);
            return (rt.serve_with(&[("PHANTAB_TEST_ALLOW_LOOPBACK", "1")][..usize::from(signing)]), None);
        }
        config["remoteViewer"] = json!({
            "publicBaseUrl": format!("http://{LIVE_HOST}"),
            "trustedIdentity": { "header": "X-Owner", "equals": "owner" },
        });
        let (svc, ports) = rt.serve_viewer(&mut config, ViewerPorts::pick(false), || rt.serve());
        (svc, Some(ports.live))
    });

    let env = rt.command(&[]);
    let mut cmd = Command::new(chrome);
    for (k, v) in env.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    let child = cmd
        .arg(format!("--user-data-dir={}", user_data.display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            "--enable-unsafe-extension-debugging",
            "--use-mock-keychain",
            "--password-store=basic",
            "--window-position=-2400,-2400",
            "--window-size=800,600",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut chrome_proc = Chrome { child, browser: None };
    let port_file = user_data.join("DevToolsActivePort");
    let end = Instant::now() + Duration::from_secs(20);
    let ws = loop {
        if let Ok(text) = std::fs::read_to_string(&port_file) {
            let mut lines = text.lines();
            if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                break format!("ws://127.0.0.1:{port}{path}");
            }
        }
        assert!(Instant::now() < end, "Chrome wrote no DevToolsActivePort");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let browser = Arc::new(Browser::connect(&ws).await.unwrap());
    chrome_proc.browser = Some(Arc::clone(&browser));
    browser.connection().send(None, "Extensions.loadUnpacked", json!({ "path": ext_dir })).await.unwrap();
    let mut status = Value::Null;
    let end = Instant::now() + Duration::from_secs(45);
    while Instant::now() < end {
        status = rpc(&svc, "connect", json!({}), "a").await.unwrap_or(Value::Null);
        if status["profileVerified"] == json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(status["profileVerified"], json!(true), "{status}");
    Lane { chrome_proc, browser, svc, key, rt, fixtures, live }
}

const LIVE_HOST: &str = "live.test:8490";

/// Watches the one agent page there is on Phantab Live, as a paired device does: `route` is `preview` (its
/// tile) or `expand` (large). `phantab watch` would open Live in Chrome and take the owner's focus.
fn live(port: u16, route: &str) -> common::Pictures {
    let origin = format!("http://{LIVE_HOST}");
    let owner = [("Host", LIVE_HOST), ("X-Owner", "owner"), ("Origin", origin.as_str())];
    let connected = common::request(port, "POST", "/view/live/connect", &owner, b"").unwrap();
    let cookie = connected.header("set-cookie").unwrap();
    let known = [&owner[..], &[("Cookie", cookie.split(';').next().unwrap())]].concat();
    let list = common::request(port, "POST", "/view/live/list", &known, b"").unwrap().json();
    let id = list["active"][0]["id"].as_str().unwrap_or_else(|| panic!("no page on Live: {list}"));
    let watched = [&known[..], &[("X-Phantab-Request", id)]].concat();
    common::stream(port, &format!("/view/live/{route}"), &watched, b"")
        .unwrap_or_else(|r| panic!("{route}: {} {}", r.status, String::from_utf8_lossy(&r.body)))
}

/// CPU seconds Chrome's processes have used so far.
async fn chrome_cpu(browser: &Browser) -> f64 {
    let info = browser.connection().send(None, "SystemInfo.getProcessInfo", json!({})).await.unwrap();
    info["processInfo"].as_array().unwrap().iter().filter_map(|p| p["cpuTime"].as_f64()).sum()
}

/// A hidden page nobody is using draws a few frames a second, not the screen's full rate (extension
/// `REST_AFTER`), and notices nothing: it stays visible to itself and its timers run. The next call finds it
/// drawing again: a picture shows what changed meanwhile, and a click works. The page is animated, as a page
/// with a spinner or a video is. macOS keeps drawing under focus emulation alone (docs/MAC.md), so the frame
/// count is Windows' only. Shows no window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_page_rests_while_unused_and_wakes_for_the_next_call() {
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let Lane { fixtures, rt, svc, chrome_proc, browser, key, live: port } =
        start_lane(&chrome, "rest", true).await;
    let url = fixtures.url("/engine/basic");
    let opened = ok(&svc, "open", json!({ "url": url })).await;
    assert_eq!(opened["mode"], json!("shared-hidden"), "{opened}");
    let page = opened["pageId"].as_str().unwrap().to_owned();

    // The test's own session: what it asks does not pass the extension, so it wakes nothing.
    let target = target_of(&browser, &url).await.unwrap();
    let session = browser
        .connection()
        .send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))
        .await
        .unwrap();
    let session = phantab_cdp::SessionId(session["sessionId"].as_str().unwrap().to_owned());
    let look = |expression: &'static str| {
        let (browser, session) = (Arc::clone(&browser), session.clone());
        async move {
            let ask = json!({ "expression": expression, "returnByValue": true });
            let v = browser.connection().send(Some(&session), "Runtime.evaluate", ask).await.unwrap();
            assert!(v["exceptionDetails"].is_null(), "{v}");
            v["result"]["value"].clone()
        }
    };
    look(
        "window.seen = { frames: 0, ticks: 0, told: [], clicks: 0 };
         const box = document.body.appendChild(document.createElement('canvas'));
         box.id = 'moving'; box.width = 600; box.height = 300;
         const pen = box.getContext('2d');
         (function draw() {
           seen.frames++; pen.clearRect(0, 0, 600, 300);
           for (let i = 0; i < 40; i++) pen.fillRect((seen.frames * 3 + i * 40) % 600, i * 7, 30, 5);
           requestAnimationFrame(draw);
         })();
         setInterval(() => seen.ticks++, 100);
         for (const kind of ['visibilitychange', 'freeze', 'pagehide']) document.addEventListener(kind, () => seen.told.push(kind));
         for (const kind of ['blur', 'focus']) window.addEventListener(kind, () => seen.told.push(kind));
         0",
    )
    .await;
    // Frames, timer ticks and Chrome's CPU per second over `secs`.
    let measure = |secs: u32| {
        let look = &look;
        let browser = &browser;
        async move {
            let (cpu, t) = (chrome_cpu(browser).await, Instant::now());
            let before = look("[seen.frames, seen.ticks]").await;
            tokio::time::sleep(Duration::from_secs(secs.into())).await;
            let after = look("[seen.frames, seen.ticks]").await;
            let took = t.elapsed().as_secs_f64();
            let per_s = |i: usize| (after[i].as_f64().unwrap() - before[i].as_f64().unwrap()) / took;
            (per_s(0), per_s(1), (chrome_cpu(browser).await - cpu) / took * 100.0)
        }
    };

    // Used: a snapshot every second, less than the extension's wait for a rest.
    let used = async {
        loop {
            ok(&svc, "snapshot", json!({ "pageId": page })).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    // On a busy PC Chrome's hidden renderer, at idle priority, gets hardly any time: neither its frames nor its
    // timers then say anything, so each state is measured again until the PC lets the page run.
    let end = Instant::now() + Duration::from_secs(60);
    let awake = async {
        loop {
            let m = measure(4).await;
            if m.0 > 25.0 || Instant::now() > end {
                return m;
            }
        }
    };
    let (frames, ticks, cpu) = tokio::select! { m = awake => m, () = used => unreachable!() };
    eprintln!("lane4 rest: used, {frames:.1} frames/s, {ticks:.1} ticks/s, Chrome {cpu:.1}% of a core");
    assert!(frames > 25.0, "a used hidden page draws: {frames:.1} frames/s");

    let rests = |when: &'static str| {
        let measure = &measure;
        async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let end = Instant::now() + Duration::from_secs(60);
            let (frames, ticks, cpu) = loop {
                let m = measure(6).await;
                if m.1 > 7.0 || Instant::now() > end {
                    break m;
                }
            };
            eprintln!(
                "lane4 rest: {when}, {frames:.1} frames/s, {ticks:.1} ticks/s, Chrome {cpu:.1}% of a core"
            );
            // A page Chrome counts as hidden gets one tick a second. More shows it is not one, on a busy PC too.
            assert!(ticks > 1.5, "{when}, a resting page's timers run: {ticks:.1} of 10 a second");
            if cfg!(windows) {
                assert!(frames < 10.0, "{when}, an unused hidden page still draws {frames:.1} frames/s");
            }
        }
    };
    rests("resting").await;
    assert_eq!(look("document.visibilityState + ' ' + document.hasFocus()").await, json!("visible true"));

    // Changed while it rests, by the page itself. The picture is of now, not of the last frame drawn.
    look(
        "const now = document.body.appendChild(document.createElement('button'));
         now.id = 'now'; now.textContent = 'now'; now.onclick = () => seen.clicks++;
         now.style.cssText = 'position:fixed;inset:0;background:#f0f;z-index:9';
         0",
    )
    .await;
    let t = Instant::now();
    let shot = ok(&svc, "screenshot", json!({ "pageId": page, "format": "png" })).await;
    let shot_ms = ms(t);
    let (magenta, all) = magenta_of(&shot);
    assert!(magenta * 10 > all * 9, "the picture shows the page as it is now: {magenta} of {all} pixels");
    tokio::time::sleep(Duration::from_secs(4)).await;
    let t = Instant::now();
    ok(&svc, "act", json!({ "pageId": page, "action": "click", "selector": "#now" })).await;
    let click_ms = ms(t);
    assert_eq!(look("seen.clicks").await, json!(1), "a click right after a rest lands");
    eprintln!("lane4 rest: after a rest, screenshot {shot_ms} ms, click {click_ms} ms");
    assert_eq!(look("seen.told").await, json!([]), "the page was told of no rest");
    // It covers all that moves, and Live sends no picture twice.
    look("now.remove(); 0").await;

    // A tab the page opens has Chrome show the window again, and the keeper hide it again in the middle of
    // that show: Chrome misses such a hide unless it is told (`tell_due` in phantab-window).
    let ask = json!({ "expression": "window.open('about:blank#opened'); 0", "userGesture": true });
    browser.connection().send(Some(&session), "Runtime.evaluate", ask).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let opened = target_of(&browser, "about:blank#opened").await.expect("the page opened a tab");
    browser.connection().send(None, "Target.closeTarget", json!({ "targetId": opened })).await.unwrap();
    rests("resting after a popup").await;

    // Someone watches it on Live while no agent uses it: it draws at once, and for as long as they watch,
    // well past `REST_AFTER`. When they stop, it rests again.
    for route in ["preview", "expand"] {
        // Live shows a page for five minutes after its agent's last call.
        ok(&svc, "snapshot", json!({ "pageId": page })).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let t = Instant::now();
        let watching = tokio::task::block_in_place(|| live(port.unwrap(), route));
        let pictures = || watching.all().iter().filter(|p| !p.jpeg.is_empty()).count();
        while pictures() < 3 {
            assert!(t.elapsed() < Duration::from_secs(20), "{route}: {} pictures", pictures());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let third_ms = ms(t);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let end = Instant::now() + Duration::from_secs(60);
        let (shown, (frames, ticks, cpu)) = loop {
            let (before, t) = (pictures(), Instant::now());
            let m = measure(6).await;
            let shown = f64::from(u32::try_from(pictures() - before).unwrap()) / t.elapsed().as_secs_f64();
            if (m.0 > 25.0 && shown > 8.0) || Instant::now() > end {
                break (shown, m);
            }
        };
        eprintln!(
            "lane4 rest: watched ({route}), third picture after {third_ms} ms, {shown:.1} pictures/s, \
             {frames:.1} frames/s, {ticks:.1} ticks/s, Chrome {cpu:.1}% of a core"
        );
        assert!(frames > 25.0, "a watched page draws: {frames:.1} frames/s");
        assert!(shown > 8.0, "whoever watches sees it move: {shown:.1} pictures/s");
        assert!(watching.ended().is_none(), "Live still shows it");
        drop(watching);
        rests("resting after it was watched").await;
    }

    ok(&svc, "close", json!({ "pageId": page })).await;
    chrome_proc.close().await;
    drop(svc);
    drop(key);
    drop(rt);
    drop(fixtures);
}

/// A password manager's menu opens in each field that gets the focus, and Chrome cuts phantab off the tab for
/// it: on the fill's own focus, on a click's or a Tab's, and again when the re-attach gives the page its focus
/// back. The text still goes in, once. The stand-in opens its menu 30 ms after the focus, as Bitwarden does,
/// with fresh frames on the first two focuses. Before it is loaded, the boxes whose own focus opens
/// something (a search dialog, a calendar, a list) take a fill as they do a person's typing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typing_goes_on_through_a_password_managers_menu() {
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let Lane { fixtures, rt, svc, chrome_proc, browser, key, .. } = start_lane(&chrome, "menu", false).await;

    // A session of the test's own on the page, which another extension's menu does not cut.
    let see = async |url: &str, expression: &str| {
        let target = target_of(&browser, url).await.expect("the page");
        let attach = json!({ "targetId": target, "flatten": true });
        let session = browser.connection().send(None, "Target.attachToTarget", attach).await.unwrap();
        let session = phantab_cdp::SessionId(session["sessionId"].as_str().unwrap().to_owned());
        let ask = json!({ "expression": expression, "returnByValue": true });
        let v = browser.connection().send(Some(&session), "Runtime.evaluate", ask).await.unwrap();
        assert!(v["exceptionDetails"].is_null(), "{v}");
        v["result"]["value"].clone()
    };
    // Runs `acts` on a fresh page at `url`; answers the page's `id=value` of every field with text, and
    // every error, each after its act's number.
    let run = async |url: &str, acts: &[Value]| {
        let opened = ok(&svc, "open", json!({ "url": url })).await;
        assert_eq!(opened["mode"], json!("shared-hidden"), "{opened}");
        let mut said = Vec::new();
        for (i, act) in acts.iter().enumerate() {
            let mut act = act.clone();
            act["pageId"] = opened["pageId"].clone();
            let t = Instant::now();
            match rpc(&svc, "act", act.clone(), "l4").await {
                Ok(_) => eprintln!("lane4 menu: {} {} in {} ms", act["action"], act["selector"], ms(t)),
                Err(e) => said.push(format!("{i}: {e}")),
            }
        }
        let fields = "[...document.querySelectorAll('input')].filter(e => e.value).map(e => `${e.id}=${e.value}`).join()";
        said.push(see(url, fields).await.as_str().unwrap().to_owned());
        // The last re-attach gives the focus back, and the menu comes a while after that.
        let mut menu = json!(false);
        for _ in 0..if url.contains("after=") { 40 } else { 1 } {
            menu = see(url, "!!document.querySelector('phantab-test-menu-button, [data-menu-busy]')").await;
            if menu == json!(true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ok(&svc, "close", json!({ "pageId": opened["pageId"] })).await;
        (said, menu == json!(true))
    };
    let fill = |id: &str, text: &str| json!({ "action": "fill", "selector": format!("#{id}"), "text": text });
    let click = |id: &str| json!({ "action": "click", "selector": format!("#{id}") });
    let at_cursor = |text: &str| json!({ "action": "type", "text": text });
    let mut wrong = Vec::new();
    let mut check = |what: &str, (said, menu): (Vec<String>, bool), want: &str, with_menu: bool| {
        if said != [want] || menu != with_menu {
            wrong.push(format!("{what}: {said:?}, menu {menu}; expected {want}"));
        }
    };

    let plain = fixtures.url("/engine/fields?late=0");
    let fills = [fill("now", "ann@fixture.test"), fill("second", "two"), fill("now", "bo@fixture.test")];
    check(
        "no menu, plain fields",
        run(&plain, &fills).await,
        "now=bo@fixture.test,second=two,dialog-search=old",
        false,
    );
    // The focus moves to the dialog's own box at once, and what is typed goes there, before what it holds.
    let out = run(&plain, &[fill("search", "shoes")]).await;
    check("no menu, a search dialog", out, "dialog-search=shoesold", false);
    let out = run(&format!("{plain}&swap=1"), &[fill("search", "shoes")]).await;
    check("no menu, a search box a dialog replaces", out, "dialog-search=shoesold", false);
    let out = run(&plain, &[fill("date", "2030-01-02")]).await;
    check("no menu, a calendar over the field", out, "date=2030-01-02,dialog-search=old", false);
    let out = run(&plain, &[fill("city", "Bos"), fill("now", "n")]).await;
    check("no menu, a list", out, "now=n,city=Bos,dialog-search=old", false);

    let stand_in = json!({ "path": phantab_testkit::foreign_extension_dir() });
    browser.connection().send(None, "Extensions.loadUnpacked", stand_in).await.unwrap();
    let menu = fixtures.url("/engine/fields?late=1500&after=30&reinit=2");
    let old = ",dialog-search=old";
    let out = run(&menu, &[fill("now", "ann@fixture.test")]).await;
    check("a field that is there", out, &format!("now=ann@fixture.test{old}"), true);
    let out = run(&menu, &[fill("late", "ann@fixture.test")]).await;
    check("a field that comes late", out, "late=ann@fixture.test,dialog-search=old", true);
    let out = run(&menu, &[click("second"), at_cursor("two words")]).await;
    check("a click, then typing", out, &format!("second=two words{old}"), true);
    let out =
        run(&menu, &[click("date"), json!({ "action": "press", "key": "Tab" }), at_cursor("Bos")]).await;
    check("a Tab, then typing", out, &format!("city=Bos{old}"), true);
    // A date box is set and not typed in, and its fill gives it the focus all the same. Its menu opens at once
    // in the second: a fill that does not wait for it is cut in the middle, as on a slow page.
    let out = run(&menu, &[click("second"), fill("day", "2030-01-02")]).await;
    check("a click, then a date", out, &format!("day=2030-01-02{old}"), true);
    let at_once = fixtures.url("/engine/fields?late=1500&after=0&reinit=2");
    let out = run(&at_once, &[click("second"), fill("day", "2030-01-02")]).await;
    check("a click, then a date, the menus at once", out, &format!("day=2030-01-02{old}"), true);
    let out = run(&at_once, &[fill("day", "2030-01-02")]).await;
    check("a date, its menu at once", out, &format!("day=2030-01-02{old}"), true);
    let out = run(&menu, &[fill("search", "shoes")]).await;
    check("a search dialog", out, "dialog-search=shoesold", true);
    let out = run(&format!("{menu}&soon=1"), &[fill("search", "shoes")]).await;
    check("a search dialog from a promise", out, "dialog-search=shoesold", true);
    let out = run(&format!("{menu}&swap=1"), &[fill("search", "shoes")]).await;
    check("a search box a dialog replaces", out, "dialog-search=shoesold", true);
    // The page is busy as the menu opens again, with the guard that takes such frames away on it already. Taken
    // away before the page had heard that Chrome moved it, the frame would stay with Chrome, out of reach, and
    // keep Phantab off the tab until the page ended.
    let busy = fixtures.url("/engine/fields?late=0&after=30&closes=40&reinit=3&nth=2&busy=1500");
    let out = run(&busy, &[fill("now", "ann@fixture.test"), fill("second", "two")]).await;
    check("a page busy as the menu opens", out, &format!("now=ann@fixture.test,second=two{old}"), true);
    // The field the page itself focuses while it loads.
    let out = run(&fixtures.url("/engine/autofocus?after=30&reinit=2"), &[at_cursor("ann")]).await;
    check("a field the page focuses", out, "email=ann", true);
    assert!(wrong.is_empty(), "{wrong:#?}");

    chrome_proc.close().await;
    drop(svc);
    drop(key);
    drop(rt);
    drop(fixtures);
}

/// Docs/ARCHITECTURE.md § Handover, in real Chrome with the built extension. Two clients each hold a
/// hidden page on the same site; `phantab handover` passes them to the next service, which is a new
/// process. Both pages keep their IDs, still answer and act, their windows stay hidden, and no
/// `handover.json` is left behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handover_keeps_two_clients_hidden_pages_in_the_next_service() {
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let Lane { fixtures, rt, mut svc, chrome_proc, browser, key, .. } =
        start_lane(&chrome, "handover", false).await;

    let urls = [fixtures.url("/engine/basic"), format!("{}#b", fixtures.url("/engine/basic"))];
    let mut pages = Vec::new();
    for (client, url) in ["a", "b"].into_iter().zip(&urls) {
        let opened = rpc(&svc, "open", json!({ "url": url }), client).await.unwrap();
        assert_eq!(opened["mode"], json!("shared-hidden"), "{opened}");
        let page = opened["pageId"].as_str().unwrap().to_owned();
        let text = format!("before handover {client}");
        rpc(
            &svc,
            "act",
            json!({ "pageId": page, "action": "fill", "selector": "#name", "text": text }),
            client,
        )
        .await
        .unwrap();
        pages.push((client, page));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    #[cfg(windows)]
    let visible_before = phantab_window::platform().snapshot().await.unwrap().chrome_windows;
    let old_pid = svc.endpoint.pid;

    let t = Instant::now();
    let out = tokio::task::block_in_place(|| rt.command(&["handover"]).output().unwrap());
    let handover_ms = ms(t);
    assert!(out.status.success(), "handover: {}", String::from_utf8_lossy(&out.stderr));
    let said: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    assert_eq!(said["handedOver"], json!(2), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(
        tokio::task::block_in_place(|| svc.wait_exit(Duration::from_secs(10))).is_some(),
        "the old service exited"
    );
    let next = tokio::task::block_in_place(|| rt.wait_endpoint());
    assert_ne!(next.pid, old_pid, "a new service process");
    let next = Service { child: None, endpoint: next };

    for (client, page) in &pages {
        let t = Instant::now();
        let snap = rpc(&next, "snapshot", json!({ "pageId": page }), client).await;
        let snap = snap.unwrap_or_else(|e| panic!("{client}'s page {page} after the handover: {e}"));
        eprintln!("lane4 handover: {client}'s first snapshot after it {} ms", ms(t));
        assert_eq!(snap["title"], json!("Browser fixture"), "{snap}");
        let text = format!("after handover {client}");
        rpc(
            &next,
            "act",
            json!({ "pageId": page, "action": "fill", "selector": "#name", "text": text }),
            client,
        )
        .await
        .unwrap_or_else(|e| panic!("{client} acts after the handover: {e}"));
    }
    assert!(!rt.path().join("handover.json").exists(), "the next service took the file");
    #[cfg(target_os = "macos")]
    for url in &urls {
        assert_eq!(window_state_of(&browser, url).await, "minimized", "{url}'s window stays hidden");
    }
    #[cfg(windows)]
    {
        let shown: Vec<_> = phantab_window::platform()
            .snapshot()
            .await
            .unwrap()
            .chrome_windows
            .into_iter()
            .filter(|w| !visible_before.contains(w))
            .collect();
        assert!(shown.is_empty(), "the handover showed a window on the desktop: {shown:?}");
    }
    for url in &urls {
        assert!(target_of(&browser, url).await.is_some(), "{url} is still open");
    }
    eprintln!("lane4 handover: phantab handover took {handover_ms} ms");

    for (client, page) in &pages {
        rpc(&next, "close", json!({ "pageId": page }), client).await.unwrap();
    }
    chrome_proc.close().await;
    drop(next);
    drop(svc);
    drop(key);
    drop(rt);
    drop(fixtures);
}

/// Turns Developer mode on in the test Chrome's profile, as its switch at `chrome://extensions` does, from
/// a background tab of that page. Chrome keeps it where phantab reads it a few seconds later.
async fn turn_on_developer_mode(browser: &Browser) {
    let made = browser
        .connection()
        .send(None, "Target.createTarget", json!({ "url": "chrome://extensions", "background": true }))
        .await
        .unwrap();
    let target = made["targetId"].as_str().unwrap().to_owned();
    let attached = browser
        .connection()
        .send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))
        .await
        .unwrap();
    let session = phantab_cdp::SessionId(attached["sessionId"].as_str().unwrap().to_owned());
    let expression = "(async () => {
        await chrome.developerPrivate.updateProfileConfiguration({ inDeveloperMode: true });
        return (await chrome.developerPrivate.getProfileConfiguration()).inDeveloperMode;
    })()";
    let end = Instant::now() + Duration::from_secs(15);
    let on = loop {
        let v = browser
            .connection()
            .send(
                Some(&session),
                "Runtime.evaluate",
                json!({ "expression": expression, "awaitPromise": true, "returnByValue": true }),
            )
            .await
            .unwrap();
        if v["result"]["value"] == json!(true) || Instant::now() > end {
            break v;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    assert_eq!(on["result"]["value"], json!(true), "Developer mode: {on}");
    browser.connection().send(None, "Target.closeTarget", json!({ "targetId": target })).await.unwrap();
}

/// The usual profile's `bridgeUpdate` once `done` holds for it, within `within`.
async fn bridge_update_until(svc: &Service, within: Duration, done: impl Fn(&Value) -> bool) -> Value {
    let end = Instant::now() + within;
    loop {
        let status = rpc(svc, "status", json!({}), "l4").await.unwrap_or(Value::Null);
        let update = status["bridgeUpdate"].clone();
        if done(&update) || Instant::now() > end {
            return update;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn open_on_old_worker(svc: &Service, url: &str) -> Value {
    // Hidden Windows tabs require WebAuthn.enable, which 0.6.2 refuses. A regular tab in the
    // test Chrome also holds off the reload. The open after the upgrade still tests a hidden tab.
    let mode = if cfg!(windows) { "visible" } else { "shared-hidden" };
    ok(svc, "open", json!({ "url": url, "mode": mode })).await
}

// Exercise the upgrade's first open even on Windows runners without Chrome or release tags.
#[cfg(windows)]
#[tokio::test]
async fn old_worker_setup_opens_a_page_without_webauthn() {
    const URL: &str = "https://example.com/";
    let rt = Runtime::new();
    rt.install_extension_in_profile();
    let child = rt.command(&["serve"]).env("PHANTAB_TEST_WINDOWS", "none").spawn().unwrap();
    let svc = rt.adopt(child);
    let auth = format!("Bearer {}", svc.endpoint.token);
    let (_, stream) = common::upgrade(svc.endpoint.port, &[("Authorization", &auth)], "/bridge");
    let _ext = common::fake_extension(stream.unwrap(), "old", |m| {
        let result = match m["op"].as_str() {
            Some("createWindow" | "createTab") => json!({ "tabId": 11, "windowId": 3 }),
            Some("send") => match m["args"]["method"].as_str() {
                Some("WebAuthn.enable") => {
                    return json!({ "id": m["id"], "error": "CDP method not allowed: WebAuthn.enable" });
                }
                Some("Page.getFrameTree") => json!({ "frameTree": { "frame": { "id": "F", "url": URL } } }),
                _ => json!({}),
            },
            _ => json!({}),
        };
        json!({ "id": m["id"], "result": result })
    });
    let opened = open_on_old_worker(&svc, URL).await;
    assert!(opened["pageId"].is_string(), "{opened}");
    ok(&svc, "close", json!({ "pageId": opened["pageId"] })).await;
}

/// The upgrade Chrome 158 got wrong, end to end: the bridge worker of 0.6.2 keeps running under this
/// version's files and refuses handover while an agent page is open. The page keeps working and is
/// never reloaded under. Once it is closed, the handover can proceed and the service reloads the
/// bridge by itself, with no click, through the files' `reload.html`, and `phantab update --health` says
/// `current` only when the new worker's handshake names this version's code. Then an open works on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_bridge_worker_is_reloaded_to_this_version_with_no_click() {
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let fixtures = FixtureServer::start().unwrap();
    let rt = Runtime::new();
    let host = format!("{TEST_HOST_PREFIX}{}_old", std::process::id());
    let ext_dir = rt.path().join("extension");
    if build_released_extension("v0.6.2", &host, rt.path(), &ext_dir).is_none() {
        eprintln!("lane4 old-worker skipped: this clone has no tag v0.6.2");
        return;
    }
    let new_dir = rt.path().join("extension-new");
    build_extension(&host, &new_dir);
    let manifest = rt.path().join(format!("{host}.json"));
    let id = phantab::bridge::EXTENSION_ID.as_str();
    let body = json!({
        "name": host, "description": "phantab lane-4 test host", "path": BIN, "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{id}/")],
    });
    std::fs::write(&manifest, body.to_string()).unwrap();
    let user_data = rt.path().join("chrome-l4");
    std::fs::create_dir_all(&user_data).unwrap();
    let key = HostKey::register(&host, &manifest, &user_data);
    rt.write_config(
        &json!({ "profileDirectory": "Default", "userDataDir": user_data, "chromeExecutable": chrome }),
    );
    let mut svc = tokio::task::block_in_place(|| rt.serve());

    let env = rt.command(&[]);
    let mut cmd = Command::new(&chrome);
    for (k, v) in env.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    let child = cmd
        .arg(format!("--user-data-dir={}", user_data.display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--remote-debugging-port=0",
            "--enable-unsafe-extension-debugging",
            "--use-mock-keychain",
            "--password-store=basic",
            "--window-position=-2400,-2400",
            "--window-size=800,600",
            "about:blank",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut chrome_proc = Chrome { child, browser: None };
    let port_file = user_data.join("DevToolsActivePort");
    let end = Instant::now() + Duration::from_secs(20);
    let ws = loop {
        if let Ok(text) = std::fs::read_to_string(&port_file) {
            let mut lines = text.lines();
            if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                break format!("ws://127.0.0.1:{port}{path}");
            }
        }
        assert!(Instant::now() < end, "Chrome wrote no DevToolsActivePort");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let browser = Arc::new(Browser::connect(&ws).await.unwrap());
    chrome_proc.browser = Some(Arc::clone(&browser));
    turn_on_developer_mode(&browser).await;
    browser.connection().send(None, "Extensions.loadUnpacked", json!({ "path": ext_dir })).await.unwrap();
    let mut status = Value::Null;
    let end = Instant::now() + Duration::from_secs(45);
    while Instant::now() < end {
        status = rpc(&svc, "connect", json!({}), "l4").await.unwrap_or(Value::Null);
        if status["profileVerified"] == json!(true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(status["profileVerified"], json!(true), "{status}");
    let update = bridge_update_until(&svc, Duration::from_secs(5), |u| u["state"] == "oldFiles").await;
    assert_eq!(update["state"], json!("oldFiles"), "the 0.6.2 bridge, files and worker: {update}");
    assert_eq!(update["code"], Value::Null, "0.6.2's hello names no code: {update}");

    // An agent page on the old worker, with work in it.
    let opened = open_on_old_worker(&svc, &fixtures.url("/engine/basic")).await;
    let page = opened["pageId"].as_str().unwrap().to_owned();
    ok(&svc, "act", json!({ "pageId": page, "action": "fill", "selector": "#name", "text": "kept work" }))
        .await;
    #[cfg(windows)]
    let visible_before = phantab_window::platform().snapshot().await.unwrap().chrome_windows;
    eprintln!("lane4 old-worker: tabs before: {}", tabs_and_windows(&browser).await);

    // This version's files go in under the running worker, as an update puts them.
    for entry in std::fs::read_dir(&new_dir).unwrap() {
        let entry = entry.unwrap();
        let to = ext_dir.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            let _ = std::fs::remove_dir_all(&to);
            copy_dir(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
    // 0.6.2's worker cannot take a handover: the update leaves the service as it is while the page is
    // open, and says so without asking anyone to click.
    let out = tokio::task::block_in_place(|| rt.command(&["handover"]).output().unwrap());
    let refused = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success() && refused.contains("from before handovers"), "handover: {refused}");
    assert!(!refused.contains("chrome://extensions"), "{refused}");

    // Due, and held off while the agent page is open: through more than the settle and a tick.
    let update = bridge_update_until(&svc, Duration::from_secs(40), |u| u["state"] == "due").await;
    assert_eq!(update["state"], json!("due"), "the old worker under new files, Developer mode on: {update}");
    tokio::time::sleep(Duration::from_secs(40)).await;
    let update = bridge_update_until(&svc, Duration::ZERO, |_| true).await;
    assert_eq!(update["state"], json!("due"), "no reload under an agent page: {update}");
    let snap = ok(&svc, "snapshot", json!({ "pageId": page })).await;
    assert!(snap.to_string().contains("kept work"), "the page's work is kept: {snap}");
    ok(&svc, "close", json!({ "pageId": page })).await;
    #[cfg(windows)]
    eprintln!("lane4 old-worker: after the old page's close: {}", new_windows(&visible_before).await);

    // The next update run hands over now that nothing is open; a reload under way makes it wait a run.
    let old_pid = svc.endpoint.pid;
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        let out = tokio::task::block_in_place(|| rt.command(&["handover"]).output().unwrap());
        if out.status.success() {
            break;
        }
        assert!(Instant::now() < end, "handover: {}", String::from_utf8_lossy(&out.stderr));
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(
        tokio::task::block_in_place(|| svc.wait_exit(Duration::from_secs(10))).is_some(),
        "the old service exited"
    );
    let next = tokio::task::block_in_place(|| rt.wait_endpoint());
    assert_ne!(next.pid, old_pid, "a new service process");
    let next = Service { child: None, endpoint: next };

    // No click from here: the health check waits for the reload and the new worker's handshake.
    let t = Instant::now();
    let out = tokio::task::block_in_place(|| rt.command(&["update", "--health"]).output().unwrap());
    let health_ms = ms(t);
    let said: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    eprintln!("lane4 old-worker: update --health took {health_ms} ms: {said}");
    #[cfg(windows)]
    eprintln!("lane4 old-worker: after the reload: {}", new_windows(&visible_before).await);
    eprintln!("lane4 old-worker: tabs after the reload: {}", tabs_and_windows(&browser).await);
    assert!(
        out.status.success(),
        "health: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(said["state"], json!("current"), "{said}");
    let ours = env!("CARGO_PKG_VERSION");
    assert_eq!(said["bridges"]["Default"], json!({ "state": "current", "code": ours }), "{said}");

    let opened = rpc(&next, "open", json!({ "url": fixtures.url("/engine/basic") }), "l4").await;
    let opened = opened.unwrap_or_else(|e| {
        let log = std::fs::read_to_string(rt.path().join("phantab.log")).unwrap_or_default();
        let targets = String::new();
        panic!("an open on the reloaded bridge: {e}\n--- phantab.log ---\n{log}{targets}")
    });
    let page = opened["pageId"].as_str().unwrap().to_owned();
    let snap = ok(&next, "snapshot", json!({ "pageId": page })).await;
    assert_eq!(snap["title"], json!("Browser fixture"), "an open on the reloaded bridge: {snap}");
    ok(&next, "close", json!({ "pageId": page })).await;
    #[cfg(windows)]
    {
        let shown: Vec<_> = phantab_window::platform()
            .snapshot()
            .await
            .unwrap()
            .chrome_windows
            .into_iter()
            .filter(|w| !visible_before.contains(w))
            .collect();
        // Another run of lane 4 on the same desktop shows its own Chrome's windows, so only this test's
        // Chrome counts.
        let shown = owned_by(&shown, chrome_proc.child.id());
        assert!(
            shown.is_empty(),
            "the reload showed a window on the desktop: {}; this test's Chrome is pid {}",
            describe_windows(&shown),
            chrome_proc.child.id()
        );
    }

    chrome_proc.close().await;
    drop(next);
    drop(svc);
    drop(key);
    drop(rt);
    drop(fixtures);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

/// Each window's owning process and title, for a failure message: a window of the owner's own Chrome is
/// not this test's.
#[cfg(windows)]
fn describe_windows(windows: &[phantab_window::NativeHandle]) -> String {
    let handles: Vec<String> = windows.iter().map(|w| w.0.to_string()).collect();
    let script = format!(
        "Add-Type -Namespace W -Name U -MemberDefinition '[DllImport(\"user32.dll\")] public static extern int GetWindowThreadProcessId(System.IntPtr h, out int p); [DllImport(\"user32.dll\", CharSet=CharSet.Unicode)] public static extern int GetWindowText(System.IntPtr h, System.Text.StringBuilder s, int n);'; foreach ($h in @({})) {{ $p = 0; [void][W.U]::GetWindowThreadProcessId([System.IntPtr]$h, [ref]$p); $t = New-Object System.Text.StringBuilder 512; [void][W.U]::GetWindowText([System.IntPtr]$h, $t, 512); \"$h pid $p '$t'\" }}",
        handles.join(",")
    );
    Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .map_or_else(|e| e.to_string(), |o| String::from_utf8_lossy(&o.stdout).trim().replace("\r\n", "; "))
}

/// The windows of `windows` that process `pid` owns.
#[cfg(windows)]
fn owned_by(windows: &[phantab_window::NativeHandle], pid: u32) -> Vec<phantab_window::NativeHandle> {
    if windows.is_empty() {
        return Vec::new();
    }
    let handles: Vec<String> = windows.iter().map(|w| w.0.to_string()).collect();
    let script = format!(
        "Add-Type -Namespace W -Name U -MemberDefinition '[DllImport(\"user32.dll\")] public static extern int GetWindowThreadProcessId(System.IntPtr h, out int p);'; foreach ($h in @({})) {{ $p = 0; [void][W.U]::GetWindowThreadProcessId([System.IntPtr]$h, [ref]$p); \"$h $p\" }}",
        handles.join(",")
    );
    let out = Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
    let owners = String::from_utf8_lossy(&out.stdout).into_owned();
    // A lookup that failed would hide a shown window, so every window must have its owner.
    assert_eq!(
        owners.lines().filter(|l| !l.trim().is_empty()).count(),
        windows.len(),
        "window owners: {owners}"
    );
    windows.iter().copied().filter(|w| owners.lines().any(|l| l.trim() == format!("{} {pid}", w.0))).collect()
}

/// The Chrome windows on the desktop now that were not in `before`, described.
#[cfg(windows)]
async fn new_windows(before: &[phantab_window::NativeHandle]) -> String {
    let now = phantab_window::platform().snapshot().await.unwrap().chrome_windows;
    let shown: Vec<_> = now.into_iter().filter(|w| !before.contains(w)).collect();
    if shown.is_empty() { "none".to_owned() } else { describe_windows(&shown) }
}

/// Every page target's URL with its window's id and state, for a failure message.
async fn tabs_and_windows(browser: &Browser) -> String {
    let targets = browser.connection().send(None, "Target.getTargets", json!({})).await.unwrap();
    let mut out = Vec::new();
    for t in targets["targetInfos"].as_array().unwrap() {
        if t["type"] != "page" {
            continue;
        }
        let w = browser
            .connection()
            .send(None, "Browser.getWindowForTarget", json!({ "targetId": t["targetId"] }))
            .await
            .unwrap_or(Value::Null);
        out.push(format!("{} in window {} {}", t["url"], w["windowId"], w["bounds"]));
    }
    out.join("; ")
}

/// A sign-in goes on through the menu too, which opens twice once the login is sent, as the page focuses its
/// fields again, also where the page is busy the second time: the login is sent once, the answer is the page's
/// own, and the tab is there for the next call. Kept off the tab, Phantab could only answer `unknown`, which
/// stops the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_goes_on_through_a_password_managers_menu() {
    use phantab_testkit::sign_in::{PASSWORD, USERNAME};
    let Some(chrome) = std::env::var_os("PHANTAB_TEST_CHROME").map(PathBuf::from) else { return };
    if std::env::var("PHANTAB_TEST_REAL_EXTENSION").as_deref() != Ok("1") {
        eprintln!("lane4 skipped: set PHANTAB_TEST_REAL_EXTENSION=1");
        return;
    }
    let Lane { fixtures, rt, svc, chrome_proc, browser, key, .. } =
        start_lane_with(&chrome, "sign_in", false, true).await;
    let stand_in = json!({ "path": phantab_testkit::foreign_extension_dir() });
    browser.connection().send(None, "Extensions.loadUnpacked", stand_in).await.unwrap();
    for (i, menu) in
        ["after=30&closes=40&reinit=3", "after=30&closes=40&reinit=3&nth=2&busy=1500"].into_iter().enumerate()
    {
        let url = fixtures.url(&format!("/sign-in/refocus?{menu}"));
        let opened = ok(&svc, "open", json!({ "url": url })).await;
        let t = Instant::now();
        let signed = ok(&svc, "sign_in", json!({ "pageId": opened["pageId"] })).await;
        eprintln!("lane4 sign-in: ?{menu} in {} ms: {signed}", ms(t));
        assert_eq!(signed["status"], json!("still-asking"), "?{menu}: {signed}");
        let posts = fixtures.posts();
        assert_eq!(posts.len(), i + 1, "?{menu}: sent once: {posts:?}");
        let sent = (posts[i].form("user"), posts[i].form("pass"));
        assert_eq!(sent, (Some(USERNAME.to_owned()), Some(PASSWORD.to_owned())), "?{menu}");
        ok(&svc, "snapshot", json!({ "pageId": opened["pageId"] })).await;
        ok(&svc, "close", json!({ "pageId": opened["pageId"] })).await;
    }

    chrome_proc.close().await;
    drop(svc);
    drop(key);
    drop(rt);
    drop(fixtures);
}
