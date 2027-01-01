//! A fake bridge extension backed by a real headless Chrome over CDP (lane 3, docs/TESTING.md): every
//! bridge op the extension's `background.ts` offers, done with the browser's own protocol instead of
//! `chrome.debugger`, `chrome.tabs` and `chrome.windows`.
//!
//! - `createWindow`/`createTab` open a new target (`Target.createTarget`); a tab id is a counter mapped
//!   to its target id.
//! - `attach` is `Target.attachToTarget{flatten}`; `send` goes to that session, or to a child session
//!   the page attached beneath it (`sessionId`, as `chrome.debugger` passes it). Events come back as
//!   `{event:'cdp',tabId,sessionId?,method,params}`; a detach Chrome made posts `{event:'detach'}` after
//!   200 ms with `tabOpen`, as the extension does; a closed tab posts `{event:'removed'}`.
//! - Events are forwarded as the extension forwards them: only the welcome's `events`, never an
//!   `...ExtraInfo` one, and a developer-tools one (SR-90) only with `devTools` declared, from a tab's own
//!   target, for a tab whose console (`Log.enable`) or network (`Network.enable`) the service started
//!   recording. [`CdpExtension::traffic`] counts what Chrome sent and what crossed.
//! - `liveCast` starts the tab's screencast at the size asked, its pictures forwarded whatever the welcome
//!   says and acked only by the service's `liveCastAck`; `liveCastStop` stops it, as does a detach.
//! - `keepRendering` is a no-op (headless always renders); `markShown`, `windowState` and
//!   `clearForeignFrames` keep the extension's agent-window bookkeeping and refusals.
//! - A dialog in a hidden agent window is answered here, as the extension's `answerHiddenDialog` does:
//!   leave and alert accepted, confirm and prompt dismissed, unless `answerNextDialog` set the next answer.
//!
//! Only the Chrome this test launched, with a temporary profile. Window strategy `None`
//! (`PHANTAB_TEST_WINDOWS=none`) goes with it: these windows are headless and never on screen.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash as _, Hasher as _};
use std::net::TcpStream as StdTcpStream;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use phantab_cdp::{Browser, CdpError, LaunchOptions, SessionId, Transport as _, TransportEvent};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{OnceCell, mpsc};
use tokio::task::JoinHandle;

#[derive(Default)]
struct State {
    next_tab: i64,
    /// tabId → targetId.
    tabs: HashMap<i64, String>,
    /// tabId → its debugger session and event forwarder.
    attached: HashMap<i64, (SessionId, JoinHandle<()>)>,
    /// Agent windows this extension created: windowId → shown.
    agent_windows: HashMap<i64, bool>,
    /// Every `createTab` URL, in order (the viewer's URL carries its token).
    created_tabs: Vec<String>,
    last_created_tab: Option<i64>,
    /// The tab of every `createWindow`, in order.
    window_tabs: Vec<i64>,
    /// Every op the service sent, in order.
    ops: Vec<String>,
    /// Every op and CDP command, timed: `send <tabId> <method>`, `markShown <shown>`, else the op's name.
    /// Also each live picture passed on, `picture <tabId> <hash>`: equal hashes are the same picture.
    timeline: Vec<(Instant, String)>,
    /// The agent's answer for a tab's next dialog (`answerNextDialog`): accept, and a prompt's text.
    next_answers: HashMap<i64, (bool, Option<String>)>,
    /// Whether the welcome declared `devTools` (SR-90).
    dev_tools: bool,
    /// tabId → the recordings the service started on its own target: `console`, `network`, `trace`.
    recording: HashMap<i64, HashSet<&'static str>>,
    /// tabId → the stream its finished trace left, the only handle `IO.read` and `IO.close` reach (SR-91).
    streams: HashMap<i64, String>,
    /// tabId → what Chrome sent this extension, and what it forwarded.
    traffic: HashMap<i64, Traffic>,
    /// Tabs the live view casts (`liveCast`): their screencast's pictures are forwarded, and acked by
    /// the service.
    live: HashSet<i64>,
    /// tabId → the data of its last live picture passed on.
    pictures: HashMap<i64, Value>,
    /// tabId → a cast stuck on its last picture ([`CdpExtension::stick_cast`]): that picture's data, and
    /// the newest event it stood in for.
    stuck: HashMap<i64, (Value, Option<Value>)>,
    /// Tabs detached to hand them to the owner (`detach` with `handed`): only these answer `lookQuiet`
    /// and `lookFor`.
    handed: HashSet<i64>,
}

/// The extension's own in-page read for `lookQuiet`, run here as it is.
const LOOK_QUIET: &str = include_str!("../../../../extension/src/look-quiet.js");
/// The extension's own in-page read for `lookFor` (a hand-off's wake, SR-94), run here as it is.
const LOOK_FOR: &str = include_str!("../../../../extension/src/look-for.js");

/// `State::next_tab` until the first tab is given out.
const NO_TAB_YET: i64 = 100;

impl State {
    /// Whether the test never had a tab, closed ones included.
    fn gave_no_tab(&self) -> bool {
        self.next_tab == NO_TAB_YET
    }

    /// Ends the tab's recordings and forgets its trace's stream (`background.ts`, `stopRecording`).
    fn stop_recording(&mut self, tab: i64) {
        self.recording.remove(&tab);
        self.streams.remove(&tab);
    }
}

/// One tab's CDP events: every one Chrome sent, and those forwarded, of them developer-tools ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub sent: usize,
    pub forwarded: usize,
    pub devtools: usize,
}

/// The recording a developer-tools event belongs to, as `background.ts`'s `recordingOf`.
fn recording_of(method: &str) -> &'static str {
    if method.starts_with("Tracing.") {
        "trace"
    } else if method.starts_with("Network.") {
        "network"
    } else {
        "console"
    }
}

/// Whether the extension forwards `method` from `tab` (`background.ts`, `chrome.debugger.onEvent`).
fn forwards(s: &State, tab: i64, method: &str, child: bool) -> bool {
    if method == phantab_cdp::CAST_FRAME {
        return !child && s.live.contains(&tab);
    }
    if method.ends_with("ExtraInfo") {
        return false;
    }
    if phantab_cdp::reads_devtools_event(method) {
        return s.dev_tools
            && !child
            && s.recording.get(&tab).is_some_and(|r| r.contains(recording_of(method)));
    }
    phantab_cdp::reads_event(method)
}

/// The fake extension; dropping it hangs up.
pub struct CdpExtension {
    pub browser: Arc<TestChrome>,
    state: Arc<Mutex<State>>,
    out: mpsc::UnboundedSender<Value>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for CdpExtension {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
        for (_, (_, t)) in self.state.lock().unwrap().attached.drain() {
            t.abort();
        }
    }
}

/// The test's headless Chrome, and the one that takes its place if it hangs before it gave the test a
/// tab ([`Ext::create`]). A test uses it as the [`Browser`] it is.
pub struct TestChrome {
    options: LaunchOptions,
    first: Browser,
    second: OnceCell<Browser>,
    /// Whether the test used the browser itself: what it did there would be lost with it.
    used: AtomicBool,
}

impl std::ops::Deref for TestChrome {
    type Target = Browser;

    fn deref(&self) -> &Browser {
        self.used.store(true, Ordering::Relaxed);
        self.current()
    }
}

impl TestChrome {
    fn current(&self) -> &Browser {
        self.second.get().unwrap_or(&self.first)
    }

    fn replaceable(&self) -> bool {
        !self.used.load(Ordering::Relaxed) && !self.second.initialized()
    }

    /// Launches the second Chrome, once. The hung one is killed when the test drops both: closing it
    /// would wait on it.
    async fn replace(&self) {
        self.second
            .get_or_init(|| async {
                eprintln!("the test Chrome hung at the test's first window; launching another");
                launch_answering(&self.options).await
            })
            .await;
    }
}

/// A headless Chrome on a temporary profile (removed by `Browser::close`).
pub async fn launch_chrome(executable: &Path) -> Arc<TestChrome> {
    launch_chrome_with(executable, &[]).await
}

/// [`launch_chrome`], with `more` switches, such as a screen's device scale.
///
/// A fresh headless Chrome on a macOS runner now and then hangs for good around its first window: its
/// browser main thread waits on one of Chrome's own locks that nothing releases (a spindump of one,
/// docs/TESTING.md § Traps), so the test's first `attach` went unanswered ("did not answer attach in
/// 15 s"), about one launch in 800. So each Chrome first opens, attaches to and closes a window of its
/// own; one that does not answer in [`FIRST_WINDOW_TIMEOUT`], or answers with an error, is killed and
/// another launched. So is one that aborts as it starts, as one did there too. Any other failure to
/// launch fails the test.
///
/// One answered all that and hung at the test's own first window, 1.3 s after its launch: that one the
/// fake extension replaces ([`Ext::create`]).
pub async fn launch_chrome_with(executable: &Path, more: &[&str]) -> Arc<TestChrome> {
    let mut args = vec!["--no-first-run".to_owned()];
    args.extend(more.iter().map(|&a| a.to_owned()));
    let options =
        LaunchOptions { executable: executable.to_path_buf(), headless: true, user_data_dir: None, args };
    let first = launch_answering(&options).await;
    Arc::new(TestChrome { options, first, second: OnceCell::new(), used: AtomicBool::new(false) })
}

/// Launches Chromes until one answers its first window.
async fn launch_answering(options: &LaunchOptions) -> Browser {
    for launch in 1..=3 {
        let browser = match Browser::launch(options.clone()).await {
            Err(CdpError::Launch(e)) if e.contains("(SIGABRT)") => {
                eprintln!("test Chrome {launch} aborted as it started ({e}); launching another");
                continue;
            }
            launched => launched.expect("headless Chrome starts"),
        };
        match tokio::time::timeout(FIRST_WINDOW_TIMEOUT, first_window(&browser)).await {
            Ok(Ok(())) => return browser,
            // Dropping it kills the process: `Browser::close` would wait on the hung Chrome.
            Ok(Err(e)) => eprintln!("test Chrome {launch} failed its first window ({e}); launching another"),
            Err(_) => eprintln!("test Chrome {launch} hung at its first window; launching another"),
        }
    }
    panic!("three test Chromes in a row failed to start or failed their first window");
}

/// How long a fresh Chrome may take to open, attach to and close its first window. On the macOS runner
/// a first open took 0.2 to 1 s over 1800 launches (PR 129), and a fresh Chrome's first page takes
/// seconds on a busy Windows machine (`cost.rs`): this leaves room for that and stays under the
/// bridge's 15 s, which a hung Chrome would otherwise reach in the test.
const FIRST_WINDOW_TIMEOUT: Duration = Duration::from_secs(12);

/// How long Chrome may take to open the test's first window. It has just opened one, in 1 s at most on
/// the macOS runner, and the hung one's launch and first window took 1.3 s together: this leaves most of
/// the bridge's 15 s for launching another.
const TEST_WINDOW_TIMEOUT: Duration = Duration::from_secs(6);

/// Opens, attaches to and closes a window, as a test's first `createWindow` and `attach` do, and waits
/// until Chrome no longer lists it, so no test sees it.
async fn first_window(browser: &Browser) -> Result<(), CdpError> {
    let conn = browser.connection();
    let created =
        conn.send(None, "Target.createTarget", json!({ "url": "about:blank", "newWindow": true })).await?;
    let target = created["targetId"].clone();
    conn.send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true })).await?;
    conn.send(None, "Target.closeTarget", json!({ "targetId": target })).await?;
    loop {
        let all = conn.send(None, "Target.getTargets", json!({})).await?;
        if !all["targetInfos"].as_array().is_some_and(|a| a.iter().any(|t| t["targetId"] == target)) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn lock(s: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What `chrome.debugger.sendCommand` reports: a protocol error as its JSON, anything else as text.
fn relay_error(e: &CdpError) -> String {
    match e {
        CdpError::Protocol { code, message, data, .. } => {
            let mut v = json!({ "code": code, "message": message });
            if let Some(d) = data {
                v["data"] = json!(d);
            }
            v.to_string()
        }
        other => other.to_string(),
    }
}

impl CdpExtension {
    /// Says hello on an upgraded bridge socket, then serves the bridge ops from `browser`.
    pub fn connect(mut stream: StdTcpStream, instance: &str, browser: Arc<TestChrome>) -> Self {
        stream.set_read_timeout(None).unwrap();
        let dev_tools = crate::common::hello_dev_tools(&mut stream, instance);
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::TcpStream::from_std(stream).unwrap();
        let (mut read, mut write) = stream.into_split();
        let (out, mut rx) = mpsc::unbounded_channel::<Value>();
        let writer = tokio::spawn(async move {
            while let Some(v) = rx.recv().await {
                if write.write_all(&crate::common::frame(&v)).await.is_err() {
                    break;
                }
            }
        });
        let state = Arc::new(Mutex::new(State { next_tab: NO_TAB_YET, dev_tools, ..State::default() }));
        let ext = Ext { browser: Arc::clone(&browser), state: Arc::clone(&state), out: out.clone() };
        let reader = tokio::spawn(async move {
            let mut replies: HashMap<(i64, String), mpsc::UnboundedSender<(Value, Answer)>> = HashMap::new();
            loop {
                let mut len = [0u8; 4];
                if read.read_exact(&mut len).await.is_err() {
                    break;
                }
                let mut body = vec![0u8; usize::try_from(u32::from_le_bytes(len)).unwrap()];
                if read.read_exact(&mut body).await.is_err() {
                    break;
                }
                let Ok(m) = serde_json::from_slice::<Value>(&body) else { continue };
                if m["op"] == "send" {
                    // chrome.debugger answers one session's commands in the order they were sent, and the page
                    // relies on that (its input state settles in answer order). So a send is written to
                    // Chrome here, in arrival order, and its session's answers go back in that order (in Chrome one
                    // that waits on a promise may be overtaken). A frame of another site has its own session,
                    // in its own process: when it hangs, only it does.
                    let args = m.get("args").cloned().unwrap_or_else(|| json!({}));
                    {
                        let mut s = lock(&ext.state);
                        s.ops.push("send".to_owned());
                        let entry =
                            format!("send {} {}", args["tabId"], args["method"].as_str().unwrap_or_default());
                        s.timeline.push((Instant::now(), entry));
                        let asks_frame = args["params"]["functionDeclaration"]
                            .as_str()
                            .is_some_and(|f| f.contains("requestAnimationFrame"));
                        if asks_frame {
                            let tab = args["tabId"].as_i64().unwrap_or(-1);
                            if let Some((_, Some(newest))) = s.stuck.remove(&tab) {
                                let _ = ext.out.send(newest);
                            }
                        }
                    }
                    let mut fut = ext.start_send(&args);
                    let first = futures_util::poll!(fut.as_mut());
                    let tab = args["tabId"].as_i64().unwrap_or(-1);
                    let queue = replies.entry((tab, args["sessionId"].to_string())).or_insert_with(|| {
                        let (tx, mut rx) = mpsc::unbounded_channel::<(Value, Answer)>();
                        let out = ext.out.clone();
                        tokio::spawn(async move {
                            while let Some((id, answer)) = rx.recv().await {
                                let r = match answer {
                                    Answer::Ready(r) => r,
                                    Answer::Pending(f) => f.await,
                                };
                                let reply = match r {
                                    Ok(result) => json!({ "id": id, "result": result }),
                                    Err(error) => json!({ "id": id, "error": error }),
                                };
                                let _ = out.send(reply);
                            }
                        });
                        tx
                    });
                    let answer = match first {
                        std::task::Poll::Ready(r) => Answer::Ready(r),
                        std::task::Poll::Pending => Answer::Pending(fut),
                    };
                    let _ = queue.send((m["id"].clone(), answer));
                    continue;
                }
                let ext = ext.clone();
                // The extension answers ops concurrently, each as its promise settles.
                tokio::spawn(async move {
                    let op = m["op"].as_str().unwrap_or_default().to_owned();
                    let args = m.get("args").cloned().unwrap_or_else(|| json!({}));
                    {
                        let mut s = lock(&ext.state);
                        s.ops.push(op.clone());
                        let entry = if op == "markShown" {
                            format!("markShown {}", args["shown"])
                        } else {
                            op.clone()
                        };
                        s.timeline.push((Instant::now(), entry));
                    }
                    let reply = match ext.run(&op, &args).await {
                        Ok(result) => json!({ "id": m["id"], "result": result }),
                        Err(error) => json!({ "id": m["id"], "error": error }),
                    };
                    let _ = ext.out.send(reply);
                });
            }
        });
        Self { browser, state, out, tasks: vec![writer, reader] }
    }

    /// Hangs up, as a stopped extension or a dropped native host does.
    pub fn hang_up(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }

    /// Loses the pictures of `tab`'s live cast until the next `liveCast`, as when Chrome sends none.
    pub fn lose_cast(&self, tab: i64) {
        assert!(lock(&self.state).live.remove(&tab), "tab {tab} has a live cast");
    }

    /// Has `tab`'s live cast send its last picture in place of every new one, also when it is started again,
    /// until the page is asked for a frame, as Chrome does now and then (five times in 1,000 on a GitHub Mac).
    pub fn stick_cast(&self, tab: i64) {
        let mut st = lock(&self.state);
        let last = st.pictures.get(&tab).expect("the tab sent a live picture").clone();
        st.stuck.insert(tab, (last, None));
    }

    /// Whether `tab`'s live cast is still stuck.
    pub fn cast_stuck(&self, tab: i64) -> bool {
        lock(&self.state).stuck.contains_key(&tab)
    }

    pub fn last_created_tab(&self) -> i64 {
        lock(&self.state).last_created_tab.expect("a tab was created")
    }

    pub fn created_tabs(&self) -> Vec<String> {
        lock(&self.state).created_tabs.clone()
    }

    /// The tab of the last agent window the service created.
    pub fn last_window_tab(&self) -> i64 {
        *lock(&self.state).window_tabs.last().expect("an agent window")
    }

    pub fn ops(&self) -> Vec<String> {
        lock(&self.state).ops.clone()
    }

    /// The tab's CDP events so far: sent by Chrome, forwarded to the service, developer-tools ones.
    pub fn traffic(&self, tab: i64) -> Traffic {
        lock(&self.state).traffic.get(&tab).copied().unwrap_or_default()
    }

    /// Every tab's CDP events so far, added up.
    pub fn traffic_total(&self) -> Traffic {
        lock(&self.state).traffic.values().fold(Traffic::default(), |a, t| Traffic {
            sent: a.sent + t.sent,
            forwarded: a.forwarded + t.forwarded,
            devtools: a.devtools + t.devtools,
        })
    }

    /// Every op and CDP command so far, timed (see `State::timeline`).
    pub fn timeline(&self) -> Vec<(Instant, String)> {
        lock(&self.state).timeline.clone()
    }

    /// The viewer token of the last live view the service opened (the `#` part of its URL).
    pub fn viewer_token(&self) -> Option<String> {
        self.created_tabs().iter().rev().find_map(|u| u.split_once("/view#").map(|(_, t)| t.to_owned()))
    }

    /// The owner opening a tab of their own. It returns before the tab has loaded `url`: an attach made
    /// at once records an empty URL, and a sign-in on it then answers `Invalid URL`. Wait for the tab's
    /// `location.href` (through [`Self::eval`]) before attaching.
    pub async fn open_owner_tab(&self, url: &str) -> i64 {
        let ext =
            Ext { browser: Arc::clone(&self.browser), state: Arc::clone(&self.state), out: self.out.clone() };
        ext.create(url, None).await.unwrap()["tabId"].as_i64().unwrap()
    }

    /// The owner returning to a background tab. Live clears its rows while hidden.
    pub async fn activate_tab(&self, tab: i64) {
        let ext =
            Ext { browser: Arc::clone(&self.browser), state: Arc::clone(&self.state), out: self.out.clone() };
        let target = ext.target(tab).unwrap();
        ext.cdp(None, "Target.activateTarget", json!({ "targetId": target })).await.unwrap();
    }

    /// The owner closing a tab by hand.
    pub async fn close_tab_by_hand(&self, tab: i64) {
        let ext =
            Ext { browser: Arc::clone(&self.browser), state: Arc::clone(&self.state), out: self.out.clone() };
        ext.close_tab(tab).await.unwrap();
    }

    /// Whether Chrome still has the tab.
    pub async fn tab_open(&self, tab: i64) -> bool {
        let ext =
            Ext { browser: Arc::clone(&self.browser), state: Arc::clone(&self.state), out: self.out.clone() };
        ext.target_info(tab).await.is_ok()
    }

    /// Runs a function in a tab's page through a separate session, as a test reads the page's own state.
    /// Null when the page navigated or closed before it answered: a check that polls asks the next page.
    pub async fn eval(&self, tab: i64, expression: &str) -> Value {
        let ext =
            Ext { browser: Arc::clone(&self.browser), state: Arc::clone(&self.state), out: self.out.clone() };
        let target = ext.target(tab).unwrap();
        let conn = self.browser.current().connection();
        let s = conn
            .send(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))
            .await
            .unwrap();
        let sid = SessionId::new(s["sessionId"].as_str().unwrap());
        let _events = conn.take_events(&sid);
        let r = conn
            .send(
                Some(&sid),
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true, "awaitPromise": true }),
            )
            .await;
        let _ = conn.send(None, "Target.detachFromTarget", json!({ "sessionId": sid.as_str() })).await;
        match r {
            Ok(r) => r["result"]["value"].clone(),
            Err(e) if e.is_navigating() => Value::Null,
            Err(e) => panic!("{e}"),
        }
    }
}

type SendFuture = Pin<Box<dyn Future<Output = Result<Value, String>> + Send>>;

enum Answer {
    Ready(Result<Value, String>),
    Pending(SendFuture),
}

#[derive(Clone)]
struct Ext {
    browser: Arc<TestChrome>,
    state: Arc<Mutex<State>>,
    out: mpsc::UnboundedSender<Value>,
}

impl Ext {
    async fn cdp(&self, session: Option<&SessionId>, method: &str, params: Value) -> Result<Value, String> {
        self.browser.current().connection().send(session, method, params).await.map_err(|e| relay_error(&e))
    }

    /// The tab's debugger session, while attached.
    fn session(&self, tab: i64) -> Result<SessionId, String> {
        lock(&self.state)
            .attached
            .get(&tab)
            .map(|(s, _)| s.clone())
            .ok_or_else(|| format!("Tab {tab} is not attached."))
    }

    fn target(&self, tab: i64) -> Result<String, String> {
        lock(&self.state).tabs.get(&tab).cloned().ok_or_else(|| format!("No tab with id: {tab}."))
    }

    fn tab_of(&self, target: &str) -> i64 {
        let mut s = lock(&self.state);
        if let Some((t, _)) = s.tabs.iter().find(|(_, id)| *id == target) {
            return *t;
        }
        s.next_tab += 1;
        let t = s.next_tab;
        s.tabs.insert(t, target.to_owned());
        t
    }

    async fn window_of(&self, target: &str) -> i64 {
        self.cdp(None, "Browser.getWindowForTarget", json!({ "targetId": target }))
            .await
            .ok()
            .and_then(|w| w["windowId"].as_i64())
            .unwrap_or(-1)
    }

    async fn target_info(&self, tab: i64) -> Result<Value, String> {
        let target = self.target(tab)?;
        let all = self.cdp(None, "Target.getTargets", json!({})).await?;
        all["targetInfos"]
            .as_array()
            .and_then(|a| a.iter().find(|t| t["targetId"] == json!(target)).cloned())
            .ok_or_else(|| format!("No tab with id: {tab}."))
    }

    async fn tab_info(&self, info: &Value) -> Value {
        let target = info["targetId"].as_str().unwrap_or_default();
        let tab = self.tab_of(target);
        json!({ "tabId": tab, "windowId": self.window_of(target).await, "title": info["title"], "url": info["url"] })
    }

    /// Opens a tab or window. A Chrome that hangs before it gave out its first tab is replaced, once,
    /// and the tab opened there: nothing of the test's was in it. One that hangs later fails the test.
    async fn create(&self, url: &str, new_window: Option<&Value>) -> Result<Value, String> {
        let mut opening = Box::pin(self.open(url, new_window));
        if !lock(&self.state).gave_no_tab() || !self.browser.replaceable() {
            return opening.await;
        }
        if let Ok(opened) = tokio::time::timeout(TEST_WINDOW_TIMEOUT, &mut opening).await {
            return opened;
        }
        // Of two opens that hang at once, the first here launches the other Chrome and both use it.
        if lock(&self.state).gave_no_tab() {
            self.browser.replace().await;
        }
        if self.browser.second.initialized() { self.open(url, new_window).await } else { opening.await }
    }

    async fn open(&self, url: &str, new_window: Option<&Value>) -> Result<Value, String> {
        let mut params = json!({ "url": url });
        if let Some(bounds) = new_window {
            params["newWindow"] = json!(true);
            for k in ["left", "top", "width", "height"] {
                if let Some(v) = bounds.get(k).filter(|v| !v.is_null()) {
                    params[k] = v.clone();
                }
            }
        }
        let created = self.cdp(None, "Target.createTarget", params).await?;
        let target =
            created["targetId"].as_str().ok_or("createTarget answered without a targetId")?.to_owned();
        let window = self.window_of(&target).await;
        // The tab is given out only once Chrome has answered all of this.
        let tab = self.tab_of(&target);
        Ok(json!({ "windowId": window, "tabId": tab }))
    }

    async fn close_tab(&self, tab: i64) -> Result<Value, String> {
        let target = self.target(tab)?;
        self.cdp(None, "Target.closeTarget", json!({ "targetId": target })).await?;
        lock(&self.state).tabs.remove(&tab);
        lock(&self.state).stop_recording(tab);
        lock(&self.state).handed.remove(&tab);
        let _ = self.out.send(json!({ "event": "removed", "tabId": tab }));
        Ok(json!({}))
    }

    async fn attach(&self, tab: i64) -> Result<Value, String> {
        let target = self.target(tab)?;
        if lock(&self.state).attached.contains_key(&tab) {
            return Err("Another debugger is already attached to the tab with id: ".to_owned()
                + &tab.to_string()
                + ".");
        }
        // Separate time in Chrome from time waiting for the bridge to deliver the reply.
        lock(&self.state).timeline.push((Instant::now(), format!("attach {tab} sent to Chrome")));
        let answer =
            self.cdp(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true })).await;
        lock(&self.state).timeline.push((Instant::now(), format!("attach {tab} answered by Chrome")));
        let a = answer?;
        let root = SessionId::new(a["sessionId"].as_str().ok_or("attach answered without a sessionId")?);
        let mut events = self.browser.current().connection().take_events(&root);
        let me = self.clone();
        let root2 = root.clone();
        let forward = tokio::spawn(async move {
            while let Some(e) = events.recv().await {
                match e {
                    TransportEvent::Event { session: None, method, params } => {
                        if method == "Target.detachedFromTarget"
                            && params["sessionId"] == json!(root2.as_str())
                        {
                            me.detached_by_chrome(tab).await;
                            return;
                        }
                    }
                    TransportEvent::Event { session: Some(s), method, mut params } => {
                        if method == "Page.javascriptDialogOpening" {
                            let (me, s, kind) =
                                (me.clone(), s.clone(), params["type"].as_str().unwrap_or("").to_owned());
                            tokio::spawn(async move { me.answer_hidden_dialog(tab, &s, &kind).await });
                        }
                        {
                            let mut st = lock(&me.state);
                            let crosses = forwards(&st, tab, &method, s != root2);
                            let t = st.traffic.entry(tab).or_default();
                            t.sent += 1;
                            if !crosses {
                                continue;
                            }
                            t.forwarded += 1;
                            t.devtools += usize::from(phantab_cdp::reads_devtools_event(&method));
                            if method == phantab_cdp::CAST_FRAME {
                                if let Some((last, newest)) = st.stuck.get_mut(&tab) {
                                    *newest = Some(
                                        json!({ "event": "cdp", "tabId": tab, "method": method, "params": params }),
                                    );
                                    params["data"] = last.clone();
                                }
                                st.pictures.insert(tab, params["data"].clone());
                                let mut sum = std::hash::DefaultHasher::new();
                                params["data"].as_str().unwrap_or_default().hash(&mut sum);
                                let entry = format!("picture {tab} {:016x}", sum.finish());
                                st.timeline.push((Instant::now(), entry));
                            }
                            // A finished trace ends its recording and leaves its stream (`background.ts`).
                            if method == "Tracing.tracingComplete" {
                                if let Some(on) = st.recording.get_mut(&tab) {
                                    on.remove("trace");
                                }
                                if let Some(stream) = params["stream"].as_str() {
                                    st.streams.insert(tab, stream.to_owned());
                                }
                            }
                        }
                        let mut ev =
                            json!({ "event": "cdp", "tabId": tab, "method": method, "params": params });
                        if s != root2 {
                            ev["sessionId"] = json!(s.as_str());
                        }
                        let _ = me.out.send(ev);
                    }
                    TransportEvent::Closed(_) => return,
                }
            }
        });
        let mut s = lock(&self.state);
        s.attached.insert(tab, (root, forward));
        s.stop_recording(tab);
        drop(s);
        Ok(json!({}))
    }

    /// A `send`: checked and handed to Chrome before this returns (the first poll writes it).
    fn start_send(&self, a: &Value) -> SendFuture {
        let tab = a["tabId"].as_i64().unwrap_or(-1);
        let method = a["method"].as_str().unwrap_or_default().to_owned();
        let dev = phantab::cdp_methods::devtools(&method);
        if !phantab::cdp_methods::allowed(&method) && !dev {
            return Box::pin(std::future::ready(Err(format!("CDP method not allowed: {method}"))));
        }
        // A recording starts on the tab's own target only, marked before the command (`background.ts`).
        let starts = match method.as_str() {
            _ if a["sessionId"].is_string() => None,
            "Log.enable" => Some("console"),
            "Network.enable" => Some("network"),
            "Tracing.start" => Some("trace"),
            _ => None,
        };
        let session = {
            let mut s = lock(&self.state);
            if dev && !s.dev_tools {
                let e = format!(
                    "CDP method not allowed: {method} (a developer tool; the service did not turn on devTools)"
                );
                return Box::pin(std::future::ready(Err(e)));
            }
            let Some((root, _)) = s.attached.get(&tab) else {
                let e = format!("Debugger is not attached to the tab with id: {tab}.");
                return Box::pin(std::future::ready(Err(e)));
            };
            let session = a["sessionId"].as_str().map_or_else(|| root.clone(), SessionId::new);
            // A stream read or close only for the tab's own finished trace (`background.ts`, SR-91).
            if matches!(method.as_str(), "IO.read" | "IO.close") {
                let own =
                    s.streams.get(&tab).is_some_and(|h| a["params"]["handle"].as_str() == Some(h.as_str()));
                if a["sessionId"].is_string() || !own {
                    let e = format!("CDP method not allowed: {method} (not this tab's trace)");
                    return Box::pin(std::future::ready(Err(e)));
                }
                if method == "IO.close" {
                    s.streams.remove(&tab);
                }
            }
            if let Some(kind) = starts {
                s.recording.entry(tab).or_default().insert(kind);
            }
            session
        };
        let params = a.get("params").cloned().filter(|p| !p.is_null()).unwrap_or_else(|| json!({}));
        let browser = Arc::clone(&self.browser);
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let r = browser
                .current()
                .connection()
                .send(Some(&session), &method, params)
                .await
                .map_err(|e| relay_error(&e));
            if r.is_err()
                && let Some(kind) = starts
                && let Some(on) = lock(&state).recording.get_mut(&tab)
            {
                on.remove(kind);
            }
            r
        })
    }

    /// Whether the tab is in an agent window not shown to the owner.
    async fn in_hidden_window(&self, tab: i64) -> bool {
        let Ok(target) = self.target(tab) else { return false };
        let window = self.window_of(&target).await;
        lock(&self.state).agent_windows.get(&window) == Some(&false)
    }

    async fn answer_hidden_dialog(&self, tab: i64, session: &SessionId, kind: &str) {
        if !self.in_hidden_window(tab).await {
            return;
        }
        let next = lock(&self.state).next_answers.remove(&tab);
        let (accept, text) = next.unwrap_or((kind == "beforeunload" || kind == "alert", None));
        let mut params = json!({ "accept": accept });
        if let Some(t) = text {
            params["promptText"] = json!(t);
        }
        let _ = self.cdp(Some(session), "Page.handleJavaScriptDialog", params).await;
    }

    async fn detached_by_chrome(&self, tab: i64) {
        lock(&self.state).attached.remove(&tab);
        lock(&self.state).stop_recording(tab);
        lock(&self.state).next_answers.remove(&tab);
        lock(&self.state).live.remove(&tab);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let open = self.target_info(tab).await.is_ok();
        let _ = self.out.send(json!({ "event": "detach", "tabId": tab, "reason": "target_closed", "tabOpen": open, "foreign": null }));
    }

    async fn mark_shown(&self, a: &Value) -> Result<Value, String> {
        let window = a["windowId"].as_i64().unwrap_or(-1);
        let shown = a["shown"].as_bool().unwrap_or(false);
        if shown {
            // Shown, the window's dialogs are the owner's: the agent's answers are dropped.
            let tabs: Vec<i64> = lock(&self.state).next_answers.keys().copied().collect();
            for t in tabs {
                if let Ok(target) = self.target(t)
                    && self.window_of(&target).await == window
                {
                    lock(&self.state).next_answers.remove(&t);
                }
            }
        }
        if let Some(w) = lock(&self.state).agent_windows.get_mut(&window) {
            *w = shown;
        }
        Ok(json!({}))
    }

    async fn set_next_answer(&self, tab: i64, a: &Value) -> Result<Value, String> {
        if !self.in_hidden_window(tab).await {
            return Err(format!(
                "Tab {tab} is not in a hidden agent window; its dialogs are the owner's to answer."
            ));
        }
        let text = a["promptText"].as_str().map(str::to_owned);
        lock(&self.state).next_answers.insert(tab, (a["accept"].as_bool().unwrap_or(false), text));
        Ok(json!({}))
    }

    /// `lookQuiet`: look-quiet.js in the main frame's isolated world, as `chrome.scripting.executeScript`
    /// runs it, through a session of the test's own (a test's reads are not the service's debugger).
    /// `chrome.dom.openOrClosedShadowRoot` reaches only open roots here.
    async fn look_quiet(&self, tab: i64) -> Result<Value, String> {
        let script = LOOK_QUIET.replacen("export const lookQuiet", "const lookQuiet", 1);
        let expression = format!(
            "(() => {{ const chrome = {{ dom: {{ openOrClosedShadowRoot: e => e.shadowRoot }} }}; {script}; return lookQuiet(); }})()"
        );
        self.read_handed(tab, "lookQuiet", &expression).await
    }

    /// `lookFor`: look-for.js the same way, with the origin and phrases as its arguments. The extension's
    /// own checks of them are its unit tests' (extension/test/handoff.test.mjs).
    async fn look_for(&self, tab: i64, a: &Value) -> Result<Value, String> {
        let script = LOOK_FOR.replacen("export const lookFor", "const lookFor", 1);
        let expression =
            format!("(() => {{ {script}; return lookFor({}, {}); }})()", a["origin"], a["phrases"]);
        self.read_handed(tab, "lookFor", &expression).await
    }

    /// Runs `expression` in the main frame's isolated world of handed tab `tab`, as
    /// `chrome.scripting.executeScript` does, and answers its value.
    async fn read_handed(&self, tab: i64, op: &str, expression: &str) -> Result<Value, String> {
        if !lock(&self.state).handed.contains(&tab) {
            return Err(format!("Tab {tab} was not handed to its owner; it is read through the debugger."));
        }
        let target = self.target(tab)?;
        let s =
            self.cdp(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true })).await?;
        let sid = SessionId::new(s["sessionId"].as_str().unwrap_or_default());
        let _events = self.browser.current().connection().take_events(&sid);
        let read = async {
            let tree = self.cdp(Some(&sid), "Page.getFrameTree", json!({})).await?;
            let frame = tree["frameTree"]["frame"]["id"].clone();
            let world = self
                .cdp(Some(&sid), "Page.createIsolatedWorld", json!({ "frameId": frame, "worldName": op }))
                .await?;
            let r = self
                .cdp(
                    Some(&sid),
                    "Runtime.evaluate",
                    json!({ "expression": expression, "contextId": world["executionContextId"], "returnByValue": true }),
                )
                .await?;
            if let Some(e) = r.get("exceptionDetails") {
                return Err(format!("{op} failed in the page: {e}"));
            }
            Ok::<_, String>(r["result"]["value"].clone())
        }
        .await;
        let _ = self.cdp(None, "Target.detachFromTarget", json!({ "sessionId": sid.as_str() })).await;
        read
    }

    /// The live view's screencast (`liveCast`, `liveCastAck`, `liveCastStop`), as the extension runs it.
    async fn live_cast(&self, tab: i64, op: &str, a: &Value) -> Result<Value, String> {
        match op {
            "liveCast" => {
                let size = |k: &str| a[k].as_i64().filter(|n| (32..=4096).contains(n));
                let quality = a["quality"].as_i64().filter(|q| (1..=100).contains(q));
                let (Some(quality), Some(w), Some(h)) = (quality, size("maxWidth"), size("maxHeight")) else {
                    return Err(
                        "liveCast takes a quality of 1 to 100 and a maxWidth and maxHeight of 32 to 4096."
                            .to_owned(),
                    );
                };
                let sid = self.session(tab)?;
                lock(&self.state).live.insert(tab);
                let params = json!({ "format": "jpeg", "quality": quality, "maxWidth": w, "maxHeight": h, "everyNthFrame": 1 });
                let (_, started) = tokio::join!(
                    self.cdp(Some(&sid), "Page.stopScreencast", json!({})),
                    self.cdp(Some(&sid), "Page.startScreencast", params)
                );
                if started.is_err() {
                    lock(&self.state).live.remove(&tab);
                }
                started.map(|_| json!({}))
            }
            "liveCastAck" => {
                let frame = a["frame"].as_i64().ok_or("liveCastAck takes the picture's frame.")?;
                if !lock(&self.state).live.contains(&tab) {
                    return Ok(json!({}));
                }
                let sid = self.session(tab)?;
                self.cdp(Some(&sid), "Page.screencastFrameAck", json!({ "sessionId": frame }))
                    .await
                    .map(|_| json!({}))
            }
            "liveCastStop" => {
                if !lock(&self.state).live.remove(&tab) {
                    return Ok(json!({}));
                }
                let sid = self.session(tab)?;
                self.cdp(Some(&sid), "Page.stopScreencast", json!({})).await.map(|_| json!({}))
            }
            _ => Err(format!("Unknown bridge operation: {op}")),
        }
    }

    async fn run(&self, op: &str, a: &Value) -> Result<Value, String> {
        let tab = a["tabId"].as_i64().unwrap_or(-1);
        match op {
            "ping" | "keepRendering" | "used" => Ok(json!({})),
            "attach" => {
                lock(&self.state).handed.remove(&tab);
                self.attach(tab).await
            }
            "detach" => {
                // An extension's own detach fires no onDetach.
                let entry = lock(&self.state).attached.remove(&tab);
                lock(&self.state).stop_recording(tab);
                lock(&self.state).live.remove(&tab);
                if a["handed"] == true {
                    lock(&self.state).handed.insert(tab);
                }
                if let Some((sid, forward)) = entry {
                    forward.abort();
                    self.cdp(None, "Target.detachFromTarget", json!({ "sessionId": sid.as_str() })).await?;
                }
                Ok(json!({}))
            }
            "createWindow" => {
                if let Some(state) = a.get("state").filter(|s| !s.is_null())
                    && state != "minimized"
                {
                    return Err(format!("createWindow takes no state {state}; only 'minimized'."));
                }
                let url = a["url"].as_str().unwrap_or("about:blank");
                let w = self.create(url, Some(a)).await?;
                let mut s = lock(&self.state);
                s.agent_windows.insert(w["windowId"].as_i64().unwrap_or(-1), false);
                s.window_tabs.push(w["tabId"].as_i64().unwrap_or(-1));
                drop(s);
                Ok(w)
            }
            "createTab" => {
                let url = a["url"].as_str().unwrap_or("about:blank").to_owned();
                lock(&self.state).created_tabs.push(url.clone());
                let tab = self.create(&url, None).await?;
                lock(&self.state).last_created_tab = tab["tabId"].as_i64();
                Ok(tab)
            }
            "tabs" => {
                let all = self.cdp(None, "Target.getTargets", json!({})).await?;
                let mut tabs = Vec::new();
                for t in all["targetInfos"].as_array().into_iter().flatten().filter(|t| t["type"] == "page") {
                    tabs.push(self.tab_info(t).await);
                }
                Ok(Value::Array(tabs))
            }
            "tab" => {
                let info = self.target_info(tab).await?;
                Ok(self.tab_info(&info).await)
            }
            "closeTab" => self.close_tab(tab).await,
            "focus" => {
                let target = self.target(tab)?;
                self.cdp(None, "Target.activateTarget", json!({ "targetId": target })).await?;
                Ok(json!({}))
            }
            "windowState" => {
                let window = a["windowId"].as_i64().unwrap_or(-1);
                let state = a["state"].as_str().unwrap_or_default();
                if !["normal", "minimized", "maximized", "fullscreen"].contains(&state) {
                    return Err(format!("Unknown window state: {state}"));
                }
                if !lock(&self.state).agent_windows.contains_key(&window) {
                    return Err(format!("Window {window} is not an agent window; its state is left alone."));
                }
                Ok(json!({ "state": state }))
            }
            "markShown" => self.mark_shown(a).await,
            "answerNextDialog" => self.set_next_answer(tab, a).await,
            "clearForeignFrames" => {
                let info = self.target_info(tab).await?;
                let window = self.window_of(info["targetId"].as_str().unwrap_or_default()).await;
                if lock(&self.state).agent_windows.get(&window) != Some(&false) {
                    return Err(format!(
                        "Tab {tab} is not in a hidden agent window; its frames are left alone."
                    ));
                }
                Ok(json!({ "removed": [], "errors": [] }))
            }
            "lookQuiet" => self.look_quiet(tab).await,
            "lookFor" => self.look_for(tab, a).await,
            "liveCast" | "liveCastAck" | "liveCastStop" => self.live_cast(tab, op, a).await,
            other => Err(format!("Unknown bridge operation: {other}")),
        }
    }
}
