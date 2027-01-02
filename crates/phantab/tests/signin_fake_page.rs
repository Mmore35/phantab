//! Sign-in and sign-up over a scripted page, without Chrome: the cases a real page cannot stage on cue
//! (THREAT-MODEL SR-45 and the sign-up sweep's rules). The page answers each in-page function by its
//! source, so a test decides what a field's type is now, which frame holds a value and which call never
//! answers. The provider is the fake provider, the sign-up source one held in memory; no browser, no vault.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use phantab::engine_api::{EngineError, Serializer};
use phantab::signin::{
    Echo, Host, Leftover, MemorySource, OnPage, Options, Phase, SECRET_ON_PAGE, SignInRecord,
    before_screenshot, check_call, save_authenticator_with_source_for_test, sign_up_with_source_for_test,
    sweep_sign_up,
};
use phantab_cdp::{Page, PageOptions, RelayTransport, TransportEvent};
use phantab_testkit::qr::{OTHER_LINK, SETUP_KEY, SETUP_LINK, picture};
use phantab_testkit::sign_in::{CODE, PASSWORD, USERNAME};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

const FAKE: &str = env!("CARGO_BIN_EXE_phantab-fake-provider");

// The pipeline's own sources, so the page knows each call by its exact text.
const FIND_SIGN_IN: &str = include_str!("../src/page_js/signin_find.js");
const FILL_FIELDS: &str = include_str!("../src/page_js/signin_fill.js");
const READ_INPUTS: &str = include_str!("../src/page_js/signin_read_inputs.js");
const BLANK_INPUTS: &str = include_str!("../src/page_js/signin_blank_inputs.js");
const FIND_SIGN_UP: &str = include_str!("../src/page_js/signup_find.js");
const FILL_SIGN_UP: &str = include_str!("../src/page_js/signup_fill.js");
const READ_SIGN_UP: &str = include_str!("../src/page_js/signup_read.js");
const BLANK_SIGN_UP: &str = include_str!("../src/page_js/signup_blank.js");
const AUTHENTICATOR_LINKS: &str = include_str!("../src/page_js/authenticator_links.js");
const HREF: &str = "()=>location.href";

const LOGIN: &str = "https://example.test/login";
const WIDGET: &str = "https://example.test/widget";
const SETUP: &str = "https://example.test/settings/two-factor";
const JOIN: &str = "https://example.test/join";
/// A visible reCAPTCHA checkbox's frame (`web::captcha_frame`).
const CHECK: &str = "https://www.google.com/recaptcha/api2/anchor?k=x";
/// hCaptcha's two frames: the "I am human" box, and the picture puzzle it keeps hidden until it is needed.
const HCAPTCHA_BOX: &str = "https://newassets.hcaptcha.com/captcha/v1/x/static/hcaptcha.html#frame=checkbox";
const HCAPTCHA_PUZZLE: &str =
    "https://newassets.hcaptcha.com/captcha/v1/x/static/hcaptcha.html#frame=challenge";

/// How a frame answers a read or an index blank.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Answer,
    /// Answers, and changes nothing (a page that puts the value straight back).
    Ignore,
    /// Never answers.
    Hang,
}

/// How a captcha frame's element answers whether it shows (`pipeline::challenge_shows`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shows {
    Yes,
    No,
    Hang,
    Throws,
}

struct Input {
    kind: &'static str,
    name: &'static str,
    value: String,
}

fn input(kind: &'static str, name: &'static str) -> Input {
    Input { kind, name, value: String::new() }
}

struct Doc {
    id: &'static str,
    ctx: i64,
    url: &'static str,
    text: String,
    inputs: Vec<Input>,
    read: Mode,
    blank: Mode,
    /// A child frame whose element has a size, so sign-in looks for a form in it, and whose document
    /// never answers that look.
    silent: bool,
    /// How many times a `silent` frame was asked for its form.
    asked: usize,
    /// The frame's element answers that it does not show, whatever [`Script::shows`] says.
    hidden: bool,
    /// A visible child frame with its own form, which a submit can replace.
    child_form: Option<Value>,
}

fn doc(id: &'static str, ctx: i64, url: &'static str, inputs: Vec<Input>) -> Doc {
    Doc {
        id,
        ctx,
        url,
        text: String::new(),
        inputs,
        read: Mode::Answer,
        blank: Mode::Answer,
        silent: false,
        asked: 0,
        hidden: false,
        child_form: None,
    }
}

/// A child frame with a size whose document never answers.
fn silent(id: &'static str, ctx: i64, url: &'static str) -> Doc {
    Doc { silent: true, ..doc(id, ctx, url, vec![]) }
}

type OnSubmit = Box<dyn FnMut(&mut Vec<Doc>) + Send>;

/// How a fill that does not simply work goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FillGoes {
    /// The link to the page drops (a detach) before anything is typed: the fill's command errs, and the
    /// record counts one more detach before the answer comes. The page is then attached again.
    LinkDrops,
    /// The same, once the values are typed.
    LinkDropsAfter,
    /// The values are typed, and Chrome cuts phantab off for good: the page counts as closed.
    CutOff,
    /// The form is no longer the one that was read: nothing is typed.
    Moved,
    /// The page is detached under the fill, as Chrome and the extension have it: the command errs at once,
    /// the detach is reported 200 ms later, and the page is not attached again.
    ReportedLate,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PasskeyAfterSubmit {
    None,
    Waiting,
    BeforeForm,
    CanceledBeforeForm,
    Canceled,
}

impl PasskeyAfterSubmit {
    fn read(&mut self, js: &str) -> Option<Reply> {
        if *self == Self::Canceled && js.contains("window.__phantabPasskeys") {
            return Some(by_value(json!({"asked": 1, "pending": 0, "answered": 0, "loading": 0})));
        }
        if *self != Self::None && js.contains("window.__phantabPasskeys") {
            return Some(by_value(json!({"asked": 1, "pending": 1, "answered": 0, "loading": 0})));
        }
        if *self == Self::BeforeForm && js == "o=>o.report" {
            *self = Self::Waiting;
            return Some(by_value(json!({})));
        }
        if *self == Self::CanceledBeforeForm && js == "o=>o.report" {
            *self = Self::Canceled;
            return Some(by_value(json!({})));
        }
        None
    }
}

/// The page: the main frame first, then its children. The report is the main frame's sign-in, until the
/// submit; after it the form is gone, and the report is `then`.
struct Script {
    docs: Vec<Doc>,
    report: Value,
    then: Value,
    submitted: bool,
    passkey: PasskeyAfterSubmit,
    on_submit: Option<OnSubmit>,
    /// A frame and the URL Chrome reports it moved to, at the first `location.href` read after the
    /// provider was asked.
    moves_when_asked: Option<(&'static str, &'static str)>,
    /// What each sign-in or sign-up fill does, the first one first; past the end a fill works.
    fills: VecDeque<FillGoes>,
    /// The form can be submitted without a click. When not, the page never gives a point to click.
    by_form: bool,
    shows: Shows,
    setup: Setup,
}

/// What a two-factor setup page shows: its `otpauth://` links, the picture its window makes and the one
/// the whole page makes. `None`: the screenshot never comes.
#[derive(Default)]
struct Setup {
    links: Vec<&'static str>,
    window: Option<Vec<u8>>,
    whole: Option<Vec<u8>>,
    /// The page shows another address once it was pictured.
    moves_to: Option<&'static str>,
    /// How many pictures of it were taken.
    taken: usize,
}

impl Setup {
    /// A page whose window shows these codes.
    fn showing(codes: &[&str]) -> Setup {
        Setup { window: Some(picture(codes, false)), ..Setup::default() }
    }
}

impl Script {
    fn form_step(&mut self, at: usize, js: &str) -> Option<Reply> {
        if js == "o=>o.report"
            && let Some(form) = &self.docs[at].child_form
        {
            return Some(by_value(form.clone()));
        }
        if self.submitted && at == 0 { self.passkey.read(js) } else { None }
    }

    fn new(docs: Vec<Doc>, report: Value) -> Script {
        Script {
            docs,
            report,
            then: json!({}),
            submitted: false,
            passkey: PasskeyAfterSubmit::None,
            on_submit: None,
            moves_when_asked: None,
            fills: VecDeque::new(),
            by_form: true,
            shows: Shows::Yes,
            setup: Setup::default(),
        }
    }

    fn moves_when_asked(mut self, frame: &'static str, url: &'static str) -> Script {
        self.moves_when_asked = Some((frame, url));
        self
    }

    fn on_submit(mut self, f: impl FnMut(&mut Vec<Doc>) + Send + 'static) -> Script {
        self.on_submit = Some(Box::new(f));
        self
    }
}

/// A main-frame sign-in report for `fields`.
fn report(fields: &[&str]) -> Value {
    let mut r = json!({"passwordCount": 0, "href": LOGIN, "ancestors": [], "action": LOGIN});
    for f in fields {
        r[*f] = json!(true);
    }
    if fields.contains(&"password") {
        r["passwordCount"] = json!(1);
    }
    r
}

enum Reply {
    Now(Value),
    Hang,
}

fn by_value(v: Value) -> Reply {
    let mut remote = json!({"result": {"type": "object"}});
    remote["result"]["value"] = v;
    Reply::Now(remote)
}

/// How far above a frame's main-world number its isolated world's number is.
const WORLD: i64 = 1000;

/// The isolated world `Page.createIsolatedWorld` makes in the frame whose main world is `ctx`: its number
/// and its unique id. phantab's page functions run there (THREAT-MODEL SR-34); it reads the same
/// document, so the page answers a call in either world alike.
fn world(ctx: i64) -> (i64, String) {
    (ctx + WORLD, format!("world-{ctx}"))
}

/// The main-world number of the document a call runs in, whether it names its context by number or, as
/// a call in an isolated world does, by the unique id.
fn main_ctx(params: &Value) -> i64 {
    if let Some(unique) = params["uniqueContextId"].as_str() {
        return unique.strip_prefix("world-").and_then(|c| c.parse().ok()).unwrap_or_default();
    }
    params["executionContextId"].as_i64().map_or(0, |c| if c > WORLD { c - WORLD } else { c })
}

fn call(script: &Mutex<Script>, params: &Value) -> Reply {
    let js = params["functionDeclaration"].as_str().unwrap_or_default();
    let ctx = main_ctx(params);
    let args = params["arguments"].as_array().cloned().unwrap_or_default();
    let mut s = script.lock().unwrap();
    // A frame's element, passed as the call's argument: the frame it holds.
    let held = params["arguments"][0]["objectId"].as_str().and_then(|o| o.strip_prefix("owner-"));
    let held = held.and_then(|c| s.docs.iter().find(|d| d.ctx.to_string() == c));
    // The element's box (phantab_cdp's `JS_BOX`), which only a frame that is read for a form has here.
    if held.is_some_and(|d| d.silent || d.child_form.is_some()) && js.contains("getClientRects") {
        return by_value(json!({"x": 0, "y": 0, "width": 300, "height": 80}));
    }
    // The visibility check on it (the only call that asks `checkVisibility`).
    if let Some(held) = held.filter(|_| js.contains("checkVisibility")) {
        return match if held.hidden { Shows::No } else { s.shows } {
            Shows::Yes => by_value(json!(true)),
            Shows::No => by_value(json!(false)),
            Shows::Hang => Reply::Hang,
            Shows::Throws => Reply::Now(json!({"result": {"type": "object", "subtype": "error"},
                "exceptionDetails": {"exceptionId": 1, "text": "Uncaught", "lineNumber": 0, "columnNumber": 0}})),
        };
    }
    let Some(at) = s.docs.iter().position(|d| d.ctx == ctx) else { return by_value(Value::Null) };
    if let Some(reply) = s.form_step(at, js) {
        return reply;
    }
    match js {
        _ if js == FIND_SIGN_IN && s.docs[at].silent => {
            s.docs[at].asked += 1;
            Reply::Hang
        }
        _ if js == FIND_SIGN_IN => Reply::Now(json!({"result": {"type": "object", "objectId": "sign-in"}})),
        _ if js == FIND_SIGN_UP => Reply::Now(json!({"result": {"type": "object", "objectId": "sign-up"}})),
        // One value into every password field of the frame, as signup_fill.js writes it.
        _ if js == FILL_SIGN_UP => {
            let value = args.get(2).and_then(|a| a["value"].as_str()).unwrap_or_default().to_owned();
            s.docs[at]
                .inputs
                .iter_mut()
                .filter(|i| i.kind == "password")
                .for_each(|i| i.value.clone_from(&value));
            by_value(json!("filled"))
        }
        _ if js == READ_SIGN_UP => {
            let d = &s.docs[at];
            if d.read == Mode::Hang {
                return Reply::Hang;
            }
            let values: Vec<&str> = d.inputs.iter().map(|i| i.value.as_str()).collect();
            let types: Vec<&str> = d.inputs.iter().map(|i| i.kind).collect();
            by_value(json!({"href": d.url, "text": d.text, "values": values, "types": types}))
        }
        _ if js == BLANK_SIGN_UP => {
            let wanted = args.first().and_then(|a| a["value"].as_array().cloned()).unwrap_or_default();
            if blank_at(&mut s.docs[at], &wanted) {
                return Reply::Hang;
            }
            by_value(Value::Null)
        }
        _ if js == AUTHENTICATOR_LINKS => by_value(json!(s.setup.links)),
        "o=>o.report" => by_value(if s.submitted { s.then.clone() } else { s.report.clone() }),
        _ if js == HREF => by_value(json!(s.docs[at].url)),
        "o=>o.submitByForm" => by_value(json!(s.by_form)),
        "o=>o.state()" => by_value(json!({"gone": true})),
        "o=>HTMLFormElement.prototype.requestSubmit.call(o.form)" => {
            s.submitted = true;
            if let Some(mut f) = s.on_submit.take() {
                f(&mut s.docs);
            }
            by_value(Value::Null)
        }
        _ if js == FILL_FIELDS => {
            let values = args.get(2).and_then(|a| a["value"].as_object()).cloned().unwrap_or_default();
            for (name, v) in values {
                if let Some(i) = s.docs[at].inputs.iter_mut().find(|i| i.name == name) {
                    v.as_str().unwrap_or_default().clone_into(&mut i.value);
                }
            }
            by_value(json!("filled"))
        }
        _ if js == READ_INPUTS => {
            let d = &s.docs[at];
            if d.read == Mode::Hang {
                return Reply::Hang;
            }
            let values: Vec<&str> = d.inputs.iter().map(|i| i.value.as_str()).collect();
            by_value(json!({"href": d.url, "text": d.text, "values": values}))
        }
        _ if js == BLANK_INPUTS => {
            let d = &mut s.docs[at];
            match &args.first().map(|a| a["value"].clone()).unwrap_or_default() {
                Value::String(w) if w == "passwords" => {
                    d.inputs.iter_mut().filter(|i| i.kind == "password").for_each(|i| i.value.clear());
                }
                Value::Array(wanted) if blank_at(d, wanted) => return Reply::Hang,
                _ => {}
            }
            by_value(Value::Null)
        }
        // `blank`, a frame's box (none unless it is `silent`, so a child frame is not read for a form),
        // anything else.
        _ => by_value(Value::Null),
    }
}

/// A blank of the inputs at `wanted`, as the frame's mode has it: `true` when it never answers.
fn blank_at(d: &mut Doc, wanted: &[Value]) -> bool {
    match d.blank {
        Mode::Hang => return true,
        Mode::Ignore => {}
        Mode::Answer => {
            for i in wanted.iter().filter_map(Value::as_u64) {
                if let Some(i) = usize::try_from(i).ok().and_then(|i| d.inputs.get_mut(i)) {
                    i.value.clear();
                }
            }
        }
    }
    false
}

fn frame_tree(s: &Script) -> Value {
    let main = &s.docs[0];
    let children: Vec<Value> = s.docs[1..]
        .iter()
        .map(|d| json!({"frame": {"id": d.id, "parentId": main.id, "url": d.url}}))
        .collect();
    json!({"frameTree": {"frame": {"id": main.id, "url": main.url}, "childFrames": children}})
}

/// A frame's element, known by the number of the frame's main world.
fn frame_owner(s: &Script, params: &Value) -> Value {
    let ctx = s.docs.iter().find(|d| params["frameId"] == d.id).map(|d| d.ctx);
    json!({"backendNodeId": ctx})
}

/// One agent page.
#[derive(Default)]
struct RecState {
    sign_in: Option<Phase>,
    leftover: Option<Arc<Leftover>>,
    on_page: Option<Arc<OnPage>>,
    blanking: bool,
    account: Option<(String, Instant)>,
    echo: Option<Arc<Echo>>,
    leaked: bool,
    /// The owner has the page.
    paused: bool,
}

/// What a failed re-attach does to the page's record.
type Leaves = fn(&Rec);

struct Rec {
    page: Page,
    st: Mutex<RecState>,
    /// The links to the page that dropped, as the transport counts them.
    detaches: Arc<AtomicU64>,
    /// Chrome cut phantab off the page, and it was not re-attached.
    detached: Arc<AtomicBool>,
    /// How many more re-attaches work, the call's own at its start the first; none after them does.
    recovers: AtomicUsize,
    /// The page ended.
    ended: AtomicBool,
    /// What a re-attach that fails leaves behind; unset, every re-attach works.
    recover_fails: OnceLock<Leaves>,
}

impl Rec {
    fn new(page: Page, detaches: Arc<AtomicU64>, cut_off: Arc<AtomicBool>) -> Rec {
        Rec {
            page,
            st: Mutex::default(),
            detaches,
            detached: cut_off,
            recovers: AtomicUsize::new(usize::MAX),
            ended: AtomicBool::new(false),
            recover_fails: OnceLock::new(),
        }
    }
}

#[async_trait]
impl SignInRecord for Rec {
    fn page(&self) -> Page {
        self.page.clone()
    }

    fn detached(&self) -> bool {
        self.detached.load(Ordering::SeqCst)
    }

    fn detaches(&self) -> u64 {
        self.detaches.load(Ordering::SeqCst)
    }

    async fn recover(&self) -> Result<(), EngineError> {
        if let Some(fails) = self.recover_fails.get() {
            fails(self);
        } else {
            let left = self.recovers.load(Ordering::SeqCst);
            self.recovers.store(left.saturating_sub(1), Ordering::SeqCst);
            if left > 0 {
                return Ok(());
            }
        }
        Err(EngineError("The page is still detached: evil.example's frame".into()))
    }

    fn is_current(&self) -> bool {
        !self.ended.load(Ordering::SeqCst)
    }

    fn paused(&self) -> bool {
        self.st.lock().unwrap().paused
    }

    fn touch(&self) {}

    fn sign_in(&self) -> Option<Phase> {
        self.st.lock().unwrap().sign_in
    }

    fn set_sign_in(&self, phase: Option<Phase>) {
        self.st.lock().unwrap().sign_in = phase;
    }

    fn leftover(&self) -> Option<Arc<Leftover>> {
        self.st.lock().unwrap().leftover.clone()
    }

    fn set_leftover(&self, leftover: Option<Arc<Leftover>>) {
        self.st.lock().unwrap().leftover = leftover;
    }

    fn begin_blanking(&self) -> bool {
        !std::mem::replace(&mut self.st.lock().unwrap().blanking, true)
    }

    fn end_blanking(&self) {
        self.st.lock().unwrap().blanking = false;
    }

    fn account(&self) -> Option<(String, Instant)> {
        self.st.lock().unwrap().account.clone()
    }

    fn set_account(&self, key: String) {
        self.st.lock().unwrap().account = Some((key, Instant::now()));
    }

    fn on_page(&self) -> Option<Arc<OnPage>> {
        self.st.lock().unwrap().on_page.clone()
    }

    fn set_on_page(&self, mark: Option<Arc<OnPage>>) {
        self.st.lock().unwrap().on_page = mark;
    }
}

/// The engine as sign-in sees it: one page, `p1`, of agent `a`.
struct Lane {
    rec: Arc<Rec>,
    script: Arc<Mutex<Script>>,
    events: mpsc::UnboundedSender<TransportEvent>,
    dir: tempfile::TempDir,
    serializer: Serializer,
    /// Whether an agent's script has run on the page by now (`Host::scripted`); none ever does when unset.
    script_ran: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    /// From which `Host::mark_fill` call on (1: every one) the document cannot be marked.
    unmarkable_from: Option<usize>,
    /// How many times a fill asked to mark the document.
    marks: AtomicUsize,
    /// Whether a passkey wall may be signed in with a saved passkey (`Host::passkeys`).
    passkeys: bool,
    /// Chrome cuts phantab off for good as the call turns to a passkey wall.
    cut_off_at_the_wall: bool,
    /// How long a picture of a setup page may take to decode.
    decode_ms: u64,
}

#[async_trait]
impl Host for Lane {
    fn record(&self, page_id: &Value, client: &str) -> Option<Arc<dyn SignInRecord>> {
        (page_id == "p1" && client == "a").then(|| Arc::clone(&self.rec) as Arc<dyn SignInRecord>)
    }

    fn provider(&self) -> Option<Value> {
        Some(json!({"command": [FAKE, self.path("provider.json")]}))
    }

    fn guard_file(&self) -> PathBuf {
        self.path("sign-in-guard.json")
    }

    fn options(&self) -> Options {
        Options::default().with_times(|t| {
            t.observe_ms = 2000;
            t.settle_ms = 200;
            t.find_ms = 300;
            t.decode_ms = self.decode_ms;
        })
    }

    fn serializer(&self) -> Serializer {
        self.serializer.clone()
    }

    fn lock(&self, _record: &dyn SignInRecord) -> Result<(), EngineError> {
        Ok(())
    }

    fn echoed(&self, _record: &dyn SignInRecord, echo: Arc<Echo>) {
        self.rec.st.lock().unwrap().echo = Some(echo);
    }

    async fn end_leak(&self, _record: &dyn SignInRecord) {
        self.rec.st.lock().unwrap().leaked = true;
    }

    fn scripted(&self, _record: &dyn SignInRecord, what: &str) -> Option<EngineError> {
        let ran = self.script_ran.as_ref().is_some_and(|ran| ran());
        ran.then(|| EngineError(format!("An agent's script ran on this page: no {what} here.")))
    }

    async fn mark_fill(&self, _record: &dyn SignInRecord) -> bool {
        let call = self.marks.fetch_add(1, Ordering::SeqCst) + 1;
        self.unmarkable_from.is_none_or(|from| call < from)
    }

    fn passkeys(&self) -> bool {
        if self.cut_off_at_the_wall {
            self.rec.detached.store(true, Ordering::SeqCst);
            self.rec.recovers.store(0, Ordering::SeqCst);
        }
        self.passkeys
    }
}

/// A sign-in or sign-up fill that goes as the script has it.
fn fill(
    goes: Option<FillGoes>,
    script: &Mutex<Script>,
    params: &Value,
    detaches: &AtomicU64,
    cut_off: &Arc<AtomicBool>,
    events: &mpsc::UnboundedSender<TransportEvent>,
) -> Reply {
    if goes == Some(FillGoes::Moved) {
        return by_value(json!("moved"));
    }
    if goes == Some(FillGoes::ReportedLate) {
        let cut_off = Arc::clone(cut_off);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            cut_off.store(true, Ordering::SeqCst);
        });
        return command_failed();
    }
    let filled = if goes == Some(FillGoes::LinkDrops) { None } else { Some(call(script, params)) };
    match (goes, filled) {
        (Some(FillGoes::CutOff), Some(filled)) => {
            cut_off.store(true, Ordering::SeqCst);
            let _ = events.send(TransportEvent::Closed("target_closed".into()));
            filled
        }
        (None, Some(filled)) => filled,
        _ => {
            detaches.fetch_add(1, Ordering::SeqCst);
            command_failed()
        }
    }
}

/// Chrome fails the command.
fn command_failed() -> Reply {
    Reply::Now(json!({"result": {"type": "object", "subtype": "error"},
        "exceptionDetails": {"exceptionId": 1, "text": "Uncaught", "lineNumber": 0, "columnNumber": 0}}))
}

/// The page's size: longer than its window.
fn layout() -> Value {
    json!({"cssContentSize": {"width": 800, "height": 2400}})
}

/// The setup page as Chrome would picture it, and where the page goes right after.
fn screenshot(script: &Mutex<Script>, params: &Value) -> Value {
    let mut s = script.lock().unwrap();
    let png = if params["captureBeyondViewport"] == true { &s.setup.whole } else { &s.setup.window };
    let answer = png
        .as_ref()
        .map_or(json!({}), |png| json!({"data": base64::engine::general_purpose::STANDARD.encode(png)}));
    s.setup.taken += 1;
    if let Some(url) = s.setup.moves_to {
        s.docs[0].url = url;
    }
    answer
}

/// What the fake provider in `dir` answers, and where it notes that it was asked.
fn control_provider(dir: &Path) {
    let control = json!({
        "log": dir.join("asked.jsonl"),
        "values": {"username": USERNAME, "password": PASSWORD, "code": CODE},
    });
    std::fs::write(dir.join("provider.json"), control.to_string()).unwrap();
}

impl Lane {
    async fn new(script: Script) -> Lane {
        let script = Arc::new(Mutex::new(script));
        let dir = tempfile::Builder::new().prefix("phantab-sign-in-fake-page-").tempdir().unwrap();
        let asked = dir.path().join("asked.jsonl");
        let seen: Arc<OnceLock<Page>> = Arc::default();
        let (tx, rx) = mpsc::unbounded_channel();
        let detaches: Arc<AtomicU64> = Arc::default();
        let (page_script, events, page_seen) = (Arc::clone(&script), tx.clone(), Arc::clone(&seen));
        let cut_off: Arc<AtomicBool> = Arc::default();
        let (page_detaches, page_cut_off) = (Arc::clone(&detaches), Arc::clone(&cut_off));
        let transport = RelayTransport::from_fn(move |_session, method: String, params: Value| {
            let (script, events, seen, asked) =
                (Arc::clone(&page_script), events.clone(), Arc::clone(&page_seen), asked.clone());
            let (detaches, cut_off) = (Arc::clone(&page_detaches), Arc::clone(&page_cut_off));
            async move {
                let reply = match method.as_str() {
                    "Page.getFrameTree" => Reply::Now(frame_tree(&script.lock().unwrap())),
                    "Runtime.enable" => {
                        for d in &script.lock().unwrap().docs {
                            let context = json!({"context": {"id": d.ctx, "auxData": {"frameId": d.id, "isDefault": true}}});
                            let _ = events.send(TransportEvent::Event {
                                session: None,
                                method: "Runtime.executionContextCreated".into(),
                                params: context,
                            });
                        }
                        Reply::Now(json!({}))
                    }
                    // As Chrome does: the world's own event first, then the answer with its number. The
                    // name is phantab_cdp's `ISOLATED_WORLD`.
                    "Page.createIsolatedWorld" => {
                        let frame = params["frameId"].as_str().unwrap_or_default();
                        let ctx = script.lock().unwrap().docs.iter().find(|d| d.id == frame).map(|d| d.ctx);
                        match ctx {
                            Some(ctx) => {
                                let (id, unique) = world(ctx);
                                let context = json!({"context": {"id": id, "name": "phantab", "uniqueId": unique,
                                    "auxData": {"frameId": frame, "isDefault": false, "type": "isolated"}}});
                                let _ = events.send(TransportEvent::Event {
                                    session: None,
                                    method: "Runtime.executionContextCreated".into(),
                                    params: context,
                                });
                                Reply::Now(json!({"executionContextId": id}))
                            }
                            None => Reply::Now(json!({})),
                        }
                    }
                    "Runtime.callFunctionOn"
                        if params["functionDeclaration"] == FILL_FIELDS
                            || params["functionDeclaration"] == FILL_SIGN_UP =>
                    {
                        let goes = script.lock().unwrap().fills.pop_front();
                        fill(goes, &script, &params, &detaches, &cut_off, &events)
                    }
                    "Runtime.callFunctionOn" => {
                        let reply = call(&script, &params);
                        if params["functionDeclaration"] == HREF && provider_asked(&asked) {
                            let moving = script.lock().unwrap().moves_when_asked.take();
                            if let Some((frame, url)) = moving {
                                move_frame(&events, seen.get().unwrap(), frame, url).await;
                            }
                        }
                        reply
                    }
                    "Page.getLayoutMetrics" => Reply::Now(layout()),
                    "Page.captureScreenshot" => Reply::Now(screenshot(&script, &params)),
                    "DOM.getFrameOwner" => Reply::Now(frame_owner(&script.lock().unwrap(), &params)),
                    "DOM.resolveNode" => {
                        let owner = format!("owner-{}", params["backendNodeId"]);
                        Reply::Now(json!({"object": {"type": "object", "objectId": owner}}))
                    }
                    "Page.close" => {
                        let _ = events.send(TransportEvent::Closed("Page closed".into()));
                        Reply::Now(json!({}))
                    }
                    _ => Reply::Now(json!({})),
                };
                match reply {
                    Reply::Now(v) => Ok(v),
                    Reply::Hang => std::future::pending().await,
                }
            }
        });
        let page = Page::attach(Arc::new(transport), None, rx, PageOptions::default()).await.unwrap();
        seen.set(page.clone()).ok().unwrap();
        control_provider(dir.path());
        let rec = Arc::new(Rec::new(page, detaches, cut_off));
        Lane {
            rec,
            script,
            events: tx,
            dir,
            serializer: Serializer::default(),
            script_ran: None,
            unmarkable_from: None,
            marks: AtomicUsize::new(0),
            passkeys: false,
            cut_off_at_the_wall: false,
            decode_ms: 15_000,
        }
    }

    /// An agent's script has run on the page once `ran` holds; the call's own check at its start is the
    /// first to ask.
    fn script_runs_when(mut self, ran: impl Fn() -> bool + Send + Sync + 'static) -> Lane {
        self.script_ran = Some(Box::new(ran));
        self
    }

    /// An agent's script runs on the page once the provider has been asked.
    fn script_runs_once_asked(self) -> Lane {
        let log = self.path("asked.jsonl");
        self.script_runs_when(move || provider_asked(&log))
    }

    /// The document cannot be marked from the `from`th `Host::mark_fill` call on (1: every call).
    fn unmarkable_from(mut self, from: usize) -> Lane {
        self.unmarkable_from = Some(from);
        self
    }

    fn marks(&self) -> usize {
        self.marks.load(Ordering::SeqCst)
    }

    /// No field of any frame holds anything: nothing of the credential was typed. Compared, never printed.
    fn typed_nothing(&self) -> bool {
        self.script.lock().unwrap().docs.iter().flat_map(|d| &d.inputs).all(|i| i.value.is_empty())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn sign(&self) -> Value {
        phantab::signin::sign_in(self, "a", &json!({"pageId": "p1"})).await.unwrap()
    }

    /// `browser_sign_up {pageId: p1, username}` with `src` as the owner's vault.
    async fn sign_up(&self, src: &MemorySource) -> Value {
        let args = json!({"pageId": "p1", "username": NEW_USER});
        sign_up_with_source_for_test(self, "a", &args, src).await.unwrap()
    }

    /// `browser_save_authenticator {pageId: p1}` with `src` as the owner's vault.
    async fn save_key(&self, src: &MemorySource) -> Value {
        self.save_key_read_by(env!("CARGO_BIN_EXE_phantab"), src).await
    }

    /// [`Lane::save_key`] with `reader` started to decode the page's picture.
    async fn save_key_read_by(&self, reader: &str, src: &MemorySource) -> Value {
        let args = json!({"pageId": "p1"});
        let save = save_authenticator_with_source_for_test(self, "a", &args, src);
        phantab::qr::PROGRAM_FOR_TEST.scope(reader.into(), save).await.unwrap()
    }

    /// The sign-up sweep any later call on the page runs: whether the password is still on it.
    async fn sweep(&self) -> bool {
        sweep_sign_up(self, &(Arc::clone(&self.rec) as Arc<dyn SignInRecord>)).await.unwrap()
    }

    /// What a screenshot would answer now: `Ok` or the refusal's text.
    async fn screenshot(&self) -> Result<(), String> {
        before_screenshot(self, &(Arc::clone(&self.rec) as Arc<dyn SignInRecord>)).await.map_err(|e| e.0)
    }

    /// A call on an unblanked page: answers `blank-unconfirmed` and re-blanks; returns once that ends.
    async fn reblank(&self) {
        assert_eq!(self.sign().await, json!({"status": "failed", "reason": "blank-unconfirmed"}));
        let end = Instant::now() + Duration::from_secs(20);
        while self.rec.st.lock().unwrap().blanking {
            assert!(Instant::now() < end, "the re-blank did not end");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn phase(&self) -> Option<Phase> {
        self.rec.sign_in()
    }

    fn requests(&self) -> usize {
        std::fs::read_to_string(self.path("asked.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .count()
    }

    fn value(&self, frame: &str, name: &str) -> String {
        let s = self.script.lock().unwrap();
        let d = s.docs.iter().find(|d| d.id == frame).unwrap();
        d.inputs.iter().find(|i| i.name == name).unwrap().value.clone()
    }

    fn set(&self, frame: &str, change: impl FnOnce(&mut Doc)) {
        let mut s = self.script.lock().unwrap();
        change(s.docs.iter_mut().find(|d| d.id == frame).unwrap());
    }

    /// Chrome removes a frame.
    async fn detach(&self, frame: &str) {
        let params = json!({"frameId": frame, "reason": "remove"});
        self.events
            .send(TransportEvent::Event { session: None, method: "Page.frameDetached".into(), params })
            .unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while self.rec.page.frames().iter().any(|f| f.id.as_str() == frame) {
            assert!(Instant::now() < end, "the frame did not go");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

fn provider_asked(log: &Path) -> bool {
    std::fs::read_to_string(log).is_ok_and(|l| !l.trim().is_empty())
}

/// Chrome reports an in-page navigation of `frame` to `url`; returns once the page has it.
async fn move_frame(events: &mpsc::UnboundedSender<TransportEvent>, page: &Page, frame: &str, url: &str) {
    let params = json!({"frameId": frame, "url": url});
    events
        .send(TransportEvent::Event { session: None, method: "Page.navigatedWithinDocument".into(), params })
        .unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while !page.frames().iter().any(|f| f.id.as_str() == frame && f.url == url) {
        assert!(Instant::now() < end, "the frame did not move");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn sign_in_form() -> Vec<Input> {
    vec![input("text", "username"), input("password", "password")]
}

/// A show-password toggle makes the field `text` after the fill. The old re-blank cleared only
/// `type=password` fields, so it confirmed with the password still showing; now the page stays held
/// until the field that holds it is blank.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shown_password_holds_the_page_until_it_is_blank() {
    let mut main = doc("F", 1, LOGIN, sign_in_form());
    main.blank = Mode::Ignore;
    let script = Script::new(vec![main], report(&["username", "password"]))
        .on_submit(|docs| docs[0].inputs[1].kind = "text");
    let lane = Lane::new(script).await;

    assert_eq!(lane.sign().await, json!({"status": "submitted"}));
    assert_eq!(lane.requests(), 1);
    assert_eq!(lane.phase(), Some(Phase::Unblanked));

    lane.reblank().await;
    assert_eq!(lane.phase(), Some(Phase::Unblanked), "a text field still holds the password");
    assert_eq!(lane.value("F", "password"), PASSWORD);

    lane.set("F", |d| d.blank = Mode::Answer);
    lane.reblank().await;
    assert_eq!(lane.phase(), None);
    assert!(lane.rec.leftover().is_none());
    assert_eq!(lane.value("F", "password"), "");
    assert_eq!(lane.value("F", "username"), USERNAME);
    assert_eq!(lane.requests(), 1);
}

/// A code sits in a `tel` field, which no password blank touches; the re-blank finds it by value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_field_of_any_type_is_blanked() {
    let mut main = doc("F", 1, LOGIN, vec![input("tel", "code")]);
    main.blank = Mode::Ignore;
    let lane = Lane::new(Script::new(vec![main], report(&["code"]))).await;

    assert_eq!(lane.sign().await, json!({"status": "submitted"}));
    assert_eq!(lane.phase(), Some(Phase::Unblanked));
    lane.reblank().await;
    assert_eq!(lane.phase(), Some(Phase::Unblanked));
    assert_eq!(lane.value("F", "code"), CODE);

    lane.set("F", |d| d.blank = Mode::Answer);
    lane.reblank().await;
    assert_eq!(lane.phase(), None);
    assert_eq!(lane.value("F", "code"), "");
}

/// The page copies the password into a child frame the sign-in did not fill, and that frame does not
/// blank it. The old re-blank counted only the main frame and the filled one; now that frame holds the
/// page while it does not answer, and frees it once Chrome removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_kept_the_password_holds_the_page_until_it_answers_or_goes() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut widget = doc("C", 2, WIDGET, vec![input("text", "note")]);
    widget.blank = Mode::Ignore;
    let script = Script::new(vec![main, widget], report(&["username", "password"]))
        .on_submit(|docs| docs[1].inputs[0].value = PASSWORD.to_owned());
    let lane = Lane::new(script).await;

    assert_eq!(lane.sign().await, json!({"status": "submitted"}));
    assert_eq!(lane.value("F", "password"), "", "the filled frame confirmed");
    assert_eq!(lane.phase(), Some(Phase::Unblanked));

    lane.set("C", |d| d.read = Mode::Hang);
    lane.reblank().await;
    assert_eq!(lane.phase(), Some(Phase::Unblanked), "a frame that held the password did not answer");
    assert_eq!(lane.value("C", "note"), PASSWORD);

    lane.detach("C").await;
    lane.reblank().await;
    assert_eq!(lane.phase(), None);
}

/// The site shows the code back in the page after the submit: the call goes on and says so, the engine
/// is handed what redacts the code (as a whole token, as the sweep finds it), not a leak stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_shown_back_in_the_page_is_redacted_and_the_sign_in_goes_on() {
    let main = doc("F", 1, LOGIN, vec![input("tel", "code")]);
    let script = Script::new(vec![main], report(&["code"]))
        .on_submit(|docs| docs[0].text = format!("Code {CODE} accepted"));
    let lane = Lane::new(script).await;

    let signed = lane.sign().await;
    assert_ne!(signed["status"], json!("leak-stopped"), "{signed}");
    assert_eq!(signed["echoed"], json!(true), "{signed}");
    let note = signed["note"].as_str().unwrap();
    assert!(note.contains("code") && !note.contains("reset"), "{note}");
    assert!(!signed.to_string().contains(CODE));
    let echo = lane.rec.st.lock().unwrap().echo.clone().expect("the engine was handed the echo");
    assert!(!echo.password(), "only the code was shown");
    assert_eq!(echo.redact(&format!("Code {CODE} accepted")).as_deref(), Some("Code [redacted] accepted"));
    assert_eq!(echo.redact(&format!("ref 1{CODE}")), None, "the code as a whole token only");
    let guard = std::fs::read_to_string(lane.guard_file()).unwrap_or_default();
    assert!(!guard.contains(CODE));
}

/// A frame that reports a URL Chrome's frame tree does not show gets nothing: the provider is never
/// asked, so no other site's login goes into it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_that_disagrees_with_the_frame_tree_gets_nothing() {
    let main = || vec![doc("F", 1, LOGIN, sign_in_form())];
    let mut elsewhere = report(&["username", "password"]);
    elsewhere["href"] = json!("https://bank.test/login");
    elsewhere["action"] = json!("https://bank.test/login");
    let mut framed = report(&["username", "password"]);
    framed["ancestors"] = json!(["https://bank.test"]);
    for wrong in [elsewhere, framed] {
        let lane = Lane::new(Script::new(main(), wrong)).await;
        assert_eq!(lane.sign().await, json!({"status": "not-ready"}));
        assert_eq!(lane.requests(), 0);
        assert_eq!(lane.value("F", "password"), "");
        assert_eq!(lane.phase(), None);
    }
}

/// A page Chrome detached during the call reads as `not-ready`, and waiting for it does not help: the answer
/// names the detach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_still_detached_after_the_call_is_not_called_not_ready() {
    let mut elsewhere = report(&["username", "password"]);
    elsewhere["href"] = json!("https://bank.test/login");
    let lane = Lane::new(Script::new(vec![doc("F", 1, LOGIN, sign_in_form())], elsewhere)).await;
    assert_eq!(lane.sign().await, json!({"status": "not-ready"}));

    lane.rec.detached.store(true, Ordering::SeqCst);
    says_detached(&lane.sign().await);
    assert_eq!(lane.requests(), 0);
    assert!(lane.typed_nothing());
}

fn says_detached(said: &Value) {
    assert_eq!((&said["status"], &said["reason"]), (&json!("failed"), &json!("detached")), "{said}");
    assert!(said["next"].as_str().is_some_and(|n| n.contains("browser_snapshot")), "{said}");
}

/// A re-attach that fails before anything is read: the answer says what became of the page, and repeats
/// nothing of the re-attach's own error, which can name what the page framed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_re_attach_says_what_became_of_the_page() {
    let cases: [(Leaves, Value, Value); 4] = [
        (|r| r.detached.store(true, Ordering::SeqCst), json!("failed"), json!("detached")),
        (|r| r.ended.store(true, Ordering::SeqCst), json!("failed"), json!("page-ended")),
        (|r| r.st.lock().unwrap().paused = true, json!("owner-has-page"), Value::Null),
        (|_| {}, json!("failed"), json!("error")),
    ];
    for (left, status, reason) in cases {
        let docs = vec![doc("F", 1, LOGIN, sign_in_form())];
        let lane = Lane::new(Script::new(docs, report(&["username", "password"]))).await;
        lane.rec.recover_fails.set(left).unwrap();
        let said = lane.sign().await;
        assert_eq!((&said["status"], &said["reason"]), (&status, &reason), "{said}");
        assert!(!said.to_string().contains("evil.example"), "{said}");
        assert_eq!(lane.requests(), 0);
        assert_eq!(lane.phase(), None);
    }
}

/// The page is detached by the time the sign-in looks for its button, and the password stays in it whatever
/// is tried: the answer names the detach, not a button nobody could find, and the page is held. A held page
/// that is not connected says so to the agent's other calls; once it is, a re-blank frees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_detached_with_the_password_in_it_is_held_until_it_is_blank() {
    let mut main = doc("F", 1, LOGIN, sign_in_form());
    main.blank = Mode::Ignore;
    let mut script = Script::new(vec![main], report(&["username", "password"]));
    script.by_form = false;
    let lane = Lane::new(script).await;
    lane.rec.detached.store(true, Ordering::SeqCst);

    says_detached(&lane.sign().await);
    assert_eq!(lane.requests(), 1);
    assert!(lane.value("F", "password") == PASSWORD, "the password is still in the page");
    assert_eq!(lane.phase(), Some(Phase::Unblanked));
    let rec = Arc::clone(&lane.rec) as Arc<dyn SignInRecord>;
    let refused = check_call(&rec).unwrap_err().0;
    assert!(refused.contains("not connected to this page"), "{refused}");

    lane.rec.detached.store(false, Ordering::SeqCst);
    let refused = check_call(&rec).unwrap_err().0;
    assert!(refused.ends_with("Retry in a moment."), "{refused}");
    lane.set("F", |d| d.blank = Mode::Answer);
    lane.reblank().await;
    assert_eq!(lane.phase(), None);
    assert_eq!(lane.value("F", "password"), "");
}

/// Chrome cuts phantab off right after the fill. A closed page's frames count as gone, which reads as nothing
/// left to clear; the tab is still there with the password in it, so the page is held all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_that_is_gone_from_phantab_after_the_fill_is_held() {
    let docs = vec![doc("F", 1, LOGIN, sign_in_form())];
    let mut script = Script::new(docs, report(&["username", "password"]));
    script.fills = [FillGoes::CutOff].into();
    script.by_form = false;
    let lane = Lane::new(script).await;

    says_detached(&lane.sign().await);
    assert!(lane.script.lock().unwrap().fills.is_empty(), "the fill went");
    assert!(lane.rec.page.is_closed());
    assert_eq!(lane.phase(), Some(Phase::Unblanked));
    assert!(lane.rec.leftover().is_some(), "a re-blank knows what to look for");
}

/// The first fill typed the password, and its answer was lost with the link; the second finds the form
/// changed. What the first typed is cleared, and a page that puts it back is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_fill_that_finds_the_form_moved_clears_what_the_first_typed() {
    for blank in [Mode::Answer, Mode::Ignore] {
        let mut main = doc("F", 1, LOGIN, sign_in_form());
        main.blank = blank;
        let mut script = Script::new(vec![main], report(&["username", "password"]));
        script.fills = [FillGoes::LinkDropsAfter, FillGoes::Moved].into();
        let lane = Lane::new(script).await;

        assert_eq!(lane.sign().await, json!({"status": "not-ready"}));
        assert!(lane.script.lock().unwrap().fills.is_empty(), "both fills went");
        let cleared = blank == Mode::Answer;
        assert!(lane.value("F", "password").is_empty() == cleared, "the password field");
        assert_eq!(lane.phase(), if cleared { None } else { Some(Phase::Unblanked) });
    }
}

/// An email-code form is already another way in. A second sign-in would meet the pending request
/// before it could read the code step, so the first answer must say how to use the field.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_field_beside_a_waiting_passkey_stays_with_the_agent() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut script = Script::new(vec![main], report(&["username", "password"]))
        .on_submit(|docs| docs[0].inputs = vec![input("text", "code")]);
    script.then = report(&["code", "verificationCode"]);
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    assert_eq!(
        lane.sign().await,
        json!({"status": "next-step", "reason": "code-or-passkey",
            "next": "The page offers a code or a passkey. Do not call browser_sign_in again here. Only if the owner already authorized email access and an emailed code for this sign-in, use browser_act to enter the site's newest code. Otherwise, or if unsure, use browser_show so the owner can finish."})
    );
    assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "passkey", "passkey": "passkeys-off"}));
    assert_eq!(lane.requests(), 1);
    assert_eq!(lane.value("F", "code"), "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_step_can_appear_just_after_the_waiting_passkey() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut script = Script::new(vec![main], report(&["username"]));
    script.then = report(&["code", "verificationCode"]);
    script.passkey = PasskeyAfterSubmit::BeforeForm;
    let mut lane = Lane::new(script).await;
    lane.passkeys = true;
    let said = lane.sign().await;
    assert_eq!(said["status"], "next-step", "{said}");
    assert_eq!(said["reason"], "code-or-passkey", "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_passkey_without_a_code_alternative_still_needs_the_owner() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut script = Script::new(vec![main], report(&["username"]));
    script.then = report(&["password"]);
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "passkey", "passkey": "passkeys-off"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discount_code_in_an_existing_frame_does_not_hide_a_waiting_passkey() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut widget = doc("W", 2, WIDGET, vec![input("text", "code")]);
    widget.child_form = Some(json!({"code": true, "href": WIDGET, "ancestors": [LOGIN], "action": WIDGET}));
    let mut script = Script::new(vec![main, widget], report(&["username", "password"]));
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "passkey", "passkey": "passkeys-off"}));
    assert_eq!(lane.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discount_frame_loaded_after_submit_does_not_hide_a_waiting_passkey() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let widget = doc("W", 2, "https://shop.test/discount", vec![]);
    let mut script = Script::new(vec![main, widget], report(&["username", "password"])).on_submit(|docs| {
        let widget = &mut docs[1];
        widget.inputs = vec![input("text", "code")];
        widget.child_form = Some(json!({"code": true, "href": widget.url,
                "ancestors": ["https://example.test"], "action": widget.url}));
    });
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "passkey", "passkey": "passkeys-off"}));
    assert_eq!(lane.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_passkey_in_a_login_frame_uses_its_code_step_beside_a_discount_form() {
    let main = doc("F", 1, LOGIN, vec![input("text", "code")]);
    let mut login = doc("W", 2, WIDGET, sign_in_form());
    login.child_form = Some(json!({"username":true, "password":true, "passwordCount":1,
        "href":WIDGET, "ancestors":["https://example.test"], "action":WIDGET}));
    let mut script = Script::new(vec![main, login], report(&["code"])).on_submit(|docs| {
        docs[1].inputs = vec![input("text", "code")];
        docs[1].child_form = Some(json!({"code":true, "verificationCode":true, "href":WIDGET,
            "ancestors":["https://example.test"], "action":WIDGET}));
    });
    script.then = report(&["code"]);
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    let said = lane.sign().await;
    assert_eq!(said["reason"], "code-or-passkey", "{said}");
    assert_eq!(lane.requests(), 1);
    assert_eq!(lane.value("F", "code"), "");
    assert_eq!(lane.value("W", "code"), "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_discount_form_in_the_same_document_does_not_hide_a_waiting_passkey() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut script = Script::new(vec![main], report(&["username", "password"]));
    // A generic "code" input with an Apply button, as in the shop fixture.
    script.then = report(&["code"]);
    script.then["verificationCode"] = json!(false);
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "passkey", "passkey": "passkeys-off"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_canceled_waiting_passkey_leaves_the_ordinary_authenticator_step() {
    let main = doc("F", 1, LOGIN, sign_in_form());
    let mut script = Script::new(vec![main], report(&["username", "password"]));
    script.then = report(&["code", "verificationCode"]);
    script.passkey = PasskeyAfterSubmit::CanceledBeforeForm;
    let lane = Lane::new(script).await;
    assert_eq!(lane.sign().await, json!({"status": "next-step"}));
    assert_eq!(lane.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_email_step_beside_a_waiting_passkey_counts_once() {
    let main = doc("F", 1, LOGIN, vec![input("email", "username")]);
    let mut script = Script::new(vec![main], report(&["username"]));
    script.then = report(&["code", "verificationCode"]);
    script.passkey = PasskeyAfterSubmit::Waiting;
    let lane = Lane::new(script).await;
    let control = json!({"log": lane.path("asked.jsonl"), "answer": {"status": "none"}});
    std::fs::write(lane.path("provider.json"), control.to_string()).unwrap();
    let args = json!({"pageId": "p1", "account": USERNAME, "passwordlessSite": "example.test"});
    let first = phantab::signin::sign_in(&lane, "a", &args).await.unwrap();
    assert_eq!(first["reason"], "code-or-passkey", "{first}");
    assert_eq!(lane.requests(), 1);
    // The agent entered the email code. The next form asks for an authenticator code.
    lane.script.lock().unwrap().passkey = PasskeyAfterSubmit::None;
    assert_eq!(lane.sign().await, json!({"status": "none"}));
    assert_eq!(lane.requests(), 2);
}

/// A saved passkey that went unused because the page could not be read: on a page that stays detached the
/// answer names the detach, not a wall for the owner. A page that is connected, or is again, keeps its wall
/// and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passkey_wall_on_a_detached_page_names_the_detach() {
    for (detached, back) in [(true, false), (true, true), (false, true)] {
        let script = Script::new(vec![doc("F", 1, LOGIN, vec![])], report(&["passkey"]));
        let mut lane = Lane::new(script).await;
        lane.passkeys = true;
        lane.rec.detached.store(detached, Ordering::SeqCst);
        if !back {
            lane.rec.recovers.store(1, Ordering::SeqCst);
        }
        let said = lane.sign().await;
        if back {
            assert_eq!(said, json!({"status": "wall", "reason": "passkey", "passkey": "no-watch"}));
        } else {
            says_detached(&said);
        }
        assert_eq!(lane.requests(), 0);
    }
}

/// The site showed the password back and then asked for a passkey, and the page is detached by then: the
/// answer names the detach and still says that the password was shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detach_after_a_value_was_shown_back_still_says_so() {
    let docs = vec![doc("F", 1, LOGIN, sign_in_form())];
    let mut script = Script::new(docs, report(&["username", "password"]))
        .on_submit(|docs| docs[0].text = format!("Your password is {PASSWORD}"));
    script.then = report(&["passkey"]);
    let mut lane = Lane::new(script).await;
    lane.passkeys = true;
    lane.cut_off_at_the_wall = true;

    let said = lane.sign().await;
    says_detached(&said);
    assert_eq!(said["echoed"], json!(true), "{said}");
    assert!(said["note"].as_str().is_some_and(|n| n.contains("reset")), "{said}");
    assert!(!said.to_string().contains(PASSWORD));
}

/// The page is found detached once the vault made the login: the answer names the detach, nothing is typed,
/// and the login is kept, so the same call, once the page is back, types the saved password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_on_a_detached_page_names_the_detach_and_goes_again() {
    let src = MemorySource::default();
    let lane = Lane::new(Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report()))
        .await
        .unmarkable_from(1);
    lane.rec.detached.store(true, Ordering::SeqCst);
    says_detached(&lane.sign_up(&src).await);
    assert_eq!(src.count(), 1, "the login was saved");
    assert!(lane.typed_nothing());

    lane.rec.detached.store(false, Ordering::SeqCst);
    let lane = Lane { unmarkable_from: None, ..lane };
    assert_eq!(lane.sign_up(&src).await["status"], json!("filled-existing"));
    assert_eq!(src.count(), 1);
}

/// Chrome detaches the page under a sign-up's fill: the command fails at once and the detach is reported a
/// moment later. The answer waits for it, and the page still counts as holding the password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detach_reported_after_the_sign_up_fill_failed_is_named() {
    let src = MemorySource::default();
    let mut script = Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report());
    script.fills = [FillGoes::ReportedLate].into();
    let lane = Lane::new(script).await;
    says_detached(&lane.sign_up(&src).await);
    assert!(lane.script.lock().unwrap().fills.is_empty(), "the fill went");
    assert!(lane.rec.on_page().is_some(), "the password may have gone in");
}

/// With only the username typed there is nothing to hold the page for; and with the page connected, a form
/// with no control to press is still `no-clear-submit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_username_step_is_not_held_and_a_connected_page_keeps_its_wall() {
    for detached in [true, false] {
        let docs = vec![doc("F", 1, LOGIN, vec![input("text", "username")])];
        let mut script = Script::new(docs, report(&["username"]));
        script.by_form = false;
        let lane = Lane::new(script).await;
        lane.rec.detached.store(detached, Ordering::SeqCst);
        let said = lane.sign().await;
        if detached {
            says_detached(&said);
        } else {
            assert_eq!(said, json!({"status": "wall", "reason": "no-clear-submit"}));
        }
        assert_eq!(lane.phase(), None);
    }
}

/// Chrome's frame tree shows the sign-in frame moved on (an in-page navigation) after the call's check,
/// while the provider was asked. The page's own `location.href` still says the login, so only the check
/// the fill makes against the frame tree stands between: it refuses, and what was asked for goes nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_that_moves_while_the_provider_is_asked_gets_nothing() {
    let script = Script::new(vec![doc("F", 1, LOGIN, sign_in_form())], report(&["username", "password"]))
        .moves_when_asked("F", "https://example.test/elsewhere");
    let lane = Lane::new(script).await;

    assert_eq!(lane.sign().await, json!({"status": "not-ready"}));
    assert!(lane.script.lock().unwrap().moves_when_asked.is_none(), "the frame moved");
    assert_eq!(lane.requests(), 1);
    assert_eq!(lane.value("F", "username"), "");
    assert_eq!(lane.value("F", "password"), "");
    assert_eq!(lane.phase(), None);
}

// --- browser_sign_up's sweep (THREAT-MODEL SR-80 to SR-82) ---

const NEW_USER: &str = "new-owner@example.test";

/// A main-frame sign-up report: one new-password field, a form that posts to its own page.
fn sign_up_report() -> Value {
    json!({"fields": 1, "maxLength": null, "minLength": null, "rules": null,
        "href": JOIN, "ancestors": [], "actions": [JOIN]})
}

fn sign_up_form() -> Vec<Input> {
    vec![input("email", "email"), input("password", "pw"), input("text", "echo")]
}

impl Lane {
    /// The filled value, read from the scripted page inside the test: compared, never printed.
    fn filled(&self) -> String {
        let v = self.value("F", "pw");
        assert_eq!(v.len(), 20, "the fill did not reach the password field");
        v
    }
}

/// The page copies the new password into a child frame, which blanks it once and then stops answering.
/// A frame that held a copy matters from then on, as the filled one does: while it does not answer the
/// page stays held and a screenshot is refused, until Chrome removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_frame_that_held_a_copy_then_stops_answering_holds_the_page() {
    let main = doc("F", 1, JOIN, sign_up_form());
    let widget = doc("C", 2, WIDGET, vec![input("text", "note")]);
    let lane = Lane::new(Script::new(vec![main, widget], sign_up_report())).await;
    let src = MemorySource::default();

    assert_eq!(lane.sign_up(&src).await, json!({"status": "filled"}));
    let password = lane.filled();
    assert!(src.saved_matches("https://example.test", NEW_USER, &password), "the page holds the saved value");
    assert_eq!(lane.screenshot().await, Err(SECRET_ON_PAGE.to_owned()));

    lane.set("C", |d| d.inputs[0].value.clone_from(&password));
    assert!(lane.sweep().await);
    assert_eq!(lane.value("C", "note"), "", "the copy was blanked");

    // The site takes the password (the field is cleared); the frame that had the copy goes quiet.
    lane.set("F", |d| d.inputs[1].value.clear());
    lane.set("C", |d| d.read = Mode::Hang);
    assert!(lane.sweep().await, "a frame that held a copy did not answer");
    assert!(lane.rec.on_page().is_some());
    assert_eq!(lane.screenshot().await, Err(SECRET_ON_PAGE.to_owned()));

    lane.detach("C").await;
    assert!(!lane.sweep().await);
    assert!(lane.rec.on_page().is_none(), "the mark is cleared once nothing can hold the password");
    assert_eq!(lane.screenshot().await, Ok(()));
    assert!(!lane.rec.st.lock().unwrap().leaked);
}

/// A child frame that never held a copy and stops answering does not hold the page: only the main frame,
/// the filled frame and a frame a copy was seen in matter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_frame_that_never_held_a_copy_does_not_hold_the_page() {
    let main = doc("F", 1, JOIN, sign_up_form());
    let widget = doc("C", 2, WIDGET, vec![input("text", "note")]);
    let lane = Lane::new(Script::new(vec![main, widget], sign_up_report())).await;
    let src = MemorySource::default();

    assert_eq!(lane.sign_up(&src).await, json!({"status": "filled"}));
    lane.filled();
    lane.set("C", |d| d.read = Mode::Hang);
    assert!(lane.sweep().await, "the password field still holds it");
    lane.set("F", |d| d.inputs[1].value.clear());
    assert!(!lane.sweep().await);
    assert!(lane.rec.on_page().is_none());
}

/// The page puts a copy back in a text field each time it is blanked: the page stays held, a screenshot
/// stays refused, even after the password field itself is clear. Once the blank holds, the mark goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_page_that_holds_on_to_a_copy_stays_held() {
    let lane = Lane::new(Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report())).await;
    let src = MemorySource::default();

    assert_eq!(lane.sign_up(&src).await, json!({"status": "filled"}));
    let password = lane.filled();
    lane.set("F", |d| {
        d.blank = Mode::Ignore;
        d.inputs[2].value.clone_from(&password);
    });
    assert!(lane.sweep().await);
    assert!(lane.value("F", "echo") == password, "the page kept its copy");
    lane.set("F", |d| d.inputs[1].value.clear());
    assert!(lane.sweep().await, "a copy outside a password field still holds the page");
    assert_eq!(lane.screenshot().await, Err(SECRET_ON_PAGE.to_owned()));

    lane.set("F", |d| d.blank = Mode::Answer);
    assert!(!lane.sweep().await);
    assert_eq!(lane.value("F", "echo"), "");
    assert!(lane.rec.on_page().is_none());
    assert_eq!(lane.screenshot().await, Ok(()));
}

/// A copy that blanking cannot reach (the page's text, after the fill) ends the page; the error names no
/// value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_copy_in_the_page_text_ends_the_page() {
    let lane = Lane::new(Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report())).await;
    let src = MemorySource::default();

    assert_eq!(lane.sign_up(&src).await, json!({"status": "filled"}));
    let password = lane.filled();
    lane.set("F", |d| d.text = format!("Your new password is {password}"));
    let e = sweep_sign_up(&lane, &(Arc::clone(&lane.rec) as Arc<dyn SignInRecord>)).await.unwrap_err();
    assert!(e.0.starts_with("leak-stopped"));
    assert!(!e.0.contains(&password));
    assert!(lane.rec.st.lock().unwrap().leaked);
}

/// A visible check's frame keeps the wall unless it answers that it shows nothing: one that never
/// answers or throws is not known to be clear. The answer "not shown" (a hidden or
/// offscreen widget) is the control: the same page then signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_frame_that_does_not_say_it_is_hidden_keeps_the_wall() {
    let wall = json!({"status": "wall", "reason": "captcha"});
    for (shows, want) in [
        (Shows::Hang, &wall),
        (Shows::Throws, &wall),
        (Shows::Yes, &wall),
        (Shows::No, &json!({"status": "submitted"})),
    ] {
        let docs = vec![doc("F", 1, LOGIN, sign_in_form()), doc("C", 2, CHECK, vec![])];
        let mut script = Script::new(docs, report(&["username", "password"]));
        script.shows = shows;
        let lane = Lane::new(script).await;
        assert_eq!(&lane.sign().await, want);
        if *want == wall {
            assert_eq!(lane.requests(), 0, "a walled sign-in asks for nothing");
            assert_eq!(lane.value("F", "password"), "");
        } else {
            assert_eq!(lane.requests(), 1);
        }
    }
}

/// A check that shows on the page is a wall also when its own frames do not answer, as hCaptcha's two on
/// Shopify's login did not (2026-12-23): the call answered `not-ready` every time, so the agent called
/// again and again instead of handing the page to the owner. It stays one where the page does not say
/// whether the check shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shown_check_whose_frames_do_not_answer_is_a_wall() {
    // At once: each waits out two reads of the frames that never answer.
    let cases = [("yes", Shows::Yes), ("no answer", Shows::Hang), ("error", Shows::Throws)];
    futures_util::future::join_all(cases.map(|(case, shows)| async move {
        let puzzle = Doc { hidden: true, ..silent("P", 3, HCAPTCHA_PUZZLE) };
        let docs = vec![doc("F", 1, LOGIN, sign_in_form()), silent("C", 2, HCAPTCHA_BOX), puzzle];
        let lane = Lane::new(Script { shows, ..Script::new(docs, report(&["username"])) }).await;

        assert_eq!(lane.sign().await, json!({"status": "wall", "reason": "captcha"}), "{case}");
        assert_eq!(lane.requests(), 0, "{case}: a walled sign-in asks for nothing");
        assert!(lane.typed_nothing(), "{case}");
    }))
    .await;
}

/// A check's frame that the page removes during the last read shows nothing any more, whatever was asked
/// of it: the page is changing, so the call answers `not-ready`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_removed_while_it_is_read_is_no_wall() {
    let docs = vec![doc("F", 1, LOGIN, sign_in_form()), silent("C", 2, HCAPTCHA_BOX)];
    let script = Script { shows: Shows::Hang, ..Script::new(docs, report(&["username", "password"])) };
    let lane = Lane::new(script).await;
    let removed = async {
        let end = Instant::now() + Duration::from_secs(20);
        while lane.script.lock().unwrap().docs[1].asked < 2 {
            assert!(Instant::now() < end, "the second read did not begin");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        lane.detach("C").await;
    };

    let (said, ()) = futures_util::join!(lane.sign(), removed);

    assert_eq!(said, json!({"status": "not-ready"}));
    assert_eq!(lane.requests(), 0);
    assert!(lane.typed_nothing());
}

/// A form that is no sign-in says so beside a shown check that does not answer, as it does beside one that
/// does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_that_is_no_sign_in_says_so_beside_a_silent_check() {
    let cases = [
        ("card-fields", "cards", json!(true)),
        ("new-password", "newPassword", json!(true)),
        ("pay-button", "refuse", json!("pay-button")),
    ];
    // At once: each waits out two reads of a frame that never answers.
    futures_util::future::join_all(cases.map(|(reason, field, value)| async move {
        let docs = vec![doc("F", 1, LOGIN, sign_in_form()), silent("C", 2, HCAPTCHA_BOX)];
        let mut form = report(&["username", "password"]);
        form[field] = value;
        let lane = Lane::new(Script::new(docs, form)).await;
        let said = lane.sign().await;
        assert_eq!((&said["status"], &said["reason"]), (&json!("not-a-sign-in"), &json!(reason)));
        assert_eq!(lane.requests(), 0, "{reason}");
        assert!(lane.typed_nothing(), "{reason}");
    }))
    .await;
}

/// The control: a silent frame that is no check may hold the form, so the call answers `not-ready`, with
/// a shown check beside it or without; and so it does for a silent check that shows nothing, which is no
/// wall.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_other_frame_that_does_not_answer_is_not_ready() {
    let cases = [
        vec![silent("W", 2, WIDGET)],
        vec![silent("W", 2, WIDGET), silent("C", 3, HCAPTCHA_BOX)],
        vec![Doc { hidden: true, ..silent("P", 2, HCAPTCHA_PUZZLE) }],
    ];
    // At once: each waits out two reads of a frame that never answers.
    futures_util::future::join_all(cases.into_iter().enumerate().map(|(case, frames)| async move {
        let docs = std::iter::once(doc("F", 1, LOGIN, sign_in_form())).chain(frames).collect();
        let lane = Lane::new(Script::new(docs, report(&["username", "password"]))).await;
        assert_eq!(lane.sign().await, json!({"status": "not-ready"}), "case {case}");
        assert_eq!(lane.requests(), 0, "case {case}");
        assert!(lane.typed_nothing(), "case {case}");
    }))
    .await;
}

// --- An agent's script and a password phantab fills share no page (THREAT-MODEL SR-90) ---

/// A script runs on the page while the provider answers: the call's check at its start found none, so
/// only the fill's second look, just before it types, stands between. It refuses; the provider was
/// asked, nothing is typed, and the document is not even marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_that_runs_while_the_provider_answers_gets_no_password_typed() {
    let script = Script::new(vec![doc("F", 1, LOGIN, sign_in_form())], report(&["username", "password"]));
    let lane = Lane::new(script).await.script_runs_once_asked();

    assert_eq!(lane.sign().await, json!({"status": "refused"}));
    assert_eq!(lane.requests(), 1, "the provider was asked: the check at the start did not refuse");
    assert!(lane.typed_nothing(), "a field holds what the provider gave");
    assert_eq!(lane.marks(), 0, "refused before the document was marked");
    assert_eq!(lane.phase(), None);
}

/// The document the password would go into cannot be marked against agent scripts: the fill does not go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_document_that_cannot_be_marked_gets_no_password_typed() {
    let script = Script::new(vec![doc("F", 1, LOGIN, sign_in_form())], report(&["username", "password"]));
    let lane = Lane::new(script).await.unmarkable_from(1);

    assert_eq!(lane.sign().await, json!({"status": "not-ready"}));
    assert_eq!(lane.requests(), 1, "the provider was asked");
    assert_eq!(lane.marks(), 1);
    assert!(lane.typed_nothing(), "a field holds what the provider gave");
    assert_eq!(lane.phase(), None);
}

/// The first fill fails as the link to the page drops; the fill re-reads the page and goes again only
/// once the re-read document is marked. When it cannot be, nothing is typed. The control: the same
/// page, markable, is filled on the second go and signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fill_that_goes_again_after_a_detach_marks_the_document_first() {
    for markable in [false, true] {
        let mut script =
            Script::new(vec![doc("F", 1, LOGIN, sign_in_form())], report(&["username", "password"]));
        script.fills = [FillGoes::LinkDrops].into();
        let lane = Lane::new(script).await;
        let lane = if markable { lane } else { lane.unmarkable_from(2) };

        let signed = lane.sign().await;
        assert!(lane.script.lock().unwrap().fills.is_empty(), "the first fill dropped the link");
        assert_eq!(lane.rec.detaches(), 1);
        assert_eq!(lane.requests(), 1);
        if markable {
            assert_eq!(signed, json!({"status": "submitted"}));
            // The password field is blanked after the submit; the username stays as the fill left it.
            assert!(lane.value("F", "username") == USERNAME, "the second go filled the form");
        } else {
            assert_eq!(signed, json!({"status": "not-ready"}));
            assert!(lane.typed_nothing(), "a field holds what the provider gave");
        }
        assert_eq!(lane.marks(), 2, "the second go asked to mark the re-read document");
    }
}

/// A script runs on the page while the source creates the login: the call's check at its start found
/// none, the fill's look just before it types refuses. The login stays saved (README's sign-up note);
/// nothing is typed and the page record holds no password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_that_runs_while_the_login_is_created_gets_no_password_typed() {
    let src = Arc::new(MemorySource::default());
    let created = Arc::clone(&src);
    let lane = Lane::new(Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report()))
        .await
        .script_runs_when(move || created.creates() > 0);

    assert_eq!(lane.sign_up(&src).await, json!({"status": "refused"}));
    assert_eq!(src.creates(), 1, "the source was asked: the check at the start did not refuse");
    assert_eq!(src.count(), 1, "the login was saved");
    assert!(lane.typed_nothing(), "a field holds the new password");
    assert_eq!(lane.marks(), 0, "refused before the document was marked");
    assert!(lane.rec.on_page().is_none(), "the page record holds no password");
    assert_eq!(lane.screenshot().await, Ok(()));
}

/// The document the new password would go into cannot be marked: the fill does not go, and the page
/// record holds no password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_up_document_that_cannot_be_marked_gets_no_password_typed() {
    let src = MemorySource::default();
    let lane = Lane::new(Script::new(vec![doc("F", 1, JOIN, sign_up_form())], sign_up_report()))
        .await
        .unmarkable_from(1);

    assert_eq!(lane.sign_up(&src).await, json!({"status": "failed", "reason": "page-moved"}));
    assert_eq!(src.creates(), 1, "the source was asked");
    assert_eq!(src.count(), 1, "the login was saved");
    assert_eq!(lane.marks(), 1);
    assert!(lane.typed_nothing(), "a field holds the new password");
    assert!(lane.rec.on_page().is_none(), "the page record holds no password");
    assert_eq!(lane.screenshot().await, Ok(()));
}

// --- browser_save_authenticator (THREAT-MODEL SR-99) ---

async fn setup_page(setup: Setup) -> Lane {
    let mut script = Script::new(vec![doc("main", 1, SETUP, vec![input("text", "app_otp")])], json!({}));
    script.setup = setup;
    Lane::new(script).await
}

fn no_key(why: &str) -> Value {
    json!({"status": "not-a-setup", "reason": why})
}

/// Whether what is hidden from the agent covers the setup key.
fn key_is_hidden(lane: &Lane) -> bool {
    let echo = lane.rec.st.lock().unwrap().echo.clone();
    let shown = format!("Type this key: {SETUP_KEY}.");
    echo.and_then(|e| e.redact(&shown)).is_some_and(|t| !t.contains(SETUP_KEY))
}

#[tokio::test]
async fn a_setup_page_s_qr_code_is_saved_and_never_answered() {
    let src = MemorySource::default();
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await;
    let answer = lane.save_key(&src).await;
    assert_eq!(answer, json!({"status": "saved"}));
    assert!(src.key_matches(SETUP_KEY), "the vault was given another key");
    assert!(key_is_hidden(&lane), "the key is not hidden from the agent");
    assert_eq!(lane.phase(), None, "the page is free again");
    assert!(lane.typed_nothing());
    // Below what the window shows: the whole page is pictured.
    let src = MemorySource::default();
    let below = Setup { whole: Some(picture(&[SETUP_LINK], true)), ..Setup::showing(&[]) };
    assert_eq!(setup_page(below).await.save_key(&src).await, json!({"status": "saved"}));
    assert!(src.key_matches(SETUP_KEY));
    // A link in the page needs no picture.
    let src = MemorySource::default();
    let linked = Setup { links: vec![SETUP_LINK], ..Setup::default() };
    assert_eq!(setup_page(linked).await.save_key(&src).await, json!({"status": "saved"}));
    assert!(src.key_matches(SETUP_KEY));
    // A broken link does not hide the QR code beside it.
    let src = MemorySource::default();
    let broken = Setup { links: vec!["otpauth://totp/x?secret=1"], ..Setup::showing(&[SETUP_LINK]) };
    assert_eq!(setup_page(broken).await.save_key(&src).await, json!({"status": "saved"}));
    assert!(src.key_matches(SETUP_KEY));
}

#[tokio::test]
async fn a_setup_page_phantab_may_not_use_is_not_read() {
    let src = MemorySource::default();
    let unread = async |lane: &Lane, answer: Value| {
        assert_eq!(lane.save_key(&src).await, answer);
        assert!(lane.rec.st.lock().unwrap().echo.is_none(), "{answer}: a key was read");
        assert_eq!(src.keys(), 0);
    };
    let showing = async || setup_page(Setup::showing(&[SETUP_LINK])).await;
    let lane = showing().await;
    lane.set("main", |d| d.url = "http://example.test/settings/two-factor");
    unread(&lane, no_key("not-https")).await;
    let lane = showing().await;
    std::fs::write(lane.path("sign-in-guard.json"), "{broken").unwrap();
    unread(&lane, json!({"status": "stopped", "reason": "guard-file"})).await;
    let lane = showing().await;
    lane.rec.st.lock().unwrap().paused = true;
    unread(&lane, json!({"status": "owner-has-page"})).await;
    let lane = showing().await;
    lane.rec.set_sign_in(Some(Phase::Running));
    unread(&lane, json!({"status": "busy"})).await;
}

/// A picture that keeps the decoder busy ends with its time, and holds up no other page meanwhile.
#[tokio::test]
async fn a_slow_setup_picture_is_given_up_on_and_blocks_no_one() {
    let src = MemorySource::default();
    let whole = Some(picture(&[SETUP_LINK], false));
    let mut lane = setup_page(Setup { whole, ..Setup::showing(&[SETUP_LINK]) }).await;
    lane.decode_ms = 3_000;
    let started = Instant::now();
    let other = async {
        while lane.script.lock().unwrap().setup.taken == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let asked = Instant::now();
        lane.serializer.run(async {}).await;
        asked.elapsed()
    };
    let (answer, waited) = tokio::join!(lane.save_key_read_by(FAKE, &src), other);
    assert_eq!(answer, json!({"status": "not-ready"}));
    assert!(waited < Duration::from_millis(2_500), "another page's call waited {waited:?}");
    assert!(started.elapsed() >= Duration::from_secs(6), "a decoder answered");
    assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    assert_eq!(src.keys(), 0);
}

#[tokio::test]
async fn a_page_with_no_one_setup_key_saves_nothing() {
    let src = MemorySource::default();
    let empty = || Setup { whole: Some(picture(&[], false)), ..Setup::showing(&[]) };
    let hotp = "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1";
    for (setup, answer) in [
        (empty(), no_key("no-key")),
        (Setup { window: Some(picture(&["https://example.com/app"], false)), ..empty() }, no_key("no-key")),
        (Setup::showing(&[SETUP_LINK, OTHER_LINK]), no_key("several-keys")),
        (Setup { links: vec![SETUP_LINK, OTHER_LINK], ..empty() }, no_key("several-keys")),
        (Setup::showing(&[hotp]), no_key("not-time-based")),
        (Setup { links: vec!["otpauth://totp/x?secret=1"], ..empty() }, no_key("key-shape")),
        // Neither picture came, or what came is no picture.
        (Setup::default(), json!({"status": "not-ready"})),
        (Setup { window: Some(b"junk".to_vec()), ..Setup::default() }, json!({"status": "not-ready"})),
    ] {
        let lane = setup_page(setup).await;
        assert_eq!(lane.save_key(&src).await, answer);
        assert!(lane.rec.st.lock().unwrap().echo.is_none());
    }
    assert_eq!(src.keys(), 0);
}

#[tokio::test]
async fn a_setup_key_read_on_a_page_that_moved_or_ran_a_script_is_not_saved() {
    let src = MemorySource::default();
    let moved = Setup { moves_to: Some(LOGIN), ..Setup::showing(&[SETUP_LINK]) };
    let lane = setup_page(moved).await;
    assert_eq!(lane.save_key(&src).await, json!({"status": "failed", "reason": "page-moved"}));
    assert!(key_is_hidden(&lane), "a key that was read stays hidden");
    // A script that runs once the key was read: its page may have drawn it.
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await;
    let asked = AtomicUsize::new(0);
    let lane = lane.script_runs_when(move || asked.fetch_add(1, Ordering::SeqCst) > 0);
    assert_eq!(lane.save_key(&src).await, json!({"status": "refused"}));
    // A page loaded anew while its key was read is marked again, so no script runs on it either.
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await;
    assert_eq!(lane.save_key(&MemorySource::default()).await, json!({"status": "saved"}));
    assert_eq!(lane.marks(), 2);
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await.unmarkable_from(2);
    assert_eq!(lane.save_key(&src).await, json!({"status": "failed", "reason": "page-moved"}));
    assert!(key_is_hidden(&lane));
    // A document that cannot be marked is not read.
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await.unmarkable_from(1);
    assert_eq!(lane.save_key(&src).await, json!({"status": "failed", "reason": "page-moved"}));
    assert!(lane.rec.st.lock().unwrap().echo.is_none(), "nothing was read");
    assert_eq!(src.keys(), 0);
}

#[tokio::test]
async fn a_vault_that_refuses_a_setup_key_leaves_it_hidden() {
    let src = MemorySource::refusing("key-exists");
    let lane = setup_page(Setup::showing(&[SETUP_LINK])).await;
    assert_eq!(lane.save_key(&src).await, json!({"status": "key-exists"}));
    assert!(key_is_hidden(&lane));
    assert_eq!(src.keys(), 0);
}
