//! `phantab mcp`'s front: what an agent chat's MCP client starts when phantab is installed. It owns the
//! client's stdio for the life of the chat and frames JSON-RPC lines between the client and a **back**,
//! `phantab mcp --back` started from the installed binary, which is the MCP server proper (`mcp.rs`).
//! When an install puts a new build in place, the back asks the front to switch
//! (`notifications/phantab/switch`), and the front starts a new back from the same installed path, warms
//! it up beside the old one, and moves the chat over at an instant with no call in flight. A chat so
//! follows every install without its client restarting (ARCHITECTURE § Processes and threads; THREAT-MODEL
//! SR-100).
//!
//! The front never updates while its chat lives, so it stays small and makes no decision a back can: it
//! reads each line's envelope (`jsonrpc`, `id`, `method`, whether it is an answer; serde skips the rest
//! unread), checks each client call reads as rmcp reads it, and reads a cancel's request id and how the
//! client opened its chat ([`Opened`]). It answers one call itself, `subscriptions/listen`, because such a
//! stream outlives a back. It passes every other body through as it came and logs nothing of a page.
//! [`Front`] is the routing, with no I/O, so its tests drive it line by line; [`run`] connects it to the
//! client's stdio and the backs' pipes.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use rmcp::model::{ClientJsonRpcMessage, ClientRequest, GetMeta as _, ProtocolVersion};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::paths;

/// How long a new back has to answer its opening ([`Opened`]) and `tools/list` before the switch is given up.
pub(crate) const WARM_UP_WITHIN: Duration = Duration::from_secs(10);
/// How long the old back has to answer `phantab/carry`, and the new one `phantab/adopt`.
pub(crate) const CARRY_WITHIN: Duration = Duration::from_secs(5);
/// How long a warm new back waits for an instant with no call in flight to the old one. A chat that is
/// never idle so long keeps its back, which asks again after `mcp::SWITCH_AGAIN_AFTER`.
pub(crate) const IDLE_WITHIN: Duration = Duration::from_secs(300);
/// How long a back has to exit after its stdin closes before it is killed.
pub(crate) const EXIT_WITHIN: Duration = Duration::from_secs(5);
/// A back that dies is started again at most this many times in [`RESTARTS_OVER`]; one more ends the
/// front, as a crash ended the chat's phantab before there was a front.
pub(crate) const RESTARTS: usize = 3;
pub(crate) const RESTARTS_OVER: Duration = Duration::from_secs(600);

/// What every id the front itself sends begins with. A client's id cannot begin so: the front refuses
/// one that does, so a back's answer to the front is never the client's and the reverse.
const FRONT_ID: &str = "\u{0}phantab-front-";

/// The `_meta` keys of protocol 2026-07-28, which has no `initialize`: a request's own protocol, client
/// app and client capabilities; the server's name and version in a `server/discover` answer; and the
/// listen request a notification belongs to.
const PROTOCOL_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_KEY: &str = "io.modelcontextprotocol/clientInfo";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_KEY: &str = "io.modelcontextprotocol/serverInfo";
const SUBSCRIPTION_KEY: &str = "io.modelcontextprotocol/subscriptionId";

/// The answer to each call that was in flight to a back that died.
pub(crate) const UNKNOWN_OUTCOME: &str =
    "phantab restarted; the outcome of this call is unknown — check the page before repeating it";

/// The answer to each call in flight when the front stops (the client's EOF or a stop signal).
pub(crate) const STOPPED: &str =
    "phantab stopped; the outcome of this call is unknown — check the page before repeating it";

/// The answer to each call the client sent while no back could take it, when the front gives up.
pub(crate) const NOT_RUN: &str = "phantab stopped after restarting too often; this call did not run";

/// JSON-RPC's own error codes.
const METHOD_NOT_FOUND: i64 = -32_601;
const INVALID_REQUEST: i64 = -32_600;
const INTERNAL_ERROR: i64 = -32_603;
const PARSE_ERROR: i64 = -32_700;

/// The part of a line the front reads. serde skips every other field without building it, so a
/// screenshot's megabytes are scanned once and never copied.
#[derive(Deserialize, Default)]
struct Head {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    jsonrpc: Option<Value>,
    /// Whether the line has a `result` or an `error` key, whatever it holds.
    #[serde(default, deserialize_with = "present")]
    result: bool,
    #[serde(default, deserialize_with = "present")]
    error: bool,
}

/// True for a key that is there, null included, without building its value.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(d).map(|_| true)
}

/// The `id` and `method` of a line that is one JSON object, else `None`. An array would read as a
/// `Head` too (serde takes a struct from a sequence), so it is not one.
fn head(line: &[u8]) -> Option<Head> {
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(line).ok()
}

/// A line without the byte-order mark some clients start it with, which rmcp drops before it reads
/// a line: the front reads it the same way, so no line means one thing to the front and another to
/// the back.
fn without_bom(mut line: Vec<u8>) -> Vec<u8> {
    if line.starts_with(b"\xEF\xBB\xBF") {
        line.drain(..3);
    }
    line
}

/// What the front does after an event: in order, each as it is given.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Act {
    /// A line to the client.
    Client(Vec<u8>),
    /// A line to back `n`.
    Back(u64, Vec<u8>),
    /// Start back `n` from the installed binary. One that fails to start is reported with
    /// [`Front::back_gone`] and `started` false.
    Spawn(u64),
    /// Close back `n`'s stdin, and kill it if it has not exited within [`EXIT_WITHIN`].
    Retire(u64),
    /// Exit the front with this code.
    Exit(i32),
}

/// What a call the front sent is for.
#[derive(Debug, Clone, Copy)]
enum Call {
    /// A new back's opening, for a switch.
    Init,
    /// `tools/list` of back `n`, for a switch.
    Tools(u64),
    Carry,
    Adopt,
    /// The opening replayed to a back started after the last one died.
    Restart(u64),
    /// The first request of such a back, for a client with no handshake.
    RestartTools(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The new back's opening is out.
    Init,
    /// Both backs' `tools/list` are out.
    Tools,
    /// Warm, waiting for an instant with nothing in flight to the old back.
    Ready,
    /// `phantab/carry` is out to the old back; the client's lines are held.
    Carry,
    /// `phantab/adopt` is out to the new back; the client's lines are held.
    Adopt,
}

#[derive(Debug)]
struct Switch {
    to: String,
    back: u64,
    stage: Stage,
    by: Option<Instant>,
    old_tools: Option<Value>,
    new_tools: Option<Value>,
}

/// How the client opened its chat, which is how the front opens each new back.
#[derive(Debug)]
enum Opened {
    /// With `initialize`, and these params.
    Initialize(Value),
    /// With no handshake (protocol 2026-07-28 and later): each request says who asks in its `_meta`, and
    /// so does each call the front makes. A `server/discover` opens a new back.
    Inline(Value),
}

/// What the client was told at its opening, which a new back must say alike.
#[derive(Debug)]
struct Served {
    protocol: Value,
    name: Value,
}

/// The `_meta` of a request that opens a chat with no handshake, only the part that is the same in each
/// of the client's requests; `None` for a request of an older protocol.
fn inline_meta(request: &ClientRequest) -> Option<Value> {
    let meta = request.get_meta();
    if !meta.missing_required_keys(&ProtocolVersion::V_2026_07_28).is_empty() {
        return None;
    }
    let kept = [PROTOCOL_KEY, CLIENT_KEY, CAPABILITIES_KEY]
        .into_iter()
        .filter_map(|k| Some((k.to_owned(), meta.get(k)?.clone())));
    Some(Value::Object(kept.collect()))
}

/// The server's `{name, version}` in the answer to an `initialize` or a `server/discover`.
fn server_info(result: &Value) -> &Value {
    match &result["serverInfo"] {
        Value::Null => &result["_meta"][SERVER_KEY],
        info => info,
    }
}

/// The routing between one client and its backs. No I/O: each event returns what to do.
#[derive(Debug)]
pub(crate) struct Front {
    /// The back the client's lines go to.
    current: u64,
    /// Backs started and not yet gone.
    live: Vec<u64>,
    next_back: u64,
    next_id: u64,
    opened: Option<Opened>,
    /// The id of the client's `initialize`, or of its `server/discover`.
    opening_id: Option<String>,
    served: Option<Served>,
    /// The client is past its opening: `notifications/initialized` came, or, with no handshake, a call.
    initialized: bool,
    /// The client's open `subscriptions/listen` requests that asked to hear of changed tools.
    listening: Vec<Value>,
    /// Each client call in flight: its id (as JSON) to the back it went to, and the id itself.
    routes: HashMap<String, (u64, Value)>,
    /// Each call a back made to the client, by its id (as JSON), to that back.
    asks: HashMap<String, u64>,
    /// Each call the front made, by its id.
    calls: HashMap<String, Call>,
    switch: Option<Switch>,
    /// A back started after the last one died whose `initialize` answer is not checked yet, and by
    /// when it must come: the client's lines wait for it, so none reaches a back that may not serve.
    restarting: Option<(u64, Instant)>,
    /// The client's lines held while the chat moves to a new back, or a restarted one is checked.
    held: VecDeque<Vec<u8>>,
    restarts: VecDeque<Instant>,
    /// From the client's EOF or a stop signal on: no back is started again, and the front exits once
    /// every back has gone.
    closing: bool,
}

impl Front {
    /// A front whose first back, number 0, is to be started.
    pub(crate) fn new() -> (Self, Vec<Act>) {
        let front = Self {
            current: 0,
            live: vec![0],
            next_back: 1,
            next_id: 0,
            opened: None,
            opening_id: None,
            served: None,
            initialized: false,
            listening: Vec::new(),
            routes: HashMap::new(),
            asks: HashMap::new(),
            calls: HashMap::new(),
            switch: None,
            restarting: None,
            held: VecDeque::new(),
            restarts: VecDeque::new(),
            closing: false,
        };
        (front, vec![Act::Spawn(0)])
    }

    /// When [`Front::tick`] is next due.
    pub(crate) fn due(&self) -> Option<Instant> {
        let restart = self.restarting.map(|r| r.1);
        match (self.switch.as_ref().and_then(|s| s.by), restart) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn holding(&self) -> bool {
        self.restarting.is_some()
            || self.switch.as_ref().is_some_and(|s| matches!(s.stage, Stage::Carry | Stage::Adopt))
    }

    fn call(&mut self, back: u64, method: &str, params: Option<Value>, why: Call, out: &mut Vec<Act>) {
        let id = format!("{FRONT_ID}{}", self.next_id);
        self.next_id += 1;
        let mut msg = json!({ "jsonrpc": "2.0", "id": id, "method": method });
        if let Some(p) = params {
            msg["params"] = p;
        }
        if let Some(Opened::Inline(meta)) = &self.opened {
            msg["params"]["_meta"] = meta.clone();
        }
        self.calls.insert(id, why);
        out.push(Act::Back(back, msg.to_string().into_bytes()));
    }

    /// Opens back `back` as the client opened its chat.
    fn open(&mut self, back: u64, why: Call, out: &mut Vec<Act>) {
        let (method, params) = match &self.opened {
            Some(Opened::Initialize(params)) => ("initialize", Some(params.clone())),
            _ => ("server/discover", None),
        };
        self.call(back, method, params, why, out);
    }

    /// Ends the opening of back `back`, where the client's protocol has a line for that. Without one, any
    /// notification before the first call would end the back.
    fn end_opening(&self, back: u64, out: &mut Vec<Act>) {
        if matches!(self.opened, Some(Opened::Initialize(_))) {
            Self::notify(back, "notifications/initialized", None, out);
        }
    }

    /// Whether a new back's answer to its opening says what the client was told: `Err` names what differs,
    /// as a switch's reason.
    fn alike(&self, result: &Value) -> Result<(), &'static str> {
        let served = self.served.as_ref();
        let protocol = match &self.opened {
            Some(Opened::Inline(meta)) => {
                result["supportedVersions"].as_array().is_some_and(|v| v.contains(&meta[PROTOCOL_KEY]))
            }
            _ => served.is_none_or(|s| result["protocolVersion"] == s.protocol),
        };
        if !protocol {
            return Err("init");
        }
        if served.is_some_and(|s| server_info(result)["name"] != s.name) {
            return Err("name");
        }
        Ok(())
    }

    /// Tells the client that the tools it may call can have changed. With no handshake it hears so only
    /// on the streams it opened for it, each notification naming its stream.
    fn list_changed(&self, out: &mut Vec<Act>) {
        let mut msg = json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" });
        if !matches!(self.opened, Some(Opened::Inline(_))) {
            out.push(Act::Client(msg.to_string().into_bytes()));
            return;
        }
        for id in &self.listening {
            msg["params"] = json!({ "_meta": { SUBSCRIPTION_KEY: id } });
            out.push(Act::Client(msg.to_string().into_bytes()));
        }
    }

    /// The client's `subscriptions/listen`. The front answers it, never a back: the stream stays open
    /// across switches, and in a back it would be a call in flight that keeps every switch waiting.
    fn listen(&mut self, id: Value, tools: bool, out: &mut Vec<Act>) {
        let accepted = if tools { json!({ "toolsListChanged": true }) } else { json!({}) };
        let msg = json!({
            "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
            "params": { "notifications": accepted, "_meta": { SUBSCRIPTION_KEY: id } },
        });
        out.push(Act::Client(msg.to_string().into_bytes()));
        if tools && !self.listening.contains(&id) {
            self.listening.push(id);
        }
    }

    /// Notes how the client opens its chat, from its call or notification `method`.
    fn note_opening(
        &mut self,
        method: &str,
        id: Option<&Value>,
        request: Option<&ClientRequest>,
        line: &[u8],
    ) {
        match method {
            "initialize" => {
                self.opened = serde_json::from_slice::<Value>(line)
                    .ok()
                    .and_then(|v| v.get("params").cloned())
                    .map(Opened::Initialize);
                self.opening_id = id.map(Value::to_string);
                // What a `server/discover` before it was told is another protocol's.
                self.served = None;
            }
            "notifications/initialized" => self.initialized = true,
            _ if matches!(self.opened, Some(Opened::Initialize(_))) => {}
            _ => {
                let Some(meta) = request.and_then(inline_meta) else { return };
                self.opened = Some(Opened::Inline(meta));
                if method == "server/discover" {
                    self.opening_id = id.map(Value::to_string);
                } else {
                    self.initialized = true;
                }
            }
        }
    }

    fn notify(back: u64, method: &str, params: Option<Value>, out: &mut Vec<Act>) {
        let mut msg = json!({ "jsonrpc": "2.0", "method": method });
        if let Some(p) = params {
            msg["params"] = p;
        }
        out.push(Act::Back(back, msg.to_string().into_bytes()));
    }

    fn refuse(id: &Value, code: i64, message: &str, out: &mut Vec<Act>) {
        let msg = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } });
        out.push(Act::Client(msg.to_string().into_bytes()));
    }

    /// A line from the client.
    pub(crate) fn client_line(&mut self, line: Vec<u8>, now: Instant) -> Vec<Act> {
        let mut out = Vec::new();
        self.route_client(line, now, &mut out);
        out
    }

    fn route_client(&mut self, line: Vec<u8>, now: Instant, out: &mut Vec<Act>) {
        if self.holding() {
            self.held.push_back(line);
            return;
        }
        let to = self.current;
        let line = without_bom(line);
        let Some(h) = head(&line) else {
            // Nothing the front cannot read reaches a back, so no line gets past the checks below by
            // reading differently there (SR-100).
            Self::refuse(&Value::Null, PARSE_ERROR, "Parse error", out);
            return;
        };
        if h.jsonrpc.as_ref().and_then(Value::as_str) != Some("2.0")
            || (h.method.is_some() && (h.result || h.error))
        {
            // rmcp answers a line it cannot take as a message with no id, which the front would never
            // match to a call: only lines both take alike pass.
            Self::refuse(&h.id.unwrap_or(Value::Null), INVALID_REQUEST, "Invalid request", out);
            return;
        }
        match (h.method.as_deref(), h.id) {
            (Some(m), id) if m.starts_with("phantab/") || m.starts_with("notifications/phantab/") => {
                // The front's own methods come from the front only (SR-100).
                if let Some(id) = id {
                    Self::refuse(&id, METHOD_NOT_FOUND, "Method not found", out);
                }
            }
            (Some(_), Some(id)) if id.as_str().is_some_and(|s| s.starts_with(FRONT_ID)) => {
                Self::refuse(&id, INVALID_REQUEST, "This request id is reserved.", out);
            }
            (Some(_), Some(id)) if !id.is_string() && !id.is_i64() => {
                // rmcp reads an id such as 1.0 as the integer 1 and answers so, which the front would
                // not match to the call: only the ids both read alike pass.
                Self::refuse(&id, INVALID_REQUEST, "A request id must be a string or an integer.", out);
            }
            (Some(m), id) => {
                let request = match &id {
                    None => None,
                    Some(id) => match serde_json::from_slice::<ClientJsonRpcMessage>(&line) {
                        Ok(ClientJsonRpcMessage::Request(r)) => Some(r.request),
                        Ok(_) => None,
                        Err(_) => {
                            // A call rmcp cannot read (a lone surrogate, params of another shape) it
                            // drops or answers with no id, so its route would never clear and no switch
                            // would find an idle instant. The front reads each call as rmcp does, and
                            // refuses what rmcp would not take.
                            Self::refuse(id, INVALID_REQUEST, "Invalid request", out);
                            return;
                        }
                    },
                };
                self.note_opening(m, id.as_ref(), request.as_ref(), &line);
                if let (
                    Some(id),
                    Some(ClientRequest::SubscriptionsListenRequest(r)),
                    Some(Opened::Inline(_)),
                ) = (&id, &request, &self.opened)
                {
                    let tools = r.params.notifications.tools_list_changed == Some(true);
                    self.listen(id.clone(), tools, out);
                    return;
                }
                let cancel = m == "notifications/cancelled";
                let back = if cancel {
                    let named = serde_json::from_slice::<Value>(&line)
                        .map(|v| v["params"]["requestId"].clone())
                        .unwrap_or_default();
                    if named.as_str().is_some_and(|s| s.starts_with(FRONT_ID)) {
                        // The front's own calls are not the client's to cancel (SR-100).
                        return;
                    }
                    if self.listening.contains(&named) {
                        self.listening.retain(|l| *l != named);
                        return;
                    }
                    // A cancelled call gets no answer, so it is no longer in flight: a switch waiting
                    // for an idle instant must not wait on it.
                    self.routes.remove(&named.to_string()).map_or(to, |r| r.0)
                } else {
                    to
                };
                if let Some(id) = id {
                    self.routes.insert(id.to_string(), (back, id));
                }
                out.push(Act::Back(back, line));
                if cancel {
                    self.flip_when_idle(now, out);
                }
            }
            (None, Some(id)) => {
                // The client's answer to a back's call goes to that back; the front calls the client
                // never, so an answer that names one of its ids goes nowhere (SR-100).
                if id.as_str().is_some_and(|s| s.starts_with(FRONT_ID)) {
                    return;
                }
                let back = self.asks.remove(&id.to_string()).unwrap_or(to);
                out.push(Act::Back(back, line));
            }
            (None, None) => out.push(Act::Back(to, line)),
        }
    }

    /// A line from back `back`.
    pub(crate) fn back_line(&mut self, back: u64, line: Vec<u8>, now: Instant) -> Vec<Act> {
        let mut out = Vec::new();
        let current = back == self.current;
        let Some(h) = head(&line) else {
            if current {
                out.push(Act::Client(line));
            }
            return out;
        };
        match (h.method.as_deref(), h.id) {
            (None, Some(Value::String(id))) if id.starts_with(FRONT_ID) => {
                if let Some(why) = self.calls.remove(&id) {
                    let answer = serde_json::from_slice::<Value>(&line).unwrap_or_default();
                    self.answered(back, why, &answer, now, &mut out);
                }
            }
            (Some(m), _) if m.starts_with("notifications/phantab/") || m.starts_with("phantab/") => {
                // Never the client's (SR-100).
                if m == "notifications/phantab/switch" && current {
                    let to = serde_json::from_slice::<Value>(&line)
                        .ok()
                        .and_then(|v| v["params"]["to"].as_str().map(str::to_owned));
                    if let Some(to) = to {
                        self.begin(&to, now, &mut out);
                    }
                }
            }
            (Some(_), Some(id)) => {
                // A back's own call to the client: the current back's only.
                if current {
                    self.asks.insert(id.to_string(), back);
                    out.push(Act::Client(line));
                }
            }
            (_, None) => {
                if current {
                    out.push(Act::Client(line));
                }
            }
            (None, Some(id)) => {
                let key = id.to_string();
                if self.routes.get(&key).is_some_and(|r| r.0 == back) {
                    self.routes.remove(&key);
                    if self.opening_id.as_deref() == Some(key.as_str()) && self.served.is_none() {
                        let v = serde_json::from_slice::<Value>(&line).unwrap_or_default();
                        let r = &v["result"];
                        if r.is_object() {
                            self.served = Some(Served {
                                protocol: r["protocolVersion"].clone(),
                                name: server_info(r)["name"].clone(),
                            });
                        }
                    }
                    out.push(Act::Client(line));
                    self.flip_when_idle(now, &mut out);
                }
            }
        }
        out
    }

    /// The back asked to switch to `to`, the installed build.
    fn begin(&mut self, to: &str, now: Instant, out: &mut Vec<Act>) {
        if self.switch.is_some()
            || self.restarting.is_some()
            || self.closing
            || !self.initialized
            || match self.opened {
                None => true,
                Some(Opened::Initialize(_)) => self.served.is_none(),
                // A client with no handshake need not ask what serves it.
                Some(Opened::Inline(_)) => false,
            }
        {
            return;
        }
        let back = self.next_back;
        self.next_back += 1;
        self.live.push(back);
        out.push(Act::Spawn(back));
        self.open(back, Call::Init, out);
        self.switch = Some(Switch {
            to: to.to_owned(),
            back,
            stage: Stage::Init,
            by: Some(now + WARM_UP_WITHIN),
            old_tools: None,
            new_tools: None,
        });
    }

    fn answered(&mut self, back: u64, why: Call, answer: &Value, now: Instant, out: &mut Vec<Act>) {
        let ok = answer.get("error").is_none_or(Value::is_null) && answer.get("result").is_some();
        let result = &answer["result"];
        if let Call::Restart(n) | Call::RestartTools(n) = why {
            // Only the answer of the back being checked, in time: one that was ended for coming late
            // gets nothing more.
            if n != self.current || !self.restarting.is_some_and(|(m, by)| m == n && now < by) {
                return;
            }
            // The restart runs whatever build is installed now: it must say what the client was told,
            // and the client lists the tools again, as after a switch.
            let opening = matches!(why, Call::Restart(_));
            if !ok || (opening && self.alike(result).is_err()) {
                // It will not serve this client: end it, which starts the next (or ends the front). The
                // client's lines wait on for that one.
                self.restarting = Some((n, now + RESTARTS_OVER));
                out.push(Act::Retire(n));
                return;
            }
            // With no handshake a discover opens nothing: until a first request, the back sends no
            // heartbeat and a notification ends it. So it gets one before the client's lines, as at a
            // switch.
            if opening && self.initialized && matches!(self.opened, Some(Opened::Inline(_))) {
                self.call(n, "tools/list", Some(json!({})), Call::RestartTools(n), out);
                return;
            }
            self.restarting = None;
            if self.initialized {
                self.list_changed(out);
            }
            self.release(now, out);
            return;
        }
        let alike = if ok { self.alike(result) } else { Err("init") };
        let Some(s) = self.switch.as_mut() else { return };
        match (why, s.stage) {
            (Call::Init, Stage::Init) if back == s.back => {
                let version = server_info(result)["version"].as_str() == Some(s.to.as_str());
                if let Err(reason) = alike.and(if version { Ok(()) } else { Err("version") }) {
                    self.abort(reason, out);
                    return;
                }
                s.stage = Stage::Tools;
                let (new, old) = (s.back, self.current);
                self.end_opening(new, out);
                self.call(new, "tools/list", Some(json!({})), Call::Tools(new), out);
                self.call(old, "tools/list", Some(json!({})), Call::Tools(old), out);
            }
            (Call::Tools(n), Stage::Tools) => {
                if !ok {
                    self.abort("init", out);
                    return;
                }
                let tools = result.get("tools").cloned().unwrap_or(Value::Null);
                if n == s.back {
                    s.new_tools = Some(tools);
                } else {
                    s.old_tools = Some(tools);
                }
                let (Some(old), Some(new)) = (&s.old_tools, &s.new_tools) else { return };
                let names = |v: &Value| -> Vec<String> {
                    v.as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|t| t["name"].as_str().map(str::to_owned))
                        .collect()
                };
                let new_names = names(new);
                if names(old).iter().any(|n| !new_names.contains(n)) {
                    self.abort("tool-missing", out);
                    return;
                }
                s.stage = Stage::Ready;
                s.by = Some(now + IDLE_WITHIN);
                self.flip_when_idle(now, out);
            }
            (Call::Carry, Stage::Carry) => {
                if !ok {
                    self.abort("carry", out);
                    return;
                }
                s.stage = Stage::Adopt;
                s.by = Some(now + CARRY_WITHIN);
                let new = s.back;
                self.call(new, "phantab/adopt", Some(result.clone()), Call::Adopt, out);
            }
            (Call::Adopt, Stage::Adopt) => {
                if ok {
                    self.flip(now, out);
                } else {
                    self.abort("carry", out);
                }
            }
            _ => {}
        }
    }

    /// Once warm and with nothing in flight to the old back: hold the client's lines and carry the old
    /// back's page ids to the new one.
    fn flip_when_idle(&mut self, now: Instant, out: &mut Vec<Act>) {
        let current = self.current;
        let busy = self.routes.values().any(|r| r.0 == current);
        let Some(s) = self.switch.as_mut() else { return };
        if s.stage != Stage::Ready || busy {
            return;
        }
        s.stage = Stage::Carry;
        s.by = Some(now + CARRY_WITHIN);
        self.call(current, "phantab/carry", None, Call::Carry, out);
    }

    /// The chat moves to the new back; the old one ends.
    fn flip(&mut self, now: Instant, out: &mut Vec<Act>) {
        let Some(s) = self.switch.take() else { return };
        let old = self.current;
        self.current = s.back;
        out.push(Act::Retire(old));
        self.asks.retain(|_, b| *b != old);
        self.drop_switch_calls();
        if s.old_tools != s.new_tools {
            self.list_changed(out);
        }
        self.release(now, out);
    }

    /// The switch is given up: the old back keeps serving and hears why, and the new one ends.
    fn abort(&mut self, reason: &str, out: &mut Vec<Act>) {
        let Some(s) = self.switch.take() else { return };
        let current = self.current;
        Self::notify(
            current,
            "notifications/phantab/switch_failed",
            Some(json!({ "to": s.to, "reason": reason })),
            out,
        );
        out.push(Act::Retire(s.back));
        self.drop_switch_calls();
        self.release(Instant::now(), out);
    }

    /// A switch has ended: an answer to one of its calls that comes late is no later switch's.
    fn drop_switch_calls(&mut self) {
        self.calls.retain(|_, c| matches!(c, Call::Restart(_) | Call::RestartTools(_)));
    }

    fn release(&mut self, now: Instant, out: &mut Vec<Act>) {
        while !self.holding()
            && let Some(line) = self.held.pop_front()
        {
            self.route_client(line, now, out);
        }
    }

    /// A deadline may have passed.
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<Act> {
        let mut out = Vec::new();
        if let Some((n, by)) = self.restarting
            && now >= by
        {
            // A restarted back that does not answer in time is ended, as one that answers wrongly; its
            // end starts the next. Once: the client's lines wait on for that one.
            self.restarting = Some((n, now + RESTARTS_OVER));
            self.calls.retain(|_, c| !matches!(c, Call::Restart(m) | Call::RestartTools(m) if *m == n));
            out.push(Act::Retire(n));
        }
        if let Some(s) = &self.switch
            && s.by.is_some_and(|by| now >= by)
        {
            let reason = if matches!(s.stage, Stage::Carry | Stage::Adopt) { "carry" } else { "timeout" };
            self.abort(reason, &mut out);
        }
        out
    }

    /// Back `back` has gone: its stdout closed, or it never started (`started` false).
    pub(crate) fn back_gone(&mut self, back: u64, started: bool, now: Instant) -> Vec<Act> {
        let mut out = Vec::new();
        self.live.retain(|b| *b != back);
        self.calls.retain(
            |_, c| !matches!(c, Call::Tools(n) | Call::Restart(n) | Call::RestartTools(n) if *n == back),
        );
        if let Some(s) = &self.switch
            && s.back == back
        {
            let reason = match s.stage {
                Stage::Init if !started => "spawn",
                Stage::Carry | Stage::Adopt => "carry",
                _ => "init",
            };
            self.abort(reason, &mut out);
        } else if back == self.current {
            self.lost_current(now, &mut out);
        }
        // Once: a front that gave up has already said so with its own code.
        if self.closing && self.live.is_empty() && !out.iter().any(|a| matches!(a, Act::Exit(_))) {
            out.push(Act::Exit(0));
        }
        out
    }

    /// The back serving the client died: every call in flight to it is answered as unknown, and a new
    /// back starts in its place, at most [`RESTARTS`] times in [`RESTARTS_OVER`].
    fn lost_current(&mut self, now: Instant, out: &mut Vec<Act>) {
        let gone = self.current;
        let mut lost: Vec<Value> =
            self.routes.values().filter(|r| r.0 == gone).map(|r| r.1.clone()).collect();
        lost.sort_by_key(Value::to_string);
        self.routes.retain(|_, r| r.0 != gone);
        self.asks.retain(|_, b| *b != gone);
        let why = if self.closing { STOPPED } else { UNKNOWN_OUTCOME };
        for id in lost {
            Self::refuse(&id, INTERNAL_ERROR, why, out);
        }
        // A switch under way was to start beside this back; the next back is the installed build anyway.
        if let Some(s) = self.switch.take() {
            out.push(Act::Retire(s.back));
            self.drop_switch_calls();
        }
        self.restarting = None;
        if self.closing {
            self.held.clear();
            return;
        }
        while self.restarts.front().is_some_and(|t| now.duration_since(*t) >= RESTARTS_OVER) {
            self.restarts.pop_front();
        }
        if self.restarts.len() >= RESTARTS {
            self.closing = true;
            for b in &self.live {
                out.push(Act::Retire(*b));
            }
            // What the client sent since the last back died never reached one: it did not run.
            for held in std::mem::take(&mut self.held) {
                if let Some(Head { id: Some(id), method: Some(_), .. }) = head(&without_bom(held)) {
                    Self::refuse(&id, INTERNAL_ERROR, NOT_RUN, out);
                }
            }
            out.push(Act::Exit(1));
            return;
        }
        self.restarts.push_back(now);
        let back = self.next_back;
        self.next_back += 1;
        self.live.push(back);
        self.current = back;
        out.push(Act::Spawn(back));
        if self.opened.is_some() {
            self.restarting = Some((back, now + WARM_UP_WITHIN));
            self.open(back, Call::Restart(back), out);
            if self.initialized {
                self.end_opening(back, out);
            }
        }
        self.release(now, out);
    }

    /// The client's stdin ended, or a stop signal came: every back's stdin closes, and the front exits
    /// once they have gone. No back is started again from here on.
    pub(crate) fn close(&mut self, now: Instant) -> Vec<Act> {
        let mut out = Vec::new();
        if self.closing {
            return out;
        }
        if let Some(s) = self.switch.take() {
            out.push(Act::Retire(s.back));
        }
        self.release(now, &mut out);
        self.closing = true;
        for b in &self.live {
            out.push(Act::Retire(*b));
        }
        if self.live.is_empty() {
            out.push(Act::Exit(0));
        }
        out
    }
}

/// A started back's pipes, as the driver holds them.
struct Proc {
    stdin: Option<mpsc::UnboundedSender<Vec<u8>>>,
    retire: Option<oneshot::Sender<()>>,
}

enum Event {
    Client(Vec<u8>),
    ClientEnd,
    Back(u64, Vec<u8>),
    BackEnd(u64),
}

/// Runs the front for the client on this process's stdio, each back started as
/// `<binary> mcp --back <args>` with `client` as its client id. Returns the exit code.
pub async fn run(binary: PathBuf, args: Vec<String>, client: String) -> i32 {
    let (tx, mut rx) = mpsc::channel::<Event>(64);
    let reader = tx.clone();
    tokio::spawn(async move {
        let mut stdin = BufReader::new(tokio::io::stdin());
        loop {
            let mut line = Vec::new();
            match stdin.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    trim_newline(&mut line);
                    if !line.is_empty() && reader.send(Event::Client(line)).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = reader.send(Event::ClientEnd).await;
    });
    let mut stdout = tokio::io::stdout();
    let mut backs: HashMap<u64, Proc> = HashMap::new();
    let (mut front, first) = Front::new();
    let mut acts = VecDeque::from(first);
    let stop = crate::mcp::stop_signal();
    tokio::pin!(stop);
    let mut stopped = false;
    // A back that will not go is not waited for past its kill.
    let mut give_up: Option<tokio::time::Instant> = None;
    loop {
        while let Some(act) = acts.pop_front() {
            match act {
                Act::Client(mut line) => {
                    line.push(b'\n');
                    if stdout.write_all(&line).await.is_err() || stdout.flush().await.is_err() {
                        acts.extend(front.close(Instant::now()));
                    }
                }
                Act::Back(n, line) => {
                    if let Some(tx) = backs.get(&n).and_then(|p| p.stdin.as_ref()) {
                        let _ = tx.send(line);
                    }
                }
                Act::Spawn(n) => match spawn(&binary, &args, &client, n, tx.clone()) {
                    Ok(p) => {
                        backs.insert(n, p);
                    }
                    Err(e) => {
                        eprintln!("phantab: {e}");
                        acts.extend(front.back_gone(n, false, Instant::now()));
                    }
                },
                Act::Retire(n) => {
                    if let Some(p) = backs.get_mut(&n) {
                        p.stdin = None;
                        if let Some(r) = p.retire.take() {
                            let _ = r.send(());
                        }
                    }
                }
                Act::Exit(code) => return code,
            }
        }
        if front.closing && give_up.is_none() {
            give_up = Some(tokio::time::Instant::now() + EXIT_WITHIN + Duration::from_secs(1));
        }
        let due = front.due().map(tokio::time::Instant::from_std);
        tokio::select! {
            ev = rx.recv() => {
                let now = Instant::now();
                match ev {
                    Some(Event::Client(line)) => acts.extend(front.client_line(line, now)),
                    Some(Event::ClientEnd) | None => acts.extend(front.close(now)),
                    Some(Event::Back(n, line)) => acts.extend(front.back_line(n, line, now)),
                    Some(Event::BackEnd(n)) => {
                        backs.remove(&n);
                        acts.extend(front.back_gone(n, true, now));
                    }
                }
            }
            () = async { tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)).await }, if due.is_some() => {
                acts.extend(front.tick(Instant::now()));
            }
            () = &mut stop, if !stopped => {
                stopped = true;
                acts.extend(front.close(Instant::now()));
            }
            () = async { tokio::time::sleep_until(give_up.unwrap_or_else(tokio::time::Instant::now)).await }, if give_up.is_some() => {
                return 0;
            }
        }
    }
}

fn trim_newline(line: &mut Vec<u8>) {
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
}

/// Starts back `n` from `binary`, the installed one the front resolved at its start, never from a path
/// a message named (SR-100). Its stdio are pipes the front owns, so no back ever holds the client's.
fn spawn(
    binary: &PathBuf,
    args: &[String],
    client: &str,
    n: u64,
    events: mpsc::Sender<Event>,
) -> std::io::Result<Proc> {
    let mut cmd = tokio::process::Command::new(binary);
    cmd.arg("mcp")
        .arg("--back")
        .args(args)
        .env(paths::CLIENT_ENV, client)
        .env(paths::FRONT_ENV, paths::FRONT_PROTOCOL.to_string())
        .env(paths::FRONT_VERSION_ENV, paths::build_version())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        // No console window for a back started by a front that has none.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let (Some(mut stdin), Some(stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return Err(std::io::Error::other("a back started without its pipes"));
    };
    let (to_back, mut lines) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(mut line) = lines.recv().await {
            line.push(b'\n');
            if stdin.write_all(&line).await.is_err() || stdin.flush().await.is_err() {
                break;
            }
        }
        // Dropping stdin closes it: the back exits as it does at its client's EOF.
    });
    tokio::spawn(async move {
        let mut out = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match out.read_until(b'\n', &mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    trim_newline(&mut line);
                    if !line.is_empty() && events.send(Event::Back(n, line)).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = events.send(Event::BackEnd(n)).await;
    });
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stderr, &mut tokio::io::stderr()).await;
    });
    let (retire, retired) = oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::select! {
            _ = child.wait() => {}
            _ = retired => {
                if tokio::time::timeout(EXIT_WITHIN, child.wait()).await.is_err() {
                    let _ = child.kill().await;
                }
            }
        }
    });
    Ok(Proc { stdin: Some(to_back), retire: Some(retire) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(v: &Value) -> Vec<u8> {
        v.to_string().into_bytes()
    }

    fn parsed(acts: &[Act]) -> Vec<(String, Value)> {
        acts.iter()
            .map(|a| match a {
                Act::Client(l) => ("client".to_owned(), serde_json::from_slice(l).unwrap()),
                Act::Back(n, l) => (format!("back{n}"), serde_json::from_slice(l).unwrap_or(Value::Null)),
                Act::Spawn(n) => (format!("spawn{n}"), Value::Null),
                Act::Retire(n) => (format!("retire{n}"), Value::Null),
                Act::Exit(c) => (format!("exit{c}"), Value::Null),
            })
            .collect()
    }

    fn init_msg() -> Value {
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "c", "version": "1" } } })
    }

    fn served(version: &str) -> Value {
        json!({ "protocolVersion": "2025-06-18", "capabilities": { "tools": { "listChanged": true } },
            "serverInfo": { "name": "phantab", "version": version } })
    }

    fn tools(names: &[&str]) -> Value {
        json!({ "tools": names.iter().map(|n| json!({ "name": n })).collect::<Vec<_>>() })
    }

    /// The front's id in the last `Back(n, ..)` act calling `method`.
    fn front_id(acts: &[Act], back: u64, method: &str) -> Value {
        parsed(acts)
            .into_iter()
            .rev()
            .find(|(to, v)| *to == format!("back{back}") && v["method"] == method)
            .map_or_else(|| panic!("no {method} to back{back} in {acts:?}"), |(_, v)| v["id"].clone())
    }

    fn answer(id: &Value, result: &Value) -> Vec<u8> {
        line(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }

    /// A front with back 0 serving an initialized client.
    fn started(now: Instant) -> Front {
        let (mut f, acts) = Front::new();
        assert_eq!(acts, vec![Act::Spawn(0)]);
        let acts = f.client_line(line(&init_msg()), now);
        assert_eq!(acts, vec![Act::Back(0, line(&init_msg()))]);
        let reply = answer(&json!(1), &served("1.0.0"));
        assert_eq!(f.back_line(0, reply.clone(), now), vec![Act::Client(reply)]);
        let note = line(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        assert_eq!(f.client_line(note.clone(), now), vec![Act::Back(0, note)]);
        f
    }

    /// Back 0 asks for 2.0.0; back 1 warms up with `new_tools`. Returns the acts after the last tools
    /// answer.
    fn warmed(f: &mut Front, now: Instant, new_tools: &Value) -> Vec<Act> {
        let ask = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        );
        let acts = f.back_line(0, ask, now);
        assert_eq!(acts[0], Act::Spawn(1));
        let init = front_id(&acts, 1, "initialize");
        assert!(init.as_str().unwrap().starts_with(FRONT_ID));
        let acts = f.back_line(1, answer(&init, &served("2.0.0")), now);
        let p = parsed(&acts);
        assert_eq!(p[0].1["method"], "notifications/initialized");
        let new_list = front_id(&acts, 1, "tools/list");
        let old_list = front_id(&acts, 0, "tools/list");
        assert_eq!(f.back_line(0, answer(&old_list, &tools(&["a", "b"])), now), Vec::<Act>::new());
        f.back_line(1, answer(&new_list, new_tools), now)
    }

    #[test]
    fn a_switch_carries_the_page_ids_and_moves_the_chat_at_an_idle_instant() {
        let now = Instant::now();
        let mut f = started(now);
        let acts = warmed(&mut f, now, &tools(&["a", "b", "c"]));
        let carry = front_id(&acts, 0, "phantab/carry");
        // While the carry is out, the client's lines wait.
        let call =
            line(&json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": "a" } }));
        assert_eq!(f.client_line(call.clone(), now), Vec::<Act>::new());
        let ids = json!({ "whole": { "ab": "abcdef" }, "last": "abcdef" });
        let acts = f.back_line(0, answer(&carry, &ids), now);
        let adopt = front_id(&acts, 1, "phantab/adopt");
        assert_eq!(parsed(&acts)[0].1["params"], ids);
        let acts = f.back_line(1, answer(&adopt, &json!({})), now);
        assert_eq!(
            acts,
            vec![
                Act::Retire(0),
                Act::Client(br#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#.to_vec()),
                Act::Back(1, call),
            ]
        );
        // The old back's late lines no longer reach the client; the new one's do.
        let note = line(&json!({ "jsonrpc": "2.0", "method": "notifications/message" }));
        assert_eq!(f.back_line(0, note.clone(), now), Vec::<Act>::new());
        assert_eq!(f.back_line(1, note.clone(), now), vec![Act::Client(note)]);
        assert_eq!(
            f.back_line(1, answer(&json!(7), &json!({})), now),
            vec![Act::Client(answer(&json!(7), &json!({})))]
        );
    }

    #[test]
    fn the_same_tools_send_no_list_changed() {
        let now = Instant::now();
        let mut f = started(now);
        let acts = warmed(&mut f, now, &tools(&["a", "b"]));
        let carry = front_id(&acts, 0, "phantab/carry");
        let acts = f.back_line(0, answer(&carry, &json!({})), now);
        let adopt = front_id(&acts, 1, "phantab/adopt");
        assert_eq!(f.back_line(1, answer(&adopt, &json!({})), now), vec![Act::Retire(0)]);
    }

    #[test]
    fn the_flip_waits_for_the_call_in_flight_and_holds_what_comes_after() {
        let now = Instant::now();
        let mut f = started(now);
        let wait = line(
            &json!({ "jsonrpc": "2.0", "id": "w", "method": "tools/call", "params": { "name": "browser_wait" } }),
        );
        assert_eq!(f.client_line(wait.clone(), now), vec![Act::Back(0, wait)]);
        // Warm, but the wait is still out: no carry yet, and new calls still go to the old back.
        let acts = warmed(&mut f, now, &tools(&["a", "b"]));
        assert_eq!(acts, Vec::<Act>::new());
        let second = line(&json!({ "jsonrpc": "2.0", "id": "x", "method": "tools/list" }));
        assert_eq!(f.client_line(second.clone(), now), vec![Act::Back(0, second)]);
        let acts = f.back_line(0, answer(&json!("w"), &json!({ "waited": true })), now);
        assert_eq!(acts.len(), 1, "x is still out: {acts:?}");
        let acts = f.back_line(0, answer(&json!("x"), &tools(&["a", "b"])), now);
        let carry = front_id(&acts, 0, "phantab/carry");
        let held1 = line(&json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call" }));
        let held2 = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 8 } }),
        );
        assert_eq!(f.client_line(held1.clone(), now), Vec::<Act>::new());
        assert_eq!(f.client_line(held2.clone(), now), Vec::<Act>::new());
        let acts = f.back_line(0, answer(&carry, &json!({})), now);
        let adopt = front_id(&acts, 1, "phantab/adopt");
        let acts = f.back_line(1, answer(&adopt, &json!({})), now);
        // Released in order, to the new back, the cancel following its call.
        assert_eq!(acts, vec![Act::Retire(0), Act::Back(1, held1), Act::Back(1, held2)]);
    }

    fn aborted(acts: &[Act], reason: &str, new: u64) {
        let p = parsed(acts);
        let told =
            p.iter().find(|(to, v)| to == "back0" && v["method"] == "notifications/phantab/switch_failed");
        assert_eq!(
            told.map(|t| t.1["params"].clone()),
            Some(json!({ "to": "2.0.0", "reason": reason })),
            "{p:?}"
        );
        assert!(acts.contains(&Act::Retire(new)), "{acts:?}");
    }

    #[test]
    fn each_warm_up_fault_keeps_the_old_back() {
        let now = Instant::now();
        let ask = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        );
        let cases: [(&str, Value); 4] = [
            (
                "init",
                json!({ "protocolVersion": "2024-11-05", "serverInfo": { "name": "phantab", "version": "2.0.0" } }),
            ),
            (
                "name",
                json!({ "protocolVersion": "2025-06-18", "serverInfo": { "name": "other", "version": "2.0.0" } }),
            ),
            ("version", served("1.9.0")),
            ("init", Value::Null),
        ];
        for (reason, result) in cases {
            let mut f = started(now);
            let acts = f.back_line(0, ask.clone(), now);
            let init = front_id(&acts, 1, "initialize");
            let reply = if result.is_null() {
                line(&json!({ "jsonrpc": "2.0", "id": init, "error": { "code": -1, "message": "no" } }))
            } else {
                answer(&init, &result)
            };
            aborted(&f.back_line(1, reply, now), reason, 1);
            // The chat stays on back 0.
            let call = line(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }));
            assert_eq!(f.client_line(call.clone(), now), vec![Act::Back(0, call)]);
        }
        // A missing tool.
        let mut f = started(now);
        let acts = warmed(&mut f, now, &tools(&["a"]));
        aborted(&acts, "tool-missing", 1);
        // A back that does not start.
        let mut f = started(now);
        f.back_line(0, ask.clone(), now);
        aborted(&f.back_gone(1, false, now), "spawn", 1);
        // One that does not answer in time.
        let mut f = started(now);
        f.back_line(0, ask.clone(), now);
        assert_eq!(f.tick(now + WARM_UP_WITHIN.saturating_sub(Duration::from_millis(1))), Vec::<Act>::new());
        aborted(&f.tick(now + WARM_UP_WITHIN), "timeout", 1);
        // A carry that does not come back holds the client only until then.
        let mut f = started(now);
        warmed(&mut f, now, &tools(&["a", "b"]));
        let call = line(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }));
        assert_eq!(f.client_line(call.clone(), now), Vec::<Act>::new());
        let acts = f.tick(now + CARRY_WITHIN);
        aborted(&acts, "carry", 1);
        assert_eq!(acts.last(), Some(&Act::Back(0, call)));
    }

    #[test]
    fn a_switch_waits_for_the_client_to_initialize_and_runs_one_at_a_time() {
        let now = Instant::now();
        let ask = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        );
        let (mut f, _) = Front::new();
        assert_eq!(f.back_line(0, ask.clone(), now), Vec::<Act>::new());
        let mut f = started(now);
        assert_eq!(f.back_line(0, ask.clone(), now)[0], Act::Spawn(1));
        assert_eq!(f.back_line(0, ask.clone(), now), Vec::<Act>::new());
        // Only the serving back can ask.
        let mut f = started(now);
        assert_eq!(f.back_line(5, ask, now), Vec::<Act>::new());
    }

    #[test]
    fn the_fronts_own_methods_and_ids_never_cross_from_the_client() {
        let now = Instant::now();
        let mut f = started(now);
        for m in ["phantab/adopt", "phantab/carry", "notifications/phantab/switch_failed"] {
            let acts =
                f.client_line(line(&json!({ "jsonrpc": "2.0", "id": 3, "method": m, "params": {} })), now);
            assert_eq!(
                parsed(&acts),
                vec![(
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": 3, "error": { "code": METHOD_NOT_FOUND, "message": "Method not found" } })
                )]
            );
            assert_eq!(
                f.client_line(line(&json!({ "jsonrpc": "2.0", "method": m })), now),
                Vec::<Act>::new()
            );
        }
        let taken = json!(format!("{FRONT_ID}0"));
        let acts =
            f.client_line(line(&json!({ "jsonrpc": "2.0", "id": taken, "method": "tools/list" })), now);
        assert_eq!(parsed(&acts)[0].1["error"]["code"], INVALID_REQUEST);
        // And a back's never reach the client.
        let switch = line(&json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch_failed" }));
        assert_eq!(f.back_line(0, switch, now), Vec::<Act>::new());
        // A client id that only looks alike is the client's.
        let alike = line(&json!({ "jsonrpc": "2.0", "id": "phantab-front-0", "method": "tools/list" }));
        assert_eq!(f.client_line(alike.clone(), now), vec![Act::Back(0, alike)]);
        // A byte-order mark, which the back would drop, hides nothing from the front.
        let bom = |v: &Value| [b"\xEF\xBB\xBF".as_slice(), &line(v)].concat();
        let acts = f.client_line(bom(&json!({ "jsonrpc": "2.0", "id": 3, "method": "phantab/adopt" })), now);
        assert_eq!(parsed(&acts)[0].1["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(acts.len(), 1);
        let acts = f.client_line(bom(&json!({ "jsonrpc": "2.0", "id": taken, "method": "tools/list" })), now);
        assert_eq!(parsed(&acts)[0].1["error"]["code"], INVALID_REQUEST);
        assert_eq!(acts.len(), 1);
        // A line with one is routed as the same line without it.
        let list = json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/list" });
        assert_eq!(f.client_line(bom(&list), now), vec![Act::Back(0, line(&list))]);
        // Nor do its ids cross in a cancel or an answer.
        let cancel = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": taken } });
        assert_eq!(f.client_line(line(&cancel), now), Vec::<Act>::new());
        assert_eq!(f.client_line(answer(&taken, &json!({})), now), Vec::<Act>::new());
        // An id rmcp would read otherwise than the front is refused.
        for odd in [json!(1.0), json!(1e2), json!(u64::MAX), json!(true), json!({})] {
            let acts =
                f.client_line(line(&json!({ "jsonrpc": "2.0", "id": odd, "method": "tools/list" })), now);
            assert_eq!(
                parsed(&acts),
                vec![(
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": odd, "error": { "code": INVALID_REQUEST, "message": "A request id must be a string or an integer." } })
                )]
            );
        }
        // So is a line rmcp would answer with no id: one without `"jsonrpc": "2.0"`, or a call that is
        // an answer too.
        for odd in [
            json!({ "id": 4, "method": "tools/list" }),
            json!({ "jsonrpc": "1.0", "id": 4, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list", "result": null }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list", "error": {} }),
        ] {
            assert_eq!(
                parsed(&f.client_line(line(&odd), now)),
                vec![(
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": 4, "error": { "code": INVALID_REQUEST, "message": "Invalid request" } })
                )]
            );
        }
        // And a call rmcp would drop or answer with no id: params of another shape, a `_meta` that is
        // not an object, a lone surrogate.
        for odd in [
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":[1]}"#.to_vec(),
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":1}}"#.to_vec(),
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"a","arguments":{"t":"\ud800"}}}"#.to_vec(),
            b"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"\xff\"}}".to_vec(),
            br#"{"jsonrpc":"2.0","id":4,"method":"notifications/odd","params":[1]}"#.to_vec(),
        ] {
            assert_eq!(parsed(&f.client_line(odd.clone(), now)), vec![(
                "client".to_owned(),
                json!({ "jsonrpc": "2.0", "id": 4, "error": { "code": INVALID_REQUEST, "message": "Invalid request" } })
            )], "{}", String::from_utf8_lossy(&odd));
        }
        let note = json!({ "method": "notifications/initialized" });
        assert_eq!(parsed(&f.client_line(line(&note), now))[0].1["id"], Value::Null);
        // A line the front cannot read as one JSON object reaches no back.
        for bad in
            [b"not json".to_vec(), line(&json!([{ "jsonrpc": "2.0", "id": 3, "method": "phantab/adopt" }]))]
        {
            assert_eq!(
                parsed(&f.client_line(bad, now)),
                vec![(
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": null, "error": { "code": PARSE_ERROR, "message": "Parse error" } })
                )]
            );
        }
    }

    #[test]
    fn a_dead_back_answers_its_calls_as_unknown_and_is_started_again_three_times() {
        let now = Instant::now();
        let mut f = started(now);
        let call = line(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call" }));
        f.client_line(call, now);
        let acts = f.back_gone(0, true, now);
        let p = parsed(&acts);
        assert_eq!(
            p[0].1,
            json!({ "jsonrpc": "2.0", "id": 4, "error": { "code": INTERNAL_ERROR, "message": UNKNOWN_OUTCOME } })
        );
        assert_eq!(acts[1], Act::Spawn(1));
        assert_eq!(p[2].1["method"], "initialize");
        assert_eq!(p[2].1["params"], init_msg()["params"]);
        assert_eq!(p[3].1["method"], "notifications/initialized");
        // The restart's own initialize answer never reaches the client, which is told to list the tools
        // again.
        let id = p[2].1["id"].clone();
        assert_eq!(f.back_line(1, answer(&id, &served("1.0.0")), now), vec![list_changed_note()]);
        let next = line(&json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }));
        assert_eq!(f.client_line(next.clone(), now), vec![Act::Back(1, next)]);
        // 5 was out to back 1.
        let acts = f.back_gone(1, true, now);
        assert_eq!(parsed(&acts)[0].1["id"], 5);
        assert_eq!(acts[1], Act::Spawn(2));
        assert_eq!(f.back_gone(2, true, now)[0], Act::Spawn(3));
        assert_eq!(f.back_gone(3, true, now), vec![Act::Exit(1)]);
        // Ten minutes on, the count starts again.
        let mut f = started(now);
        for n in 0..3 {
            assert_eq!(f.back_gone(n, true, now)[0], Act::Spawn(n + 1));
        }
        assert_eq!(f.back_gone(3, true, now + RESTARTS_OVER)[0], Act::Spawn(4));
    }

    #[test]
    fn after_eof_no_back_starts_again_and_the_front_exits_when_they_have_gone() {
        let now = Instant::now();
        let mut f = started(now);
        assert_eq!(f.close(now), vec![Act::Retire(0)]);
        assert_eq!(f.close(now), Vec::<Act>::new());
        assert_eq!(f.back_gone(0, true, now), vec![Act::Exit(0)]);
        // A switch under way ends with the rest.
        let mut f = started(now);
        let ask = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        );
        f.back_line(0, ask, now);
        assert_eq!(f.close(now), vec![Act::Retire(1), Act::Retire(0), Act::Retire(1)]);
        assert_eq!(f.back_gone(0, true, now), Vec::<Act>::new());
        assert_eq!(f.back_gone(1, true, now), vec![Act::Exit(0)]);
    }

    #[test]
    fn a_call_out_when_the_front_stops_is_not_called_a_restart() {
        let now = Instant::now();
        let mut f = started(now);
        f.client_line(line(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" })), now);
        assert_eq!(f.close(now), vec![Act::Retire(0)]);
        assert_eq!(
            parsed(&f.back_gone(0, true, now)),
            vec![
                (
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": 4, "error": { "code": INTERNAL_ERROR, "message": STOPPED } })
                ),
                ("exit0".to_owned(), Value::Null),
            ]
        );
    }

    #[test]
    fn a_cancel_goes_to_the_back_that_has_the_call() {
        let now = Instant::now();
        let mut f = started(now);
        let wait = line(&json!({ "jsonrpc": "2.0", "id": "w", "method": "tools/call" }));
        f.client_line(wait, now);
        warmed(&mut f, now, &tools(&["a", "b"]));
        let cancel = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "w" } }),
        );
        // A cancelled call is no longer in flight, so the switch waiting on it moves on.
        let acts = f.client_line(cancel.clone(), now);
        assert_eq!(acts[0], Act::Back(0, cancel));
        let carry = front_id(&acts, 0, "phantab/carry");
        let acts = f.back_line(0, answer(&carry, &json!({})), now);
        let adopt = front_id(&acts, 1, "phantab/adopt");
        assert_eq!(f.back_line(1, answer(&adopt, &json!({})), now), vec![Act::Retire(0)]);
        // A late answer to the cancelled call does not reach the client.
        assert_eq!(f.back_line(0, answer(&json!("w"), &json!({})), now), Vec::<Act>::new());
    }

    #[test]
    fn a_switch_that_never_finds_an_idle_instant_is_given_up() {
        let now = Instant::now();
        let mut f = started(now);
        let wait = line(&json!({ "jsonrpc": "2.0", "id": "w", "method": "tools/call" }));
        f.client_line(wait, now);
        let later = now + Duration::from_secs(1);
        assert_eq!(warmed(&mut f, later, &tools(&["a", "b"])), Vec::<Act>::new());
        assert_eq!(f.due(), Some(later + IDLE_WITHIN));
        assert_eq!(f.tick(later + IDLE_WITHIN.saturating_sub(Duration::from_millis(1))), Vec::<Act>::new());
        aborted(&f.tick(later + IDLE_WITHIN), "timeout", 1);
        // The call stays with the old back, and its answer reaches the client.
        let done = answer(&json!("w"), &json!({}));
        assert_eq!(f.back_line(0, done.clone(), later), vec![Act::Client(done)]);
    }

    /// What a client that sent `initialize` is told when its tools can have changed.
    fn list_changed_note() -> Act {
        Act::Client(line(&json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" })))
    }

    #[test]
    fn a_late_answer_to_a_switch_that_ended_is_dropped() {
        let now = Instant::now();
        let mut f = started(now);
        let acts = warmed(&mut f, now, &tools(&["a", "b"]));
        let carry = front_id(&acts, 0, "phantab/carry");
        aborted(&f.tick(now + CARRY_WITHIN), "carry", 1);
        // The carry's answer after the abort starts nothing.
        assert_eq!(f.back_line(0, answer(&carry, &json!({})), now), Vec::<Act>::new());
        // And a second switch runs from the start.
        let ask = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        );
        assert_eq!(f.back_line(0, ask, now)[0], Act::Spawn(2));
        assert_eq!(f.back_line(0, answer(&carry, &json!({})), now), Vec::<Act>::new());
    }

    #[test]
    fn the_client_waits_for_a_restarted_back_to_be_checked() {
        let now = Instant::now();
        let mut f = started(now);
        let acts = f.back_gone(0, true, now);
        let id = front_id(&acts, 1, "initialize");
        let call = line(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call" }));
        assert_eq!(f.client_line(call.clone(), now), Vec::<Act>::new());
        // One that says otherwise is ended, and the call waits for the next.
        let other = json!({ "protocolVersion": "2024-11-05", "serverInfo": { "name": "phantab", "version": "1.0.0" } });
        assert_eq!(f.back_line(1, answer(&id, &other), now), vec![Act::Retire(1)]);
        let acts = f.back_gone(1, true, now);
        assert!(!acts.contains(&Act::Back(2, call.clone())), "{acts:?}");
        let id = front_id(&acts, 2, "initialize");
        assert_eq!(
            f.back_line(2, answer(&id, &served("1.0.0")), now),
            vec![list_changed_note(), Act::Back(2, call)]
        );
        // One that does not answer in time is ended once.
        let mut f = started(now);
        assert_eq!(f.due(), None);
        let id = front_id(&f.back_gone(0, true, now), 1, "initialize");
        assert_eq!(f.due(), Some(now + WARM_UP_WITHIN));
        let call = line(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call" }));
        assert_eq!(f.client_line(call.clone(), now), Vec::<Act>::new());
        assert_eq!(f.tick(now + WARM_UP_WITHIN), vec![Act::Retire(1)]);
        assert_eq!(f.tick(now + WARM_UP_WITHIN), Vec::<Act>::new());
        // Its answer after that, alike or not, releases nothing to it.
        assert_eq!(f.back_line(1, answer(&id, &served("1.0.0")), now + WARM_UP_WITHIN), Vec::<Act>::new());
        let acts = f.back_gone(1, true, now);
        assert_eq!(acts[0], Act::Spawn(2));
        assert!(!acts.contains(&Act::Back(2, call.clone())), "{acts:?}");
        let id = front_id(&acts, 2, "initialize");
        assert_eq!(
            f.back_line(2, answer(&id, &served("1.0.0")), now),
            vec![list_changed_note(), Act::Back(2, call)]
        );
        // A front that gives up answers what never ran.
        let mut f = started(now);
        f.back_gone(0, true, now);
        let call = line(&json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call" }));
        let note = line(&json!({ "jsonrpc": "2.0", "method": "notifications/message" }));
        f.client_line(call, now);
        f.client_line(note, now);
        f.back_gone(1, true, now);
        f.back_gone(2, true, now);
        assert_eq!(
            parsed(&f.back_gone(3, true, now)),
            vec![
                (
                    "client".to_owned(),
                    json!({ "jsonrpc": "2.0", "id": 9, "error": { "code": INTERNAL_ERROR, "message": NOT_RUN } })
                ),
                ("exit1".to_owned(), Value::Null),
            ]
        );
    }

    #[test]
    fn a_restarted_back_that_says_otherwise_than_the_client_was_told_is_ended() {
        let now = Instant::now();
        let other = [
            json!({ "protocolVersion": "2024-11-05", "serverInfo": { "name": "phantab", "version": "2.0.0" } }),
            json!({ "protocolVersion": "2025-06-18", "serverInfo": { "name": "other", "version": "2.0.0" } }),
        ];
        for result in other {
            let mut f = started(now);
            let acts = f.back_gone(0, true, now);
            let id = front_id(&acts, 1, "initialize");
            assert_eq!(f.back_line(1, answer(&id, &result), now), vec![Act::Retire(1)]);
            // Its end starts the next.
            assert_eq!(f.back_gone(1, true, now)[0], Act::Spawn(2));
        }
        // An error as well.
        let mut f = started(now);
        let acts = f.back_gone(0, true, now);
        let id = front_id(&acts, 1, "initialize");
        let refused = line(&json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -1, "message": "no" } }));
        assert_eq!(f.back_line(1, refused, now), vec![Act::Retire(1)]);
    }

    #[test]
    fn a_back_s_call_to_the_client_is_answered_to_that_back() {
        let now = Instant::now();
        let mut f = started(now);
        let ask = line(&json!({ "jsonrpc": "2.0", "id": 0, "method": "roots/list" }));
        assert_eq!(f.back_line(0, ask.clone(), now), vec![Act::Client(ask)]);
        let reply = answer(&json!(0), &json!({ "roots": [] }));
        assert_eq!(f.client_line(reply.clone(), now), vec![Act::Back(0, reply)]);
    }

    #[test]
    fn lines_are_read_whole_whatever_their_size() {
        let big = "x".repeat(8 << 20);
        let l = line(&json!({ "jsonrpc": "2.0", "id": 2, "result": { "content": [{ "data": big }] } }));
        let h = head(&l).unwrap();
        assert_eq!(h.id, Some(json!(2)));
        assert_eq!(h.method, None);
        let mut joined = b"{\"id\":1}\r\n".to_vec();
        trim_newline(&mut joined);
        assert_eq!(joined, b"{\"id\":1}");
        assert!(head(b"not json").is_none());
    }

    /// A request of a client on protocol 2026-07-28, which sends no `initialize`.
    fn inline(id: &Value, method: &str, params: &Value) -> Vec<u8> {
        let mut msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        msg["params"]["_meta"] = inline_client();
        msg["params"]["_meta"]["progressToken"] = id.clone();
        line(&msg)
    }

    fn inline_client() -> Value {
        json!({
            PROTOCOL_KEY: "2026-07-28", CLIENT_KEY: { "name": "c", "version": "1" }, CAPABILITIES_KEY: {},
        })
    }

    fn discovered(version: &str) -> Value {
        json!({ "supportedVersions": ["2025-06-18", "2026-07-28"], "capabilities": {},
            "_meta": { SERVER_KEY: { "name": "phantab", "version": version } } })
    }

    /// A front with back 0 serving a client that asked `server/discover` and has made one call.
    fn started_inline(now: Instant) -> Front {
        let (mut f, _) = Front::new();
        let ask = inline(&json!(1), "server/discover", &json!({}));
        assert_eq!(f.client_line(ask.clone(), now), vec![Act::Back(0, ask)]);
        let reply = answer(&json!(1), &discovered("1.0.0"));
        assert_eq!(f.back_line(0, reply.clone(), now), vec![Act::Client(reply)]);
        assert!(f.back_line(0, switch_ask(), now).is_empty(), "no switch before the client's first call");
        let list = inline(&json!(2), "tools/list", &json!({}));
        assert_eq!(f.client_line(list.clone(), now), vec![Act::Back(0, list)]);
        let reply = answer(&json!(2), &tools(&["a", "b"]));
        assert_eq!(f.back_line(0, reply.clone(), now), vec![Act::Client(reply)]);
        f
    }

    fn switch_ask() -> Vec<u8> {
        line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/phantab/switch", "params": { "to": "2.0.0" } }),
        )
    }

    fn listen(id: &str) -> Vec<u8> {
        let asked = json!({ "notifications": { "toolsListChanged": true } });
        inline(&json!(id), "subscriptions/listen", &asked)
    }

    /// Switches an inline chat to back 1, checking that each request to a back says who asks and that no
    /// notification reaches the new back before its first call, which would end it. Returns the last acts.
    fn switched_inline(f: &mut Front, now: Instant) -> Vec<Act> {
        let says_who = |acts: &[Act]| {
            for (to, v) in parsed(acts).iter().filter(|(to, _)| to.starts_with("back")) {
                assert_eq!(v["params"]["_meta"], inline_client(), "{to} {v}");
                assert!(!v["id"].is_null(), "a notification: {v}");
            }
        };
        let acts = f.back_line(0, switch_ask(), now);
        assert_eq!(acts[0], Act::Spawn(1));
        says_who(&acts);
        let acts = f.back_line(1, answer(&front_id(&acts, 1, "server/discover"), &discovered("2.0.0")), now);
        says_who(&acts);
        let (new, old) = (front_id(&acts, 1, "tools/list"), front_id(&acts, 0, "tools/list"));
        assert_eq!(f.back_line(0, answer(&old, &tools(&["a", "b"])), now), [] as [Act; 0]);
        let acts = f.back_line(1, answer(&new, &tools(&["a", "b", "c"])), now);
        says_who(&acts);
        let acts = f.back_line(0, answer(&front_id(&acts, 0, "phantab/carry"), &json!({})), now);
        says_who(&acts);
        f.back_line(1, answer(&front_id(&acts, 1, "phantab/adopt"), &json!({})), now)
    }

    #[test]
    fn a_chat_with_no_initialize_switches_too() {
        let now = Instant::now();
        let mut f = started_inline(now);
        // The front keeps the client's stream itself: in a back it would be a call in flight for good, and
        // no switch would find an idle instant.
        let said = parsed(&f.client_line(listen("s"), now));
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(said[0].0, "client");
        assert_eq!(said[0].1["method"], "notifications/subscriptions/acknowledged");
        assert_eq!(said[0].1["params"]["notifications"], json!({ "toolsListChanged": true }));
        assert_eq!(said[0].1["params"]["_meta"], json!({ SUBSCRIPTION_KEY: "s" }));
        let acts = switched_inline(&mut f, now);
        assert_eq!(acts[0], Act::Retire(0));
        let told = json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed",
            "params": { "_meta": { SUBSCRIPTION_KEY: "s" } } });
        assert_eq!(parsed(&acts[1..]), vec![("client".to_owned(), told)]);
    }

    #[test]
    fn a_cancelled_stream_hears_nothing_more() {
        let now = Instant::now();
        let mut f = started_inline(now);
        f.client_line(listen("s"), now);
        let cancel =
            json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "s" } });
        assert_eq!(f.client_line(line(&cancel), now), [] as [Act; 0]);
        assert_eq!(switched_inline(&mut f, now), vec![Act::Retire(0)]);
    }

    #[test]
    fn a_new_back_without_the_chat_s_protocol_keeps_the_old_one() {
        let now = Instant::now();
        let mut f = started_inline(now);
        let acts = f.back_line(0, switch_ask(), now);
        let mut older = discovered("2.0.0");
        older["supportedVersions"] = json!(["2025-06-18"]);
        let acts = f.back_line(1, answer(&front_id(&acts, 1, "server/discover"), &older), now);
        aborted(&acts, "init", 1);
    }

    #[test]
    fn a_restarted_back_is_opened_as_the_client_opened_its_chat() {
        let now = Instant::now();
        let mut f = started_inline(now);
        let acts = f.back_gone(0, true, now);
        let calls: Vec<_> = parsed(&acts).into_iter().filter(|(to, _)| to == "back1").collect();
        assert_eq!(calls.len(), 1, "only the discover: {calls:?}");
        assert_eq!(calls[0].1["method"], "server/discover");
        // The discover opens nothing: a cancel that reached the back before a request would end it.
        let cancel = line(
            &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } }),
        );
        let call = inline(&json!(3), "tools/list", &json!({}));
        assert!(f.client_line(cancel, now).is_empty(), "held until the back is checked");
        assert!(f.client_line(call.clone(), now).is_empty(), "held until the back is checked");
        let acts = f.back_line(1, answer(&calls[0].1["id"], &discovered("1.0.0")), now);
        let said = parsed(&acts);
        assert_eq!(said.len(), 1, "only the back's first request: {said:?}");
        assert_eq!(said[0].1["params"]["_meta"], inline_client());
        let first = front_id(&acts, 1, "tools/list");
        let acts = f.back_line(1, answer(&first, &tools(&["a", "b"])), now);
        assert_eq!(acts.last(), Some(&Act::Back(1, call)), "{acts:?}");
        // A back that refuses its first request is ended, as one that refuses its opening.
        let acts = f.back_gone(1, true, now);
        let found = answer(&front_id(&acts, 2, "server/discover"), &discovered("1.0.0"));
        let first = front_id(&f.back_line(2, found, now), 2, "tools/list");
        let refused =
            line(&json!({ "jsonrpc": "2.0", "id": first, "error": { "code": -1, "message": "no" } }));
        assert_eq!(f.back_line(2, refused, now), vec![Act::Retire(2)]);
    }

    /// A client that asks `server/discover` and then goes on with an older protocol is one with `initialize`.
    #[test]
    fn an_initialize_after_a_discover_is_the_opening() {
        let now = Instant::now();
        let (mut f, _) = Front::new();
        f.client_line(inline(&json!("d"), "server/discover", &json!({})), now);
        f.back_line(0, answer(&json!("d"), &discovered("1.0.0")), now);
        f.client_line(line(&init_msg()), now);
        f.back_line(0, answer(&json!(1), &served("1.0.0")), now);
        f.client_line(line(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), now);
        let acts = warmed(&mut f, now, &tools(&["a", "b"]));
        front_id(&acts, 0, "phantab/carry");
    }
}
