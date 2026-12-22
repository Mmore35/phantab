//! `phantab mcp` over real stdio: the tool list byte for byte against its golden file, the server
//! name, and tool calls answered by the engine through a service the MCP server starts itself.
// Test helpers fail by panicking, like the tests themselves (clippy.toml allows it only inside #[test]).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use common::Runtime;
use serde_json::{Value, json};

/// `tools/list`'s `result`, as phantab sends it (ARCHITECTURE § Names and constants). A deliberate
/// change to a tool rewrites it: run this test with `PHANTAB_UPDATE_GOLDEN=1`, then review the diff.
const TOOLS_GOLDEN: &str = include_str!("fixtures/tools-list.json");
const TOOLS_GOLDEN_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tools-list.json");
/// `tools/list`'s `result` with `"devTools": true` in config.json (THREAT-MODEL SR-90): the list above
/// and the five developer tools after it. Rewritten the same way.
const DEVTOOLS_GOLDEN: &str = include_str!("fixtures/tools-list-devtools.json");
const DEVTOOLS_GOLDEN_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tools-list-devtools.json");

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
}

impl Mcp {
    fn start(rt: &Runtime, args: &[&str]) -> Self {
        let mut all = vec!["mcp"];
        all.extend_from_slice(args);
        let mut child = rt
            .command(&all)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, stdin, lines }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    /// The next line, as sent.
    fn line(&self, within: Duration) -> String {
        self.lines.recv_timeout(within).expect("an MCP answer")
    }

    fn initialize(&mut self) -> String {
        self.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "fixture", "version": "1" } } }));
        let init = self.line(Duration::from_secs(10));
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        init
    }

    fn call(&mut self, id: u64, name: &str, arguments: &Value) -> Value {
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": arguments } }));
        let answer: Value = serde_json::from_str(&self.line(Duration::from_secs(60))).unwrap();
        assert_eq!(answer["id"], json!(id));
        answer["result"].clone()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn tools_list_matches_the_golden_file_byte_for_byte() {
    let rt = Runtime::new();
    let mut mcp = Mcp::start(&rt, &[]);
    let init: Value = serde_json::from_str(&mcp.initialize()).unwrap();
    assert_eq!(init["result"]["protocolVersion"], json!("2025-06-18"));
    assert!(init["result"]["capabilities"]["tools"].is_object());
    // A front tells the client when a switch to another build changed the tools (tests/switch.rs).
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], json!(true));
    assert_eq!(init["result"]["serverInfo"]["name"], json!("phantab"));
    assert_eq!(init["result"]["serverInfo"]["version"], json!(env!("CARGO_PKG_VERSION")));

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }));
    let line = mcp.line(Duration::from_secs(10));
    let ours: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(ours["id"], json!(2));
    let listed = serde_json::to_string(&ours["result"]).unwrap();
    if std::env::var_os("PHANTAB_UPDATE_GOLDEN").is_some() {
        std::fs::write(
            TOOLS_GOLDEN_PATH,
            format!(
                "{listed}
"
            ),
        )
        .unwrap();
    } else {
        assert_eq!(listed, TOOLS_GOLDEN.trim_end(), "tools/list changed; see TOOLS_GOLDEN");
    }
    // Listing tools starts no service.
    assert!(rt.endpoint().is_none());
}

/// The tool list `phantab mcp` sends for a given config.json.
fn listed_with(config: &Value) -> String {
    let rt = Runtime::new();
    rt.write_config(config);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }));
    let ours: Value = serde_json::from_str(&mcp.line(Duration::from_secs(10))).unwrap();
    serde_json::to_string(&ours["result"]).unwrap()
}

/// SR-90: only the JSON `true` lists the developer tools; anything else lists the golden above.
#[test]
fn developer_tools_are_listed_only_with_dev_tools_true() {
    let base = json!({ "profileDirectory": "test" });
    let listed = listed_with(&json!({ "profileDirectory": "test", "devTools": true }));
    if std::env::var_os("PHANTAB_UPDATE_GOLDEN").is_some() {
        std::fs::write(
            DEVTOOLS_GOLDEN_PATH,
            format!(
                "{listed}
"
            ),
        )
        .unwrap();
    } else {
        assert_eq!(
            listed,
            DEVTOOLS_GOLDEN.trim_end(),
            "tools/list with devTools changed; see DEVTOOLS_GOLDEN"
        );
    }
    // Every emulation setting takes null, which ends just that one.
    let tools: Value = serde_json::from_str(&listed).unwrap();
    let emulate = tools["tools"].as_array().unwrap().iter().find(|t| t["name"] == "browser_emulate").unwrap();
    for (name, schema) in emulate["inputSchema"]["properties"].as_object().unwrap() {
        if name != "pageId" && name != "clear" {
            assert!(
                schema["type"].as_array().is_some_and(|t| t.contains(&json!("null"))),
                "{name}: {schema}"
            );
        }
    }
    for off in [json!(false), json!("true"), json!(1), json!(null)] {
        let mut config = base.clone();
        config["devTools"] = off.clone();
        assert_eq!(listed_with(&config), TOOLS_GOLDEN.trim_end(), "devTools {off}");
    }
}

#[test]
fn the_server_name_can_be_another() {
    let rt = Runtime::new();
    let mut mcp = Mcp::start(&rt, &["--server-name", "my-browser"]);
    let init: Value = serde_json::from_str(&mcp.initialize()).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], json!("my-browser"));
}

#[test]
fn tool_calls_start_the_service_and_answer_from_the_engine() {
    let rt = Runtime::new();
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();

    let status = mcp.call(3, "browser_status", &json!({}));
    // A success carries no isError at all.
    assert_eq!(status["isError"], Value::Null);
    assert_eq!(status["content"][0]["type"], json!("text"));
    let state: Value = serde_json::from_str(status["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(state["connected"], json!(false));
    let endpoint = rt.endpoint().expect("the MCP server started the service");
    assert_eq!(state["pid"], endpoint["pid"]);
    // The service and this client are one build, so no stale notice.
    assert_eq!(state["serviceStale"], Value::Null);

    assert_eq!(mcp.call(4, "browser_pages", &json!({}))["content"][0]["text"], json!("[]"));
    // The engine checks the URL before it needs a browser.
    let open = mcp.call(5, "browser_open", &json!({ "url": "file:///etc/passwd" }));
    let refused = "Only HTTP(S) website URLs are accepted.";
    assert_eq!(open, json!({ "content": [{ "type": "text", "text": refused }], "isError": true }));
    let unknown = mcp.call(6, "browser_nothing", &json!({}));
    assert_eq!(unknown, json!({ "content": [{ "type": "text", "text": "Unknown tool" }], "isError": true }));

    // Closing stdin ends the server; the service it started lives on.
    drop(mcp.stdin.take());
    let ended = common::wait_until(Duration::from_secs(10), || mcp.child.try_wait().ok().flatten().is_some());
    assert!(ended, "the MCP server exits when its client goes away");
    // The service holds none of the server's pipes, so stdout reaches its end. On Windows that needs
    // `phantab_window::disable_std_handle_inheritance` at the top of main: std spawns with handle
    // inheritance on, so the service would otherwise hold the server's std handles.
    assert!(matches!(
        mcp.lines.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
    let pid = u32::try_from(endpoint["pid"].as_u64().unwrap()).unwrap();
    assert!(common::alive(pid), "the service outlives the MCP server");
}

/// The service pid a `browser_status` answer names.
fn status_pid(status: &Value) -> u64 {
    assert_eq!(status["isError"], Value::Null, "{status}");
    let state: Value = serde_json::from_str(status["content"][0]["text"].as_str().unwrap()).unwrap();
    state["pid"].as_u64().unwrap()
}

/// The MCP server keeps one proven connection to the service. A service that is killed, or shut down,
/// under it is replaced on the next call as before: the session never sees the restart.
#[test]
fn a_service_restart_is_transparent_to_an_mcp_session() {
    let rt = Runtime::new();
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let first = status_pid(&mcp.call(2, "browser_status", &json!({})));
    assert_eq!(status_pid(&mcp.call(3, "browser_status", &json!({}))), first, "the same service");

    let pid = u32::try_from(first).unwrap();
    common::kill(pid);
    assert!(common::wait_until(Duration::from_secs(10), || !common::alive(pid)));
    let second = status_pid(&mcp.call(4, "browser_status", &json!({})));
    assert_ne!(second, first, "a fresh service took over");
    assert_eq!(rt.endpoint().unwrap()["pid"], json!(second));

    let out = rt.command(&["shutdown"]).stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let pid = u32::try_from(second).unwrap();
    assert!(common::wait_until(Duration::from_secs(10), || !common::alive(pid)));
    let third = status_pid(&mcp.call(5, "browser_status", &json!({})));
    assert!(third != first && third != second, "a fresh service after the shutdown");
}

/// Calls of different kinds sent together, without waiting, each get an answer of their own kind from
/// the real service. Same-kind answers here are alike; `calls_of_one_kind_never_swap_answers` tells
/// them apart.
#[test]
fn concurrent_tool_calls_each_get_their_own_answer() {
    let rt = Runtime::new();
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let pid = status_pid(&mcp.call(2, "browser_status", &json!({})));
    let refused = json!({ "content": [{ "type": "text", "text": "Only HTTP(S) website URLs are accepted." }], "isError": true });
    let calls = [
        ("browser_status", json!({})),
        ("browser_pages", json!({})),
        ("browser_open", json!({ "url": "file:///etc/passwd" })),
        ("browser_tabs", json!({ "nope": 1 })),
    ];
    let count = 24u64;
    for id in 0..count {
        let (name, arguments) = &calls[usize::try_from(id).unwrap() % calls.len()];
        mcp.send(&json!({ "jsonrpc": "2.0", "id": 100 + id, "method": "tools/call", "params": { "name": name, "arguments": arguments } }));
    }
    let mut answered = std::collections::BTreeMap::new();
    for _ in 0..count {
        let answer: Value = serde_json::from_str(&mcp.line(Duration::from_secs(60))).unwrap();
        answered.insert(answer["id"].as_u64().unwrap() - 100, answer["result"].clone());
    }
    assert_eq!(answered.len(), usize::try_from(count).unwrap());
    for (id, result) in answered {
        match id % 4 {
            0 => assert_eq!(status_pid(&result), pid, "{id}"),
            1 => assert_eq!(result["content"][0]["text"], json!("[]"), "{id}"),
            2 => assert_eq!(result, refused, "{id}"),
            _ => assert_eq!(
                result["content"][0]["text"],
                json!("Unknown argument \"nope\" for browser_tabs."),
                "{id}"
            ),
        }
    }
    assert_eq!(status_pid(&mcp.call(200, "browser_status", &json!({}))), pid);
}

/// A stand-in service on 127.0.0.1 that keeps its connections, as this version's does: `/hello`
/// proves `token` and says `keep`, and `/rpc` answers `{"method", "args"}` of the call it got, with
/// [`OPENED`] as `pageId` for an `open`. A call that carries a `selector` is refused as Chrome refuses
/// one it cannot parse. It is a service from before `follow_click`: it refuses that method as such a
/// service does, and a snapshot's answer carries no `followToken`. A call
/// whose url ends `?n=<i>` is answered after `(16 - i) * 20` ms, so answers come back in reverse.
/// Every request is recorded as (connection, request line, whether it carried the token), and every
/// call's method in order.
///
/// [`KeepingService::old`] stands in for a service from before screenshot masks instead: it knows no
/// `screenshot_masked` and refuses it as a service refuses a method it does not know, and its
/// `screenshot` ignores a `mask`, as one did, answering [`UNMASKED`] or writing it to `path`.
struct KeepingService {
    port: u16,
    seen: std::sync::Arc<std::sync::Mutex<Vec<(usize, String, bool)>>>,
    methods: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What [`KeepingService::old`]'s screenshot pictures: no mask on it.
const UNMASKED: &[u8] = b"\x89PNG\r\n\x1a\nUNMASKED-CANARY-PIXELS";

impl KeepingService {
    fn start(token: &str) -> Self {
        Self::start_as(token, false)
    }

    fn old(token: &str) -> Self {
        Self::start_as(token, true)
    }

    fn start_as(token: &str, old: bool) -> Self {
        use std::sync::atomic::Ordering;

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let seen = std::sync::Arc::default();
        let methods = std::sync::Arc::default();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen2, methods2, stop2, token) = (
            std::sync::Arc::clone(&seen),
            std::sync::Arc::clone(&methods),
            std::sync::Arc::clone(&stop),
            token.to_owned(),
        );
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop2.load(Ordering::SeqCst) {
                let Ok((conn, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let (seen, methods, token) =
                    (std::sync::Arc::clone(&seen2), std::sync::Arc::clone(&methods2), token.clone());
                std::thread::spawn(move || Self::serve(conn, n, &token, &seen, &methods, old));
                n += 1;
            }
        });
        Self { port, seen, methods, stop }
    }

    /// Answers requests on one connection until the client closes it.
    fn serve(
        conn: std::net::TcpStream,
        n: usize,
        token: &str,
        seen: &std::sync::Mutex<Vec<(usize, String, bool)>>,
        methods: &std::sync::Mutex<Vec<String>>,
        old: bool,
    ) {
        use std::io::Read as _;

        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut out = conn.try_clone().unwrap();
        let mut reader = BufReader::new(conn);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let request = line.trim_end().to_owned();
            let (mut length, mut authed) = (0, false);
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let header = line.trim_end().to_ascii_lowercase();
                if header.is_empty() {
                    break;
                }
                if let Some(v) = header.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                authed |= header == format!("authorization: bearer {token}");
            }
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            seen.lock().unwrap().push((n, request.clone(), authed));
            let target = request.split(' ').nth(1).unwrap_or_default();
            let mut status = "200 OK";
            let answer = if let Some(nonce) = phantab::hello::nonce_of(target) {
                json!({ "proof": phantab::hello::proof(token, &nonce).unwrap(), "keep": 120 })
            } else {
                let call: Value = serde_json::from_slice(&body).unwrap();
                methods.lock().unwrap().push(call["method"].as_str().unwrap_or_default().to_owned());
                if old {
                    match Self::old_answer(&call) {
                        Ok(result) => json!({ "result": result }),
                        Err(e) => {
                            status = "400 Bad Request";
                            json!({ "error": e })
                        }
                    }
                } else {
                    let i = call["args"]["url"].as_str().and_then(|u| u.split_once("?n=")).map(|(_, i)| i);
                    if let Some(i) = i.and_then(|i| i.parse::<u64>().ok()) {
                        std::thread::sleep(Duration::from_millis(16u64.saturating_sub(i) * 20));
                    }
                    if call["method"] == "follow_click" {
                        // An older service's own words for a method it does not have, said before it acts.
                        json!({ "error": "Invalid method or client" })
                    } else if call["args"]["text"] == json!("Never") {
                        // The service's own words for a wait whose time ran out.
                        json!({ "error": "Never: text not found after 1 s (the page answered 7 checks)." })
                    } else if let Some(selector) = call["args"]["selector"].as_str() {
                        // Chrome's own words for a selector it cannot parse.
                        json!({ "error": format!("SyntaxError: Failed to execute 'querySelector' on 'Document': '{selector}' is not a valid selector.") })
                    } else {
                        let mut result = json!({ "method": call["method"], "args": call["args"] });
                        if call["method"] == "open" {
                            result["pageId"] = json!(OPENED);
                        }
                        json!({ "result": result })
                    }
                }
            };
            let answer = answer.to_string();
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                answer.len()
            );
            if out.write_all(format!("{head}{answer}").as_bytes()).is_err() {
                return;
            }
        }
    }

    fn seen(&self) -> Vec<(usize, String, bool)> {
        self.seen.lock().unwrap().clone()
    }

    /// The methods of the calls it got, in order, the MCP server's heartbeats left out.
    fn methods(&self) -> Vec<String> {
        self.methods.lock().unwrap().iter().filter(|m| *m != "heartbeat").cloned().collect()
    }

    /// A service from before masks: `screenshot` as it was (the `mask` unread), `open` and `status`, and
    /// any other method refused as `/rpc` refuses one it does not know.
    fn old_answer(call: &Value) -> Result<Value, String> {
        use base64::Engine as _;

        match call["method"].as_str() {
            Some("open") => Ok(json!({ "pageId": OPENED })),
            Some("screenshot") => {
                let args = &call["args"];
                let Some(path) = args["path"].as_str() else {
                    let data = base64::engine::general_purpose::STANDARD.encode(UNMASKED);
                    return Ok(json!({ "data": data, "mimeType": "image/png" }));
                };
                let mut open = std::fs::OpenOptions::new();
                open.write(true);
                if args["overwrite"] == json!(true) {
                    open.create(true).truncate(true);
                } else {
                    open.create_new(true);
                }
                let mut file =
                    open.open(path).map_err(|e| format!("path: {path} could not be written: {e}."))?;
                file.write_all(UNMASKED).unwrap();
                Ok(json!({ "path": path, "bytes": UNMASKED.len(), "mimeType": "image/png" }))
            }
            _ => Err("Invalid method or client".to_owned()),
        }
    }
}

impl Drop for KeepingService {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The page id the stand-in service gives every page it opens.
const OPENED: &str = "f00dfeed-0000-4000-8000-000000000001";

/// Removes the endpoint a test wrote for a stand-in service before the runtime's drop reads it: that
/// drop stops the service an endpoint names, and this one names none of ours.
struct Unadvertise(std::path::PathBuf);

impl Drop for Unadvertise {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Calls of one kind sent together, without waiting, each get their own answer even when the answers
/// would come back in reverse: no answer goes to another call. Every connection the MCP server opens proves
/// the service first and only then carries the token.
#[test]
fn calls_of_one_kind_never_swap_answers() {
    let rt = Runtime::new();
    let token = "7a".repeat(32);
    let service = KeepingService::start(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let count = 16u64;
    for i in 0..count {
        let arguments = json!({ "url": format!("https://example.com/?n={i}") });
        mcp.send(&json!({ "jsonrpc": "2.0", "id": 100 + i, "method": "tools/call", "params": { "name": "browser_open", "arguments": arguments } }));
    }
    for _ in 0..count {
        let answer: Value = serde_json::from_str(&mcp.line(Duration::from_secs(60))).unwrap();
        let i = answer["id"].as_u64().unwrap() - 100;
        let text = answer["result"]["content"][0]["text"].as_str().unwrap_or_default().to_owned();
        let got: Value = serde_json::from_str(&text).unwrap_or_default();
        assert_eq!(got["method"], json!("open"), "{i}: {answer}");
        assert_eq!(got["args"]["url"], json!(format!("https://example.com/?n={i}")), "{i}: {answer}");
    }
    drop(mcp);
    let seen = service.seen();
    assert_eq!(seen.iter().filter(|r| r.1 == "POST /rpc HTTP/1.1").count(), 16, "{seen:?}");
    let connections: std::collections::BTreeSet<usize> = seen.iter().map(|r| r.0).collect();
    for n in connections {
        let on: Vec<_> = seen.iter().filter(|r| r.0 == n).collect();
        let (first, rest) = on.split_first().unwrap();
        assert!(first.1.starts_with("GET /hello?nonce=") && !first.2, "{on:?}");
        assert!(rest.iter().all(|r| r.1 == "POST /rpc HTTP/1.1" && r.2), "{on:?}");
    }
}

/// `browser_sign_in` with `url` opens the page, as `browser_open` does with its defaults, and signs in
/// on it in the same call; the answer starts with the open's line, so the agent knows the page. Without
/// a page, or with both, it refuses before anything reaches the service.
#[test]
fn a_sign_in_with_a_url_opens_the_page_and_signs_in_there() {
    let rt = Runtime::new();
    let token = "7b".repeat(32);
    let service = KeepingService::start(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let posts =
        |service: &KeepingService| service.seen().iter().filter(|r| r.1 == "POST /rpc HTTP/1.1").count();
    for (id, arguments, said) in [
        (2, json!({}), "browser_sign_in needs pageId, or url to open the page."),
        (
            3,
            json!({ "url": "https://a.test/", "pageId": "p" }),
            "browser_sign_in takes pageId or url, not both.",
        ),
        (4, json!({ "url": 7 }), "url must be a string."),
        (7, json!({"url": "https://a.test/", "passkeyOnly": "true"}), "passkeyOnly must be a boolean."),
    ] {
        let refused = mcp.call(id, "browser_sign_in", &arguments);
        assert_eq!(refused["isError"], json!(true), "{refused}");
        assert_eq!(refused["content"][0]["text"], json!(said));
    }
    assert_eq!(posts(&service), 0, "a refused call reaches no service");
    let answer = mcp.call(5, "browser_sign_in", &json!({ "url": "https://a.test/login", "account": "me" }));
    let text = answer["content"][0]["text"].as_str().unwrap().to_owned();
    let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0]["method"], json!("open"));
    assert_eq!(lines[0]["args"], json!({ "url": "https://a.test/login" }), "opened with the defaults");
    assert_eq!(lines[0]["pageId"], json!(&OPENED[..8]), "the agent's short id for the page");
    assert_eq!(lines[1]["method"], json!("sign_in"));
    // The service echoes the arguments it got; the answer shows the page id short, as every answer does.
    assert_eq!(lines[1]["args"], json!({ "pageId": &OPENED[..8], "account": "me" }));
    assert_eq!(posts(&service), 2);
    let passkey = mcp.call(6, "browser_sign_in", &json!({"pageId": OPENED, "passkeyOnly": true}));
    let answer: Value = serde_json::from_str(passkey["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(answer["method"], "sign_in_passkey");
    assert_eq!(answer["args"]["passkeyOnly"], true);
    assert_eq!(posts(&service), 3);
}

/// A refused selector gets the CSS hint in the three tools that take one, and only when the agent wrote
/// Playwright's syntax: a CSS selector's refusal, whatever its words, keeps Chrome's message alone.
#[test]
fn a_refused_playwright_selector_says_it_must_be_css() {
    let rt = Runtime::new();
    let token = "7c".repeat(32);
    let service = KeepingService::start(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let opened = mcp.call(2, "browser_open", &json!({ "url": "https://a.test/" }));
    assert!(opened["isError"].is_null(), "{opened}");
    let page = &OPENED[..8];
    let hint = "A selector is CSS, as document.querySelector reads it";
    for (id, tool, arguments, hinted) in [
        (3, "browser_act", json!({ "pageId": page, "steps": [["click", "text=Delete product"]] }), true),
        (4, "browser_wait", json!({ "pageId": page, "selector": "button:has-text('Release')" }), true),
        (5, "browser_screenshot", json!({ "pageId": page, "selector": "li >> nth=5" }), true),
        (6, "browser_act", json!({ "pageId": page, "steps": [["click", "#pay"]] }), false),
        (7, "browser_wait", json!({ "pageId": page, "selector": "#pay" }), false),
    ] {
        let answer = mcp.call(id, tool, &arguments);
        let text = answer["content"][0]["text"].as_str().unwrap_or_default();
        assert_eq!(answer["isError"], json!(true), "{tool}: {answer}");
        assert!(text.contains("is not a valid selector"), "{tool}: {text}");
        assert_eq!(text.contains(hint), hinted, "{tool} {arguments}: {text}");
    }
}

/// A wait step goes as the service's `wait`, in its place among the actions, with nothing of the act's in
/// its arguments; and a wait whose time ran out, as a step or as `browser_wait`, shows the page as it is.
#[test]
fn a_wait_step_is_the_service_s_wait_and_one_that_ran_out_shows_the_page() {
    let rt = Runtime::new();
    let token = "7e".repeat(32);
    let service = KeepingService::start(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    mcp.call(2, "browser_open", &json!({ "url": "https://a.test/" }));
    let page = &OPENED[..8];
    let steps = json!([["press", "Enter"], ["wait"], ["press", "Tab"], ["wait", "Saved", 5]]);
    let acted = mcp.call(3, "browser_act", &json!({ "pageId": page, "steps": steps }));
    assert!(acted["isError"].is_null(), "{acted}");
    assert_eq!(service.methods(), ["open", "act", "wait", "act", "wait", "snapshot"]);
    // The last step's answer, as the stand-in echoes it.
    let steps = json!([["wait", "Saved", 5]]);
    let arguments = json!({ "pageId": page, "steps": steps, "snapshot": false, "ownerConfirmed": true });
    let echoed = mcp.call(4, "browser_act", &arguments);
    let echoed: Value = serde_json::from_str(echoed["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(echoed["method"], "wait");
    let args = echoed["args"].as_object().unwrap();
    assert!(!args.contains_key("action") && !args.contains_key("ownerConfirmed"), "{echoed}");
    assert_eq!((&args["text"], &args["seconds"]), (&json!("Saved"), &json!(5.0)));
    for (id, tool, arguments) in [
        (5, "browser_act", json!({ "pageId": page, "steps": [["wait", "Never", 1]] })),
        (6, "browser_wait", json!({ "pageId": page, "text": "Never", "seconds": 1 })),
    ] {
        let before = service.methods().len();
        let answer = mcp.call(id, tool, &arguments);
        assert_eq!(answer["isError"], json!(true), "{tool}: {answer}");
        assert!(answer["content"][0]["text"].as_str().unwrap().starts_with("Never: text not found"));
        assert_eq!(service.methods()[before..], ["wait", "snapshot"], "{tool}");
    }
}

/// A follow needs a service that knows it: an older one, which drops arguments it does not know, would
/// read a followed click as a plain click at x, y on whatever is there now. So a followed click goes as
/// its own method, `follow_click`, which an older service refuses before any mouse action, and the MCP
/// server never sends it again as `act`: not for a token read before a service was swapped for an older
/// one, in either form of `browser_act`, nor for the steps after it. A follow snapshot from an older
/// service, which binds nothing and carries no token, is refused too. Ordinary calls go as before.
#[test]
fn a_follow_never_reaches_an_older_service_as_a_click() {
    let rt = Runtime::new();
    let token = "7d".repeat(32);
    let service = KeepingService::start(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let opened = mcp.call(2, "browser_open", &json!({ "url": "https://a.test/" }));
    assert!(opened["isError"].is_null(), "{opened}");
    let page = &OPENED[..8];
    let read = mcp.call(3, "browser_snapshot", &json!({ "pageId": page, "follow": true }));
    assert_eq!(read["isError"], json!(true), "{read}");
    let said = read["content"][0]["text"].as_str().unwrap_or_default().to_owned();
    assert!(said.contains("predates follow") && said.contains("nothing was bound or pressed"), "{said}");
    let refused = mcp.call(4, "browser_snapshot", &json!({ "pageId": page, "follow": true, "find": "Pay" }));
    assert_eq!(refused["isError"], json!(true), "{refused}");
    assert_eq!(service.methods(), ["open", "snapshot"], "find with follow reaches no service");
    let followed = "0123456789ab";
    for (id, arguments) in [
        (5, json!({ "pageId": page, "follow": followed, "steps": [["click_xy", 10, 20]] })),
        (
            6,
            json!({ "pageId": page, "follow": followed, "steps": [["click_xy", 10, 20], ["click_xy", 30, 40]], "snapshot": false }),
        ),
        (
            7,
            json!({ "pageId": page, "follow": followed, "action": "click_xy", "x": 10, "y": 20, "then": [{ "action": "click_xy", "x": 30, "y": 40 }] }),
        ),
    ] {
        let answer = mcp.call(id, "browser_act", &arguments);
        let text = answer["content"][0]["text"].as_str().unwrap_or_default();
        assert_eq!(answer["isError"], json!(true), "{arguments}: {answer}");
        assert!(text.contains("predates follow") && text.contains("nothing was bound or pressed"), "{text}");
    }
    let methods = service.methods();
    assert!(!methods.iter().any(|m| m == "act"), "no plain click reached the older service: {methods:?}");
    assert_eq!(methods.iter().filter(|m| *m == "follow_click").count(), 3, "{methods:?}");
    let plain = mcp.call(
        8,
        "browser_act",
        &json!({ "pageId": page, "steps": [["click_xy", 10, 20]], "snapshot": false }),
    );
    assert!(plain["isError"].is_null(), "{plain}");
    assert_eq!(service.methods().last().map(String::as_str), Some("act"), "an ordinary click goes as act");
}

/// SR-95, against a service from before masks (a new MCP server and an old service that still runs): a
/// screenshot with a mask goes as its own method, which that service refuses before it takes anything,
/// so no picture comes back and no file is written or replaced, whether inline, to a new path or over
/// an existing file. The plain method, which that service would take with the mask ignored, is never
/// tried in its place, and a screenshot without a mask still works there, inline and to a file.
#[test]
fn a_masked_screenshot_is_refused_by_a_service_that_predates_masks_and_never_taken_plain() {
    use base64::Engine as _;

    let rt = Runtime::new();
    let token = "7d".repeat(32);
    let service = KeepingService::old(&token);
    let endpoint = rt.path().join("endpoint.json");
    let endpoint_json = json!({
        "port": service.port, "token": token, "pid": 1,
        "protocol": phantab::paths::SERVICE_PROTOCOL, "source": "fake"
    });
    std::fs::write(&endpoint, endpoint_json.to_string()).unwrap();
    let _unadvertise = Unadvertise(endpoint);
    let dir = tempfile::tempdir().unwrap();
    let kept = dir.path().join("kept.png");
    std::fs::write(&kept, b"the owner's own file").unwrap();
    let fresh = dir.path().join("fresh.png");
    let mut mcp = Mcp::start(&rt, &[]);
    mcp.initialize();
    let opened = mcp.call(2, "browser_open", &json!({ "url": "https://a.test/" }));
    assert!(opened["isError"].is_null(), "{opened}");
    let page = &OPENED[..8];
    let secret = "#card[data-holder='CANARY-HOLDER']";
    let shown = |answer: &Value| answer.to_string();
    for (id, arguments) in [
        (3, json!({ "pageId": page, "mask": [secret] })),
        (4, json!({ "pageId": page, "mask": [secret], "format": "png", "fullPage": true })),
        (5, json!({ "pageId": page, "mask": [secret], "path": fresh })),
        (6, json!({ "pageId": page, "mask": [secret], "path": kept, "overwrite": true })),
    ] {
        let answer = mcp.call(id, "browser_screenshot", &arguments);
        assert_eq!(answer["isError"], json!(true), "{id}: {answer}");
        let content = answer["content"].as_array().unwrap();
        assert_eq!(content.len(), 1, "{id}: {answer}");
        assert_eq!(
            content[0]["text"],
            json!(
                "This browser service predates screenshot masks: nothing was captured or saved. Restart the browser service when its pages are drained, or take the picture without mask."
            ),
            "{id}"
        );
        assert!(!shown(&answer).contains("CANARY"), "{id}: the selector is not repeated: {answer}");
        assert!(!shown(&answer).contains("\"image\""), "{id}: no picture: {answer}");
    }
    assert!(!fresh.exists(), "no new file was written");
    assert_eq!(std::fs::read(&kept).unwrap(), b"the owner's own file", "the existing file was not replaced");
    let methods = service.methods();
    assert_eq!(
        methods,
        ["open", "screenshot_masked", "screenshot_masked", "screenshot_masked", "screenshot_masked"]
    );

    // Without a mask that service still takes the picture, inline and to a file.
    let plain = mcp.call(7, "browser_screenshot", &json!({ "pageId": page }));
    assert!(plain["isError"].is_null(), "{plain}");
    assert_eq!(plain["content"][0]["type"], json!("image"), "{plain}");
    let data = plain["content"][0]["data"].as_str().unwrap();
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(data).unwrap(), UNMASKED);
    let saved = mcp.call(8, "browser_screenshot", &json!({ "pageId": page, "path": fresh }));
    assert!(saved["isError"].is_null(), "{saved}");
    assert_eq!(std::fs::read(&fresh).unwrap(), UNMASKED);
    assert_eq!(&service.methods()[5..], ["screenshot", "screenshot"]);
}
