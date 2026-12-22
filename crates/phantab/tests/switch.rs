//! An open chat follows each install (ARCHITECTURE § Processes and threads, `mcp_front`; THREAT-MODEL
//! SR-100): the test binary is copied in as a runtime's installed `bin/phantab`, an install is played by
//! rewriting its build (`phantab-test-version`, a test-seams file each process reads once at its start)
//! and the install record, and the service's list of agent processes shows which build serves the chat.
// Test helpers fail by panicking, like the tests themselves (clippy.toml allows it only inside #[test]).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use common::Runtime;
use serde_json::{Value, json};

/// How often each agent process beats here, so a switch shows in well under a second.
const BEAT_MS: &str = "150";
const WITHIN: Duration = Duration::from_secs(30);

/// A runtime with the test binary installed in it.
struct Installed {
    rt: Runtime,
    bin: PathBuf,
}

impl Installed {
    fn new(version: &str) -> Self {
        let rt = Runtime::new();
        let bin = place(&rt.path().join("bin"));
        let installed = Self { rt, bin };
        installed.install(version);
        installed
    }

    /// The installed build becomes `version`, as `phantab update` leaves it: the binary, then the record.
    fn install(&self, version: &str) {
        version_beside(&self.bin, version);
        self.record(version);
    }

    fn record(&self, version: &str) {
        let record = json!({ "binary": { "path": self.bin, "version": version } });
        std::fs::write(self.rt.path().join("registration-v2.json"), record.to_string()).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.rt.command_of(&self.bin, args);
        cmd.env("PHANTAB_TEST_HEARTBEAT_MS", BEAT_MS);
        cmd
    }

    fn row(&self, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
        row(&self.rt, what, matches)
    }

    /// Stops the service; the next heartbeat starts it again from the installed binary.
    fn restart_service(&self) {
        let ep = self.rt.wait_endpoint();
        let reply = common::rpc(ep.port, &ep.token, "shutdown", &json!({}), "test");
        assert!(reply.get("error").is_none(), "{reply}");
        assert!(common::wait_until(WITHIN, || !common::alive(ep.pid)), "the service stops");
    }
}

fn status(rt: &Runtime) -> Value {
    let ep = rt.wait_endpoint();
    common::rpc(ep.port, &ep.token, "status", &json!({}), "test")["result"].clone()
}

/// The service's row for the agent process that `matches`, once one does.
fn row(rt: &Runtime, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
    let mut found = Value::Null;
    let seen = common::wait_until(WITHIN, || {
        if let Some(r) = status(rt)["mcp"].as_array().and_then(|rows| rows.iter().find(|r| matches(r))) {
            found = r.clone();
        }
        !found.is_null()
    });
    assert!(seen, "no agent process {what} in {}", status(rt));
    found
}

/// A copy of the test binary as `<dir>/phantab`.
fn place(dir: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let bin = dir.join(format!("phantab{}", std::env::consts::EXE_SUFFIX));
    std::fs::copy(common::BIN, &bin).unwrap();
    bin
}

fn version_beside(bin: &Path, version: &str) {
    std::fs::write(bin.with_file_name("phantab-test-version"), version).unwrap();
}

/// An agent chat's MCP client: the process it starts, and its stdio.
struct Chat {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<String>,
    /// What each request carries as `_meta` on protocol 2026-07-28, which has no `initialize`; null on
    /// an older one.
    meta: Value,
}

impl Chat {
    fn start(mut cmd: Command) -> Self {
        let mut child =
            cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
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
        Self { child, stdin, lines, meta: Value::Null }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    /// The answer to `id`; a notification before it is kept in `notes`.
    fn answer(&self, id: u64, notes: &mut Vec<Value>) -> Value {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(60)).expect("an MCP answer");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == json!(id) {
                return v;
            }
            notes.push(v);
        }
    }

    fn initialize(&mut self) -> Value {
        self.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "fixture", "version": "1" } } }));
        let init = self.answer(1, &mut Vec::new());
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        init["result"].clone()
    }

    /// Opens the chat as a client on protocol 2026-07-28 does: a `server/discover`, then requests that
    /// each name the protocol and the client.
    fn discover(&mut self) -> Value {
        self.meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { "name": "fixture", "version": "1" },
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        let found = self.request(1, "server/discover", json!({}));
        assert!(found["result"]["supportedVersions"].as_array().unwrap().contains(&json!("2026-07-28")));
        found["result"].clone()
    }

    fn request(&mut self, id: u64, method: &str, mut params: Value) -> Value {
        if !self.meta.is_null() {
            params["_meta"] = self.meta.clone();
        }
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        self.answer(id, &mut Vec::new())
    }

    /// `browser_status` as the agent sees it.
    fn status(&mut self, id: u64) -> Value {
        let answer = self.request(id, "tools/call", json!({ "name": "browser_status", "arguments": {} }));
        let result = &answer["result"];
        assert_eq!(result["isError"], Value::Null, "{answer}");
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }
}

impl Drop for Chat {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn pid(row: &Value) -> u32 {
    u32::try_from(row["pid"].as_u64().unwrap()).unwrap()
}

/// Two installs and a rollback under one open chat: each time the chat's next back is the installed
/// build, the old one is gone, and the chat answers on as before.
#[test]
fn an_open_chat_follows_each_install_and_a_rollback() {
    let installed = Installed::new("1.0.0");
    let mut chat = Chat::start(installed.command(&["mcp"]));
    let init = chat.initialize();
    assert_eq!(init["serverInfo"]["version"], json!("1.0.0"));
    assert_eq!(init["capabilities"]["tools"]["listChanged"], json!(true));
    // The first call starts the service, from the installed binary, so it is 1.0.0 as well.
    assert_eq!(chat.status(2)["serviceStale"], Value::Null);
    let front = chat.child.id();
    let first = installed.row("of 1.0.0", |r| r["version"] == "1.0.0");
    assert_eq!(first["front"], json!({ "protocol": 1, "version": "1.0.0" }));
    assert_ne!(pid(&first), front, "the front serves through a back");

    let mut last = pid(&first);
    for (n, version) in [(3, "2.0.0"), (4, "1.5.0")] {
        installed.install(version);
        installed.restart_service();
        let row = installed.row(&format!("of {version}"), |r| r["version"] == version);
        assert_ne!(pid(&row), last, "a new back");
        // The front stays as it started: it never updates while its chat lives.
        assert_eq!(row["front"], json!({ "protocol": 1, "version": "1.0.0" }));
        assert!(common::wait_until(WITHIN, || !common::alive(last)), "the old back ends");
        // The chat answers from the new build, which is the service's.
        assert_eq!(chat.status(n)["serviceStale"], Value::Null);
        last = pid(&row);
    }
    assert!(common::alive(front), "the chat's own process never restarted");
}

/// The same on protocol 2026-07-28, which Claude Code speaks: with no `initialize`, the chat still
/// names its client in the service's list and still moves to each new build.
#[test]
fn a_chat_with_no_initialize_is_named_and_follows_an_install() {
    let installed = Installed::new("1.0.0");
    let mut chat = Chat::start(installed.command(&["mcp"]));
    chat.discover();
    chat.status(2);
    let named = json!({ "name": "fixture", "version": "1" });
    let first = installed.row("of 1.0.0 that names its client", |r| r["client"] == named);
    assert_eq!(first["version"], json!("1.0.0"));

    let mut last = pid(&first);
    for (n, version) in [(3, "2.0.0"), (4, "1.5.0")] {
        installed.install(version);
        installed.restart_service();
        let row = installed.row(&format!("of {version}"), |r| r["version"] == version);
        assert_ne!(pid(&row), last, "a new back");
        assert!(common::wait_until(WITHIN, || !common::alive(last)), "the old back ends");
        assert_eq!(chat.status(n)["serviceStale"], Value::Null);
        let row = installed.row("of the new back that names its client", |r| {
            r["version"] == version && r["client"] == named
        });
        last = pid(&row);
    }
}

/// With no `initialize`, a back that dies is replaced by one that is open at once: it is in the
/// service's list, by the client's name, before the client asks anything more, and a cancel does not
/// end it. The heartbeat is too slow here to have done it.
#[test]
fn a_back_started_after_a_crash_is_open_before_the_client_asks_again() {
    let installed = Installed::new("1.0.0");
    let mut other = Chat::start(installed.command(&["mcp"]));
    other.initialize();
    other.status(2);
    let others = pid(&installed.row("of the first chat", |r| r["version"] == "1.0.0"));

    let mut cmd = installed.command(&["mcp"]);
    cmd.env("PHANTAB_TEST_HEARTBEAT_MS", "600000");
    let mut chat = Chat::start(cmd);
    chat.discover();
    chat.request(2, "tools/list", json!({}));
    let named = json!({ "name": "fixture", "version": "1" });
    let mine = |r: &Value| r["client"] == named && pid(r) != others;
    let first = pid(&installed.row("that names its client at once", mine));
    common::kill(first);
    let next = pid(&installed.row("of the next back", |r| mine(r) && pid(r) != first));
    chat.send(
        &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 2 } }),
    );
    chat.status(3);
    assert!(common::alive(next), "the back the cancel reached still serves");
}

/// The new back is not the build the install record names: the chat stays on its back, which says why
/// in its heartbeat and does not ask again for ten minutes.
#[test]
fn a_switch_that_fails_keeps_the_chat_and_says_why() {
    let installed = Installed::new("1.0.0");
    // A service of 3.0.0, which the record names, though the binary in bin is still 1.0.0.
    let service_bin = place(&installed.rt.path().join("service"));
    version_beside(&service_bin, "3.0.0");
    let child = installed
        .rt
        .command_of(&service_bin, &["serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let service = installed.rt.adopt(child);
    installed.record("3.0.0");

    let mut chat = Chat::start(installed.command(&["mcp"]));
    chat.initialize();
    let failed = installed.row("whose switch failed", |r| r["switch"]["failed"] == true);
    assert_eq!(failed["switch"], json!({ "to": "3.0.0", "failed": true, "reason": "version" }));
    assert_eq!(failed["version"], json!("1.0.0"));
    let back = pid(&failed);
    std::thread::sleep(Duration::from_millis(1_000));
    let still = installed.row("still on its back", |r| r["pid"] == back);
    assert_eq!(still["switch"]["failed"], json!(true), "no new try within ten minutes");
    let state = chat.status(2);
    assert!(state["serviceStale"].as_str().unwrap().contains("runs 3.0.0; this client is 1.0.0"), "{state}");
    // The chat goes first: a back that outlives the service starts another from its own binary.
    drop(chat);
    assert!(common::wait_until(WITHIN, || !common::alive(back)), "the back ends with its chat");
    drop(service);
}

/// A back lives only as long as its front: one whose chat ended goes too.
#[test]
fn a_back_ends_with_its_front() {
    let installed = Installed::new("1.0.0");
    let mut chat = Chat::start(installed.command(&["mcp"]));
    chat.initialize();
    chat.status(2);
    let back = pid(&installed.row("of the chat", |r| r["version"] == "1.0.0"));
    let _ = chat.child.kill();
    let _ = chat.child.wait();
    assert!(common::wait_until(Duration::from_secs(10), || !common::alive(back)), "the back ends");
}

/// `mcp --back` runs only under a front it can read.
#[test]
fn a_back_needs_a_front() {
    let rt = Runtime::new();
    for front in [None, Some("0"), Some("99"), Some("x")] {
        let mut cmd = rt.command(&["mcp", "--back"]);
        if let Some(f) = front {
            cmd.env("PHANTAB_MCP_FRONT", f);
        }
        let out = cmd.stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{front:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("front"), "{front:?}");
    }
}

/// A build that is not installed (a developer's `cargo run`) serves in its own process, as before.
#[test]
fn a_build_that_is_not_installed_serves_in_its_own_process() {
    let rt = Runtime::new();
    let mut cmd = rt.command(&["mcp"]);
    cmd.env("PHANTAB_TEST_HEARTBEAT_MS", BEAT_MS);
    let mut chat = Chat::start(cmd);
    chat.initialize();
    chat.status(2);
    let own = chat.child.id();
    let row = row(&rt, "of the chat itself", |r| r["pid"] == own);
    assert_eq!(row["front"], Value::Null);
}
