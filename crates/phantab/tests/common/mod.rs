//! Helpers for the process tests: a throwaway runtime, the real binary with a clean environment,
//! blocking HTTP and a fake bridge extension. Nothing here reads the owner's runtime or Chrome.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub const BIN: &str = env!("CARGO_BIN_EXE_phantab");

/// Environment that would point the binary at a real session or runtime.
const SCRUB: &[&str] = &[
    "PHANTAB_CLIENT",
    "CODEX_THREAD_ID",
    "CODEX_SESSION_ID",
    "CLAUDE_SESSION_ID",
    "CLAUDE_CODE_SESSION_ID",
    "PHANTAB_RUNTIME",
    "RUST_LOG",
];

/// A temp runtime with a config naming a temp Chrome user-data dir (profile `test`).
#[derive(Debug)]
pub struct Runtime {
    pub dir: tempfile::TempDir,
}

#[derive(Clone, Copy)]
pub struct ViewerPorts {
    pub live: u16,
    pub bookmark: Option<u16>,
}

impl ViewerPorts {
    pub fn pick(with_bookmark: bool) -> Self {
        // Keep the first port reserved while picking the second.
        let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
        let live = bind();
        let bookmark = with_bookmark.then(|| bind().local_addr().unwrap().port());
        Self { live: live.local_addr().unwrap().port(), bookmark }
    }
}

impl Runtime {
    pub fn new() -> Self {
        let dir = tempfile::Builder::new().prefix("phantab-test-").tempdir().unwrap();
        let rt = Self { dir };
        std::fs::create_dir_all(rt.user_data_dir().join("test")).unwrap();
        rt.write_config(&json!({ "profileDirectory": "test", "userDataDir": rt.user_data_dir() }));
        rt
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn user_data_dir(&self) -> PathBuf {
        self.path().join("chrome")
    }

    pub fn write_config(&self, config: &Value) {
        std::fs::write(self.path().join("config.json"), config.to_string()).unwrap();
    }

    /// Lists the bridge extension in the configured profile, unpacked from `<runtime>/extension` (the
    /// service's `paths::extension_dir()`, SR-19), so the profile check passes.
    pub fn install_extension_in_profile(&self) {
        let ext = self.path().join("extension");
        std::fs::create_dir_all(&ext).unwrap();
        let entry = json!({ "path": ext, "location": 4 });
        let prefs =
            json!({ "extensions": { "settings": { (phantab::bridge::EXTENSION_ID.as_str()): entry } } });
        std::fs::write(self.user_data_dir().join("test").join("Secure Preferences"), prefs.to_string())
            .unwrap();
    }

    /// The binary with only this runtime in its environment. LOCALAPPDATA and HOME move too, so a
    /// fallback can never reach the owner's folders.
    pub fn command(&self, args: &[&str]) -> Command {
        self.command_of(Path::new(BIN), args)
    }

    /// [`Runtime::command`] for another copy of the binary, such as one placed as installed.
    pub fn command_of(&self, program: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(args);
        for k in SCRUB {
            cmd.env_remove(k);
        }
        let home = self.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        cmd.env("PHANTAB_RUNTIME", self.path())
            .env("LOCALAPPDATA", self.path().join("localappdata"))
            .env("HOME", &home)
            .env("XDG_STATE_HOME", self.path().join("state"));
        cmd
    }

    pub fn endpoint(&self) -> Option<Value> {
        let text = std::fs::read(self.path().join("endpoint.json")).ok()?;
        serde_json::from_slice(&text).ok()
    }

    /// Waits for the endpoint of a healthy service.
    pub fn wait_endpoint(&self) -> Endpoint {
        let end = Instant::now() + Duration::from_secs(15);
        while Instant::now() < end {
            if let Some(ep) = self.endpoint() {
                let ep = Endpoint {
                    port: u16::try_from(ep["port"].as_u64().unwrap()).unwrap(),
                    token: ep["token"].as_str().unwrap().to_owned(),
                    pid: u32::try_from(ep["pid"].as_u64().unwrap()).unwrap(),
                };
                if get(ep.port, "/health").0 == 200 {
                    return ep;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("no service endpoint in {}", self.path().display());
    }

    /// The local service stays healthy even if another process took a viewer port after we
    /// picked it. Only its authenticated status confirms it bound both configured listeners.
    pub fn serve_viewer(
        &self,
        config: &mut Value,
        mut ports: ViewerPorts,
        start: impl Fn() -> Service,
    ) -> (Service, ViewerPorts) {
        let mut retries = 4;
        loop {
            let viewer = &mut config["remoteViewer"];
            viewer["listen"] = json!(format!("127.0.0.1:{}", ports.live));
            if let Some(old) = ports.bookmark {
                viewer["legacyBookmark"]["listen"] = json!(format!("127.0.0.1:{old}"));
            }
            self.write_config(config);
            let svc = start();
            let status = svc.rpc("status", &json!({}), "test");
            let remote = &status["result"]["remoteViewer"];
            if remote["listening"] == true {
                return (svc, ports);
            }
            let error = remote["error"].as_str().unwrap_or_default();
            assert!(
                retries > 0
                    && (error.starts_with("remoteViewer.listen 127.0.0.1:")
                        || error.starts_with("remoteViewer.legacyBookmark.listen 127.0.0.1:")),
                "remote viewer did not start: {remote}"
            );
            drop(svc);
            retries -= 1;
            ports = ViewerPorts::pick(ports.bookmark.is_some());
        }
    }

    /// Starts `phantab serve` as a child this test owns.
    pub fn serve(&self) -> Service {
        self.serve_with(&[])
    }

    pub fn serve_with(&self, env: &[(&str, &str)]) -> Service {
        let child = self
            .command(&["serve"])
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.adopt(child)
    }

    /// The `signInProviders` of a config: the fixture provider, which holds one login for `origin`. The
    /// service that reads it needs `PHANTAB_TEST_ALLOW_LOOPBACK=1`.
    pub fn sign_in_providers(&self, origin: &str) -> Value {
        use phantab_testkit::sign_in::{CODE, PASSWORD, USERNAME};
        use sha2::{Digest as _, Sha256};
        let provider = env!("CARGO_BIN_EXE_phantab-fixture-provider");
        let vault = self.path().join("vault.json");
        let saved = json!({ "log": self.path().join("provider-log.jsonl"),
                            "logins": [{ "id": "fixture-1", "origin": origin, "username": USERNAME,
                                         "password": PASSWORD, "totp": CODE }] });
        std::fs::write(&vault, saved.to_string()).unwrap();
        let pin = phantab::util::hex(&Sha256::digest(std::fs::read(provider).unwrap()));
        json!([{ "name": "default", "command": [provider, vault],
                 "caps": ["lookup", "totp", "create"], "pin": { provider: pin } }])
    }

    /// Waits for the healthy endpoint of `child`, a `phantab serve` this test spawned, and gives it to a
    /// [`Service`], which stops it. A wait that gives up stops it as well: a dropped `Child` keeps
    /// running, and a stray `serve` holds the test build's `phantab` binary open, so the next build in
    /// that tree cannot link it.
    pub fn adopt(&self, mut child: Child) -> Service {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.wait_endpoint())) {
            Ok(endpoint) => Service { child: Some(child), endpoint },
            Err(gave_up) => {
                let _ = child.kill();
                let _ = child.wait();
                std::panic::resume_unwind(gave_up)
            }
        }
    }
}

impl Drop for Runtime {
    // A service a client started detached is no child of the test: stop it by its endpoint.
    fn drop(&mut self) {
        let Some(ep) = self.endpoint() else { return };
        if let (Some(port), Some(token)) =
            (ep["port"].as_u64().and_then(|p| u16::try_from(p).ok()), ep["token"].as_str())
        {
            let _ = try_rpc(port, token, "shutdown", &json!({}), "test");
        }
        if let Some(pid) = ep["pid"].as_u64().and_then(|p| u32::try_from(p).ok()) {
            wait_until(Duration::from_secs(5), || !alive(pid));
            kill(pid);
        }
    }
}

pub fn alive(pid: u32) -> bool {
    let mut sys = sysinfo::System::new().unwrap();
    let pid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    sys.process(pid).is_some()
}

pub fn kill(pid: u32) {
    let mut sys = sysinfo::System::new().unwrap();
    let pid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]), true);
    if let Some(p) = sys.process(pid) {
        p.kill();
    }
}

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

#[derive(Debug)]
pub struct Service {
    pub child: Option<Child>,
    pub endpoint: Endpoint,
}

impl Service {
    pub fn rpc(&self, method: &str, args: &Value, client: &str) -> Value {
        rpc(self.endpoint.port, &self.endpoint.token, method, args, client)
    }

    /// Waits for the child to exit by itself.
    pub fn wait_exit(&mut self, within: Duration) -> Option<std::process::ExitStatus> {
        let child = self.child.as_mut()?;
        let end = Instant::now() + within;
        while Instant::now() < end {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = try_rpc(self.endpoint.port, &self.endpoint.token, "shutdown", &json!({}), "test");
            wait_until(Duration::from_secs(5), || child.try_wait().ok().flatten().is_some());
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A response: status, raw head, body.
#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    /// A header's value, by case-insensitive name.
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

/// One HTTP/1.1 request with `Connection: close`. `Host` is the service's unless `headers` sets one.
pub fn request(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<Reply> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(120)))?;
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        let _ = write!(head, "Host: 127.0.0.1:{port}\r\n");
    }
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    Ok(parse(&raw))
}

/// One picture of a viewer `stream` (THREAT-MODEL SR-101): when it arrived, its header, its JPEG.
#[derive(Clone, Debug)]
pub struct Picture {
    pub at: Instant,
    pub header: Value,
    pub jpeg: Vec<u8>,
}

/// A viewer `stream` read on its own thread until the service ends it; dropping this hangs up.
pub struct Pictures {
    seen: std::sync::Arc<std::sync::Mutex<(Vec<Picture>, Option<Instant>)>>,
    socket: TcpStream,
}

impl Pictures {
    /// Every picture so far.
    pub fn all(&self) -> Vec<Picture> {
        self.seen.lock().unwrap().0.clone()
    }

    /// When the service ended the stream, if it has.
    pub fn ended(&self) -> Option<Instant> {
        self.seen.lock().unwrap().1
    }

    /// Waits up to `within` for `n` pictures.
    pub fn wait_for(&self, n: usize, within: Duration) -> Vec<Picture> {
        let end = Instant::now() + within;
        loop {
            let all = self.all();
            if all.len() >= n || Instant::now() >= end || self.ended().is_some() {
                return all;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Pictures {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }
}

/// A request whose 200 answer is a picture stream, read as it comes (`Transfer-Encoding: chunked`, each
/// picture a 4-byte length and its JSON header, then a 4-byte length and its JPEG). Any other answer
/// comes back whole, as [`request`] gives it.
pub fn stream(port: u16, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<Pictures, Reply> {
    stream_from(port, path, headers, body, None)
}

/// [`stream`] by a reader that stalls: past the answer's head it reads nothing until the sender is
/// used or dropped, so the service's pictures back up behind it.
pub fn stalled_stream(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(Pictures, std::sync::mpsc::Sender<()>), Reply> {
    let (go, wait) = std::sync::mpsc::channel();
    stream_from(port, path, headers, body, Some(wait)).map(|p| (p, go))
}

fn stream_from(
    port: u16,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    stall: Option<std::sync::mpsc::Receiver<()>>,
) -> Result<Pictures, Reply> {
    use std::io::BufRead as _;
    let mut socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut head = format!("POST {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    socket.write_all(head.as_bytes()).unwrap();
    socket.write_all(body).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut reader = std::io::BufReader::new(socket.try_clone().unwrap());
    let mut raw = Vec::new();
    while !raw.ends_with(b"\r\n\r\n") {
        if reader.read_until(b'\n', &mut raw).unwrap() == 0 {
            break;
        }
    }
    let reply = parse(&raw);
    if reply.status != 200 || reply.header("content-type").as_deref() != Some("application/octet-stream") {
        let mut rest = Vec::new();
        let _ = reader.read_to_end(&mut rest);
        raw.extend_from_slice(&rest);
        return Err(parse(&raw));
    }
    assert_eq!(reply.header("transfer-encoding").as_deref(), Some("chunked"), "{}", reply.head);
    socket.set_read_timeout(None).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new((Vec::new(), None)));
    let into = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        if let Some(stall) = stall {
            let _ = stall.recv();
        }
        let mut buf: Vec<u8> = Vec::new();
        let word = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let Ok(size) = usize::from_str_radix(line.trim(), 16) else { break };
            if size == 0 {
                break;
            }
            let mut piece = vec![0; size + 2];
            if reader.read_exact(&mut piece).is_err() {
                break;
            }
            buf.extend_from_slice(&piece[..size]);
            while buf.len() >= 4 && buf.len() >= 8 + word(&buf) {
                let head_len = word(&buf);
                let jpeg_len = word(&buf[4 + head_len..]);
                if buf.len() < 8 + head_len + jpeg_len {
                    break;
                }
                let header: Value = serde_json::from_slice(&buf[4..4 + head_len]).unwrap();
                let jpeg = buf[8 + head_len..8 + head_len + jpeg_len].to_vec();
                buf.drain(..8 + head_len + jpeg_len);
                // A quiet stream says it is still there; that is no picture.
                if header["kind"] != "alive" {
                    into.lock().unwrap().0.push(Picture { at: Instant::now(), header, jpeg });
                }
            }
        }
        into.lock().unwrap().1 = Some(Instant::now());
    });
    Ok(Pictures { seen, socket })
}

fn parse(raw: &[u8]) -> Reply {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw.get(split + 4..).unwrap_or_default().to_vec();
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Reply { status, head, body }
}

pub fn get(port: u16, path: &str) -> (u16, Vec<u8>) {
    request(port, "GET", path, &[], b"").map_or((0, Vec::new()), |r| (r.status, r.body))
}

pub fn try_rpc(port: u16, token: &str, method: &str, args: &Value, client: &str) -> std::io::Result<Reply> {
    let body = json!({ "method": method, "args": args, "client": client }).to_string();
    let auth = format!("Bearer {token}");
    request(
        port,
        "POST",
        "/rpc",
        &[("Authorization", &auth), ("Content-Type", "application/json")],
        body.as_bytes(),
    )
}

/// The parsed body of an rpc: `{result}` or `{error}`.
pub fn rpc(port: u16, token: &str, method: &str, args: &Value, client: &str) -> Value {
    try_rpc(port, token, method, args, client).unwrap().json()
}

/// Sends an upgrade request; returns the status, and the socket if it switched.
pub fn upgrade(port: u16, headers: &[(&str, &str)], path: &str) -> (u16, Option<TcpStream>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut head = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: Upgrade\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("upgrade")) {
        head.push_str("Upgrade: phantab-bridge\r\n");
    }
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let mut byte = [0u8; 1];
    // Byte by byte, so nothing after the head is consumed.
    while !raw.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => raw.push(byte[0]),
        }
    }
    let status = parse(&raw).status;
    (status, (status == 101).then_some(stream))
}

/// The native-messaging framing: 4-byte little-endian length, then JSON.
pub fn frame(value: &Value) -> Vec<u8> {
    let body = value.to_string().into_bytes();
    let mut out = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    out.extend(body);
    out
}

/// Reads one frame; `None` at the end of the stream.
pub fn read_frame(stream: &mut impl std::io::Read) -> Option<Value> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let mut body = vec![0u8; usize::try_from(u32::from_le_bytes(len)).unwrap()];
    stream.read_exact(&mut body).ok()?;
    Some(serde_json::from_slice(&body).unwrap())
}

/// Says hello as the bridge extension on `io` and checks the welcome (test/fake-extension.mjs).
pub fn hello(io: &mut (impl std::io::Read + std::io::Write), instance: &str) {
    assert!(!hello_dev_tools(io, instance), "a welcome declaring devTools");
}

/// [`hello`], for a service that may have `devTools` on: whether its welcome declared it (SR-90).
pub fn hello_dev_tools(io: &mut (impl std::io::Read + std::io::Write), instance: &str) -> bool {
    io.write_all(&frame(&json!({ "hello": { "version": "1.0.0", "protocol": 1, "instance": instance } })))
        .unwrap();
    io.flush().unwrap();
    let welcome = read_frame(io).expect("a welcome");
    let on = welcome.get("devTools") == Some(&json!(true));
    let mut expected = json!({ "welcome": true, "events": phantab_cdp::EVENTS });
    if on {
        expected["devTools"] = json!(true);
    }
    assert_eq!(welcome, expected);
    on
}

/// A fake bridge extension on an upgraded socket: hello, then a thread that answers `ping` and hands
/// every other op to `answer`.
pub fn fake_extension(
    mut stream: TcpStream,
    instance: &str,
    answer: impl Fn(&Value) -> Value + Send + 'static,
) -> std::thread::JoinHandle<()> {
    stream.set_read_timeout(None).unwrap();
    hello(&mut stream, instance);
    std::thread::spawn(move || {
        while let Some(m) = read_frame(&mut stream) {
            let reply = if m["op"] == "ping" { json!({ "id": m["id"], "result": {} }) } else { answer(&m) };
            if stream.write_all(&frame(&reply)).is_err() {
                break;
            }
        }
    })
}

pub fn wait_until(within: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    done()
}
