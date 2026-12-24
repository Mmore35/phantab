//! The service's HTTP surface: `/health`, `/view`, `/viewer`, `/rpc` and the `/bridge` upgrade; and the
//! remote view's listener, which has no RPC or bridge.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method as HttpMethod, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use super::{Method, RemoteState, Service};
use crate::engine_api::{LIVE_AGAIN, SAVED_DEVICES};
use crate::paths::{BRIDGE_UPGRADE, SERVICE_NAME, SERVICE_PROTOCOL};
use crate::util::{json_error, same_secret};

/// The live view of an isolated page during an owner handoff. Embedded, never read from disk
/// (THREAT-MODEL SR-7).
const VIEWER: &[u8] = include_bytes!("../../assets/viewer.html");
const VIEWER_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'";
// Embedding is confined to the dashboard and its dedicated child.
const LIVE_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'";
const PANEL_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'self'";
const BODY_LIMIT: usize = 65_536;
/// How long a request the service reads may take to deliver its body, on either listener (R14). hyper
/// bounds only the headers; without this a caller could hold a connection and its task open by sending
/// its body a byte at a time. The body is read before the call reaches the serializer, so the slot is
/// never held. A real client sends a body this small at once, on loopback or through the remote route.
pub(super) const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a rejected request's unread body may take to arrive before the connection closes anyway.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

type Res = Response<Out>;

/// A response's body: whole, or (THREAT-MODEL SR-101) the live view's pictures as the engine sends them,
/// until it stops.
#[derive(Debug)]
pub(super) enum Out {
    Whole(Option<Bytes>),
    Pictures(mpsc::Receiver<Bytes>),
}

impl Out {
    fn whole(data: impl Into<Bytes>) -> Self {
        Self::Whole(Some(data.into()))
    }
}

impl Body for Out {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Whole(data) => Poll::Ready(data.take().map(|d| Ok(Frame::data(d)))),
            Self::Pictures(rx) => rx.poll_recv(cx).map(|d| d.map(|d| Ok(Frame::data(d)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Whole(None))
    }

    /// A whole body's exact length, which hyper sends as its Content-Length; pictures go chunked.
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Whole(data) => SizeHint::with_exact(data.as_ref().map_or(0, |d| d.len() as u64)),
            Self::Pictures(_) => SizeHint::default(),
        }
    }
}

/// `authed` is this connection's flag: set once a request on it carries the token, which lets the
/// connection wait longer for its next request (`super::KEPT_IDLE`, THREAT-MODEL R14).
pub(super) async fn handle(svc: Arc<Service>, req: Request<Incoming>, authed: &AtomicBool) -> Res {
    if is_upgrade(req.headers()) {
        return upgrade(&svc, req).await;
    }
    let (parts, body) = req.into_parts();
    let mut body = Some(body);
    let mut res = route(&svc, &parts, &mut body, authed).await;
    if let Some(unread) = body {
        drain(unread).await;
    }
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn finish(status: StatusCode, value: &Value) -> Res {
    let mut res = Response::new(Out::whole(serde_json::to_vec(value).unwrap_or_default()));
    *res.status_mut() = status;
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res
}

fn error(status: StatusCode, message: &str) -> Res {
    finish(status, &json!({ "error": message }))
}

fn text<'a>(headers: &'a HeaderMap, name: &header::HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Node routes a request to its upgrade handler when it asks to upgrade at all, whatever its method
/// or path; the handler then decides.
fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

impl Service {
    fn host_ok(&self, headers: &HeaderMap) -> bool {
        text(headers, &header::HOST) == Some(self.host.as_str())
    }

    fn bearer_ok(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|t| same_secret(t, self.token.as_bytes()))
    }
}

// The bridge extension's native host (`host.rs`) joins over an HTTP upgrade on this server,
// authenticated like /rpc. Pages cannot send a custom Upgrade.
async fn upgrade(svc: &Arc<Service>, mut req: Request<Incoming>) -> Res {
    let h = req.headers();
    let origin = h.get(header::ORIGIN).is_some_and(|o| !o.is_empty());
    let allowed = text(h, &header::UPGRADE) == Some(BRIDGE_UPGRADE)
        && svc.host_ok(h)
        && !origin
        && req.uri() == svc.bridge_route
        && svc.bearer_ok(h)
        && !svc.stopping.load(Ordering::SeqCst);
    if !allowed {
        drain(req.into_body()).await;
        let mut res = Response::new(Out::whole(Bytes::new()));
        *res.status_mut() = StatusCode::FORBIDDEN;
        res.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
        res.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        return res;
    }
    let bridge = Arc::clone(&svc.bridge);
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
            bridge.accept(TokioIo::new(upgraded));
        }
    });
    let mut res = Response::new(Out::whole(Bytes::new()));
    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    res.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    res.headers_mut().insert(header::UPGRADE, HeaderValue::from_static(BRIDGE_UPGRADE));
    res
}

/// Reads what is left of a request the service answers without its body (a 403, a 404), up to the
/// [`BODY_LIMIT`] and [`DRAIN_TIMEOUT`], without keeping it. Closing a socket that still holds unread
/// bytes makes the OS send RST instead of FIN, and on Windows an RST can discard the reply the client
/// had already received, so the caller would see `ConnectionAborted` instead of the 403. Past the cap the
/// connection just closes: SR-6 buffers nothing beyond it.
async fn drain(mut body: Incoming) {
    let read = async {
        let mut seen = 0usize;
        while let Some(Ok(frame)) = body.frame().await {
            seen += frame.data_ref().map_or(0, Bytes::len);
            if seen > BODY_LIMIT {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, read).await;
}

async fn body(body: Incoming) -> Result<Value, String> {
    let Ok(collected) = tokio::time::timeout(BODY_TIMEOUT, Limited::new(body, BODY_LIMIT).collect()).await
    else {
        return Err("Request body timed out".to_owned());
    };
    let bytes = match collected {
        Ok(c) => c.to_bytes(),
        Err(e) if e.is::<http_body_util::LengthLimitError>() => return Err("Request too large".to_owned()),
        Err(e) => return Err(e.to_string()),
    };
    serde_json::from_slice(&bytes).map_err(|e| json_error(&bytes, &e))
}

/// `const {a, b} = value`: fields of an object, nothing of a primitive, a `TypeError` for null.
fn destructure(value: Value, first: &str) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(m) => Ok(m),
        Value::Null => {
            Err(format!("Cannot destructure property '{first}' of '(intermediate value)' as it is null."))
        }
        _ => Ok(Map::new()),
    }
}

/// Takes `body` only on the routes that read it; the caller drains what is left.
async fn route(svc: &Arc<Service>, req: &Parts, body: &mut Option<Incoming>, authed: &AtomicBool) -> Res {
    let h = &req.headers;
    if !svc.host_ok(h) {
        return error(StatusCode::FORBIDDEN, "Invalid host");
    }
    if let Some(origin) = h.get(header::ORIGIN).filter(|o| !o.is_empty())
        && origin.as_bytes() != format!("http://{}", svc.host).as_bytes()
    {
        return error(StatusCode::FORBIDDEN, "Invalid origin");
    }
    // Node's `req.url`: the request target as sent, query and all.
    let url = req.uri.to_string();
    let method = req.method.clone();
    if method == HttpMethod::GET && url == "/health" {
        return finish(
            StatusCode::OK,
            &json!({ "service": SERVICE_NAME, "version": env!("CARGO_PKG_VERSION"), "protocol": SERVICE_PROTOCOL }),
        );
    }
    // SR-13: unauthenticated by design; the answer proves this listener holds the token without
    // revealing it.
    if method == HttpMethod::GET && (url == "/hello" || url.starts_with("/hello?")) {
        return match crate::hello::nonce_of(&url).and_then(|n| crate::hello::proof(&svc.token, &n)) {
            // `keep` tells a client it may reuse the connection once its token is accepted.
            Some(proof) => finish(
                StatusCode::OK,
                &json!({ "proof": proof, crate::hello::KEEP: super::KEPT_IDLE.as_secs() }),
            ),
            None => error(StatusCode::BAD_REQUEST, "Invalid nonce"),
        };
    }
    if method == HttpMethod::GET && matches!(url.as_str(), "/view" | "/view/live") {
        return live_page(include_bytes!("../../assets/live.html"), LIVE_CSP);
    }
    if method == HttpMethod::GET && url == "/view/live/panel" {
        return live_page(VIEWER, PANEL_CSP);
    }
    if method != HttpMethod::POST {
        return error(StatusCode::NOT_FOUND, "Not found");
    }
    if let Some(action @ ("start" | "list" | "focus" | "select" | "close" | "preview" | "expand" | "take")) =
        url.strip_prefix("/view/live/")
    {
        let key = text(h, &header::AUTHORIZATION).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
        let request = h.get("x-phantab-request").and_then(|v| v.to_str().ok()).unwrap_or("");
        if key.len() != 48 {
            return error(StatusCode::FORBIDDEN, LIVE_AGAIN);
        }
        if restarting(svc) {
            return unavailable();
        }
        return live_call(svc, key, action, request).await;
    }
    if url == "/viewer" {
        return viewer_post(svc, h, body, false).await;
    }
    if url != "/rpc" || !svc.bearer_ok(h) {
        return error(StatusCode::FORBIDDEN, "Unauthorized");
    }
    authed.store(true, Ordering::Relaxed);
    let Some(b) = body.take() else { return error(StatusCode::BAD_REQUEST, "Request body missing") };
    match rpc(svc, b).await {
        Ok(result) => finish(StatusCode::OK, &json!({ "result": result })),
        Err(e) => error(StatusCode::BAD_REQUEST, &e),
    }
}

fn pictures(rx: tokio::sync::mpsc::Receiver<Bytes>) -> Res {
    let mut res = Response::new(Out::Pictures(rx));
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    res
}

fn live_page(html: &'static [u8], csp: &'static str) -> Res {
    let mut res = embedded_page(html);
    res.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    res
}

/// The service is going away for a moment. The page keeps what it shows and asks again, where a 403
/// would tell it that it is no longer connected.
fn restarting(svc: &Service) -> bool {
    svc.stopping.load(Ordering::SeqCst) || svc.handing_over.load(Ordering::SeqCst)
}

/// The computer's disk failed, not the device: a 403 would tell the owner to connect it again.
fn unsaved() -> Res {
    error(StatusCode::SERVICE_UNAVAILABLE, "Phantab could not read or save its connected devices.")
}

fn unavailable() -> Res {
    error(StatusCode::SERVICE_UNAVAILABLE, "Phantab is restarting.")
}

async fn live_call(svc: &Service, key: &str, action: &str, request: &str) -> Res {
    if matches!(action, "preview" | "expand") {
        return match svc.engine.preview(key, request, action == "expand").await {
            Ok(rx) => pictures(rx),
            Err(_) => error(StatusCode::FORBIDDEN, "Preview unavailable."),
        };
    }
    match svc.engine.dashboard(key, action, request).await {
        Ok(value) => finish(StatusCode::OK, &value),
        Err(e) if e.0.starts_with(SAVED_DEVICES) => unsaved(),
        Err(_) => error(StatusCode::FORBIDDEN, LIVE_AGAIN),
    }
}

fn embedded_page(html: &'static [u8]) -> Res {
    let mut res = Response::new(Out::whole(Bytes::from_static(html)));
    res.headers_mut().insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(VIEWER_CSP));
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    res
}

async fn viewer_post(svc: &Arc<Service>, h: &HeaderMap, body: &mut Option<Incoming>, remote: bool) -> Res {
    let auth = h
        .get(header::AUTHORIZATION)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    let key = auth.strip_prefix("Bearer ").unwrap_or(&auth).to_owned();
    let remote = if key.starts_with("panel-") {
        if restarting(svc) {
            return unavailable();
        }
        let owner = if remote {
            let Some(device) = device_cookie(svc, h).and_then(|c| device_key(svc, h, c)) else {
                return forbidden();
            };
            Some(device)
        } else {
            None
        };
        if !svc.engine.panel_owner(&key, owner.as_deref()) {
            return forbidden();
        }
        // Resolve only the leased alias, never a raw local viewer token.
        false
    } else {
        remote
    };
    // SR-8: a key that views no hand-off on this listener gets the answer an ended one gets, before its
    // body is read, as /rpc checks its bearer first.
    if !svc.engine.viewer_known(&key, remote) {
        return error(StatusCode::BAD_REQUEST, "This handoff has ended.");
    }
    let Some(b) = body.take() else { return error(StatusCode::BAD_REQUEST, "Request body missing") };
    match viewer(svc, key, b, remote).await {
        Ok(Viewed::Answer(result)) => finish(StatusCode::OK, &json!({ "result": result })),
        Ok(Viewed::Pictures(rx)) => pictures(rx),
        Err(e) => error(viewer_status(&e), &e),
    }
}

/// A viewer call's answer: JSON, or the `stream` action's pictures.
enum Viewed {
    Answer(Value),
    Pictures(mpsc::Receiver<Bytes>),
}

/// The remote view's listener (THREAT-MODEL SR-70). It answers the live view and nothing
/// else: no `/rpc`, `/bridge`, `/health` or `/hello`, so reaching it gives no handle on the service, and
/// its `/viewer` accepts scoped links and device-bound panels, never a raw local token.
pub(super) async fn handle_remote(svc: Arc<Service>, req: Request<Incoming>, redirect_only: bool) -> Res {
    let (parts, body) = req.into_parts();
    let mut body = Some(body);
    let mut res = if redirect_only {
        bookmark_redirect(&svc, &parts)
    } else {
        remote_route(&svc, &parts, &mut body).await
    };
    if let Some(unread) = body {
        drain(unread).await;
    }
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

// A dedicated socket keeps even a forged HTTPS Host on the old proxy away from Live.
fn bookmark_redirect(svc: &Service, req: &Parts) -> Res {
    let RemoteState::Listening(remote) = &svc.remote else { return forbidden() };
    let (Some(old), Some((name, identity))) = (&remote.legacy, &remote.identity) else { return forbidden() };
    let h = &req.headers;
    if req.method != HttpMethod::GET
        || req.uri != "/view"
        || req.uri.query().is_some()
        || req.uri.authority().is_some()
    {
        return error(StatusCode::NOT_FOUND, "Not found");
    }
    if h.get_all(header::HOST).iter().count() != 1
        || text(h, &header::HOST) != old.origin.strip_prefix("http://")
        || h.get_all(header::ORIGIN).iter().count() > 1
        || h.get(header::ORIGIN).is_some_and(|v| v.as_bytes() != old.origin.as_bytes())
        || h.get_all(name.as_str()).iter().count() != 1
        || !h.get(name.as_str()).is_some_and(|v| same_secret(v.as_bytes(), identity.as_bytes()))
    {
        return error(StatusCode::FORBIDDEN, "Not allowed");
    }
    // No fragment in Location: the browser inherits an old #handoff locally.
    let Ok(target) = HeaderValue::from_str(&format!("{}/view", remote.origin)) else { return forbidden() };
    let mut res = Response::new(Out::whole(Vec::new()));
    *res.status_mut() = StatusCode::FOUND;
    res.headers_mut().insert(header::LOCATION, target);
    res
}

async fn remote_route(svc: &Arc<Service>, req: &Parts, body: &mut Option<Incoming>) -> Res {
    let RemoteState::Listening(remote) = &svc.remote else {
        return error(StatusCode::NOT_FOUND, "Not found");
    };
    let h = &req.headers;
    // Exact Host, as on the local listener (DNS rebinding). Tailscale Serve passes the Host the owner's
    // device sent through unchanged (`mypc:8490`; the MagicDNS name `mypc.<tailnet>.ts.net:8490`
    // is a different Host and is refused), so publicBaseUrl must be the address he opens.
    if text(h, &header::HOST) != Some(remote.host.as_str()) {
        return error(StatusCode::FORBIDDEN, "Invalid host");
    }
    if let Some(origin) = h.get(header::ORIGIN).filter(|o| !o.is_empty())
        && origin.as_bytes() != remote.origin.as_bytes()
    {
        return error(StatusCode::FORBIDDEN, "Invalid origin");
    }
    if let Some((name, equals)) = &remote.identity {
        let who = h.get(name.as_str()).map_or(&b""[..], HeaderValue::as_bytes);
        if !same_secret(who, equals.as_bytes()) {
            return error(StatusCode::FORBIDDEN, "Not allowed");
        }
    }
    let url = req.uri.to_string();
    if req.method == HttpMethod::GET && url == "/view" {
        return live_page(include_bytes!("../../assets/live.html"), LIVE_CSP);
    }
    if req.method == HttpMethod::GET && url == "/view/live/panel" {
        return live_page(VIEWER, PANEL_CSP);
    }
    if req.method == HttpMethod::POST && url == "/viewer" {
        return viewer_post(svc, h, body, true).await;
    }
    if req.method == HttpMethod::POST
        && let Some(
            action @ ("connect" | "resume" | "list" | "preview" | "expand" | "take" | "select" | "focus"
            | "close"),
        ) = url.strip_prefix("/view/live/")
    {
        return remote_live(svc, h, action).await;
    }
    error(StatusCode::NOT_FOUND, "Not found")
}

fn forbidden() -> Res {
    error(StatusCode::FORBIDDEN, "This device is not connected.")
}

/// The name of the device cookie. `__Host-` and `Secure` hold only on HTTPS; a private HTTP route
/// (Tailscale Serve inside the tailnet, already encrypted by `WireGuard`) uses the plain name.
fn cookie_name(origin: &str) -> &'static str {
    if origin.starts_with("https://") { "__Host-phantab-live" } else { "phantab-live" }
}

fn device_cookie<'a>(svc: &Service, h: &'a HeaderMap) -> Option<&'a str> {
    let RemoteState::Listening(route) = &svc.remote else { return None };
    let name = cookie_name(&route.origin);
    text(h, &header::COOKIE)?.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        (k == name).then_some(v)
    })
}

/// Whether the owner's proxy says the request came from this computer. Agents' pages share its Chrome, so
/// a device cookie there would let one of them open Live as the owner (SR-105). Tailscale Serve sets the
/// header itself. Only an address of this computer can be bound.
fn from_this_computer(h: &HeaderMap) -> bool {
    h.get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|ip| ip.trim().parse::<std::net::IpAddr>().ok())
        .any(|ip| std::net::UdpSocket::bind((ip, 0)).is_ok())
}

fn device_key(svc: &Service, h: &HeaderMap, cookie: &str) -> Option<String> {
    use sha2::{Digest as _, Sha256};
    let RemoteState::Listening(route) = &svc.remote else { return None };
    let (name, identity) = route.identity.as_ref()?;
    // Loopback alone cannot authenticate a proxy. Even a caller forging all
    // its headers needs the independently issued device cookie (SR-105).
    if text(h, &header::ORIGIN)? != route.origin
        || h.get_all(header::ORIGIN).iter().count() != 1
        || h.get_all(header::HOST).iter().count() != 1
        || h.get_all(name.as_str()).iter().count() != 1
        || cookie.len() != 48
        || !cookie.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let scope = format!("{}\0{name}\0{identity}\0{cookie}", route.origin);
    Some(format!("device-{}", crate::util::hex(&Sha256::digest(scope.as_bytes()))))
}

async fn remote_live(svc: &Service, h: &HeaderMap, action: &str) -> Res {
    if restarting(svc) {
        return unavailable();
    }
    if from_this_computer(h) {
        return error(StatusCode::MISDIRECTED_REQUEST, "Run phantab watch on this computer.");
    }
    let request = h.get("x-phantab-request").and_then(|v| v.to_str().ok()).unwrap_or("");
    let fresh = if action == "connect" { crate::util::random_hex(24).ok() } else { None };
    let Some(cookie) = fresh.as_deref().or_else(|| device_cookie(svc, h)) else { return forbidden() };
    let Some(key) = device_key(svc, h, cookie) else { return forbidden() };
    if !matches!(action, "connect" | "resume") {
        return live_call(svc, &key, action, request).await;
    }
    let code = if action == "connect" { request } else { "" };
    // An empty code only renews a device the service already knows.
    if action == "connect" && code.len() != 48 {
        return forbidden();
    }
    match svc.engine.dashboard(&key, "connect", code).await {
        Ok(_) => {}
        Err(e) if e.0.starts_with(SAVED_DEVICES) => return unsaved(),
        Err(_) => return forbidden(),
    }
    let mut res = finish(StatusCode::OK, &json!({}));
    if let RemoteState::Listening(route) = &svc.remote {
        let secure = if route.origin.starts_with("https://") { " Secure;" } else { "" };
        let name = cookie_name(&route.origin);
        let value = format!("{name}={cookie}; Path=/; Max-Age=2592000;{secure} HttpOnly; SameSite=Strict");
        if let Ok(header) = HeaderValue::from_str(&value) {
            res.headers_mut().insert(header::SET_COOKIE, header);
        }
    }
    res
}

/// The engine's SR-8 refusals (too many viewer actions or pointer moves a second), which the engine
/// reports as text: its `spend` words every one "Too many {what}: …".
const VIEWER_RATE_LIMITED: &str = "Too many ";

/// SR-8: a viewer over its action limit gets 429; any other refusal, 400.
fn viewer_status(error: &str) -> StatusCode {
    if error.starts_with(VIEWER_RATE_LIMITED) {
        StatusCode::TOO_MANY_REQUESTS
    } else {
        StatusCode::BAD_REQUEST
    }
}

async fn viewer(svc: &Arc<Service>, key: String, req: Incoming, remote: bool) -> Result<Viewed, String> {
    let mut m = destructure(body(req).await?, "action")?;
    let action = m.get("action").and_then(Value::as_str).map(str::to_owned);
    let args = m.remove("args").unwrap_or_else(|| json!({}));
    let (engine, serializer) = (Arc::clone(&svc.engine), svc.serializer.clone());
    // SR-101: `stream` takes its slot only to start; its pictures flow outside the queue.
    let task = tokio::spawn(async move {
        serializer
            .run(async {
                if action.as_deref() == Some("stream") {
                    engine.viewer_stream(&key, args, remote).await.map(Viewed::Pictures)
                } else {
                    engine.viewer(&key, action.as_deref(), args, remote).await.map(Viewed::Answer)
                }
            })
            .await
    });
    match task.await {
        Ok(r) => r.map_err(|e| e.0),
        Err(e) => Err(format!("Browser service call failed: {e}")),
    }
}

async fn rpc(svc: &Arc<Service>, req: Incoming) -> Result<Value, String> {
    let mut m = destructure(body(req).await?, "method")?;
    let client = m.get("client").and_then(Value::as_str).map(str::to_owned);
    let method = m.get("method").and_then(Value::as_str).and_then(Method::from_name);
    // `args = {}` replaces only an absent value; an explicit null stays null.
    let args = m.remove("args").unwrap_or_else(|| json!({}));
    // 1 to 150 in UTF-16 units, as JavaScript counts a string's length (SR-26).
    let (Some(client), Some(method)) = (client.filter(|c| crate::util::client_id_ok(c)), method) else {
        return Err("Invalid method or client".to_owned());
    };
    if svc.handing_over.load(Ordering::SeqCst) && method != Method::Status {
        return Err(crate::engine_api::HANDING_OVER.to_owned());
    }
    if svc.stopping.load(Ordering::SeqCst) && method != Method::Status {
        return Err("Browser service maintenance in progress. Retry after restart.".to_owned());
    }
    svc.touch(&client);
    svc.dispatch(method, args, client).await.map_err(|e| e.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_detection_follows_node() {
        let mut h = HeaderMap::new();
        h.insert(header::UPGRADE, HeaderValue::from_static("phantab-bridge"));
        assert!(!is_upgrade(&h));
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        assert!(is_upgrade(&h));
    }

    /// SR-8, L1: the engine's rate-limit refusal is 429, everything else stays 400.
    #[test]
    fn a_viewer_over_its_limit_gets_429() {
        assert_eq!(
            viewer_status("Too many viewer actions: at most 20 a second."),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            viewer_status("Too many pointer moves: at most 30 a second."),
            StatusCode::TOO_MANY_REQUESTS
        );
        for other in ["Control has been returned to the agent.", "Unknown viewer action.", ""] {
            assert_eq!(viewer_status(other), StatusCode::BAD_REQUEST, "{other}");
        }
        // The engine still words its refusal this way (engine/ops.rs), or the 429 silently stops.
        let ops = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/engine/ops.rs")).unwrap();
        assert!(ops.contains(&format!("\"{VIEWER_RATE_LIMITED}{{what}}: at most {{limit}} a second.\"")));
    }

    #[test]
    fn viewer_is_the_bundled_page() {
        let page = std::str::from_utf8(VIEWER).unwrap();
        assert!(page.contains("Return to agent"));
        assert!(page.contains("fetch('/viewer'"));
    }

    // The handoff page carries the bridge's icon inline, since its CSP loads images only from `data:`.
    // Each copy is the extension's file byte for byte; after a new icon, paste its base64 in again.
    #[test]
    fn viewer_shows_the_bridge_icon() {
        use base64::Engine as _;
        let page = std::str::from_utf8(VIEWER).unwrap();
        let inline = |prefix: &str| {
            let start = page.find(prefix).unwrap_or_else(|| panic!("no {prefix}")) + prefix.len();
            let len = page[start..].find('"').unwrap();
            base64::engine::general_purpose::STANDARD.decode(&page[start..start + len]).unwrap()
        };
        let favicon = "<link rel=\"icon\" type=\"image/png\" sizes=\"32x32\" href=\"data:image/png;base64,";
        assert_eq!(inline(favicon), include_bytes!("../../../../extension/icons/icon-32.png"));
        let logo = "<img id=\"logo\" src=\"data:image/svg+xml;base64,";
        assert_eq!(inline(logo), include_bytes!("../../../../extension/phantab.svg"));
        assert!(page.contains("alt=\"phantab\""));
        assert!(VIEWER_CSP.contains("img-src data:"));
    }
}
