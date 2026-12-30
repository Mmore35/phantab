//! The owner's request list. Polling reads cached records only, outside the
//! browser queue. Only an explicit selection can focus a window.
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use super::handoff_wake::website_origin;
use super::ops::HandoffNote;
use super::record::{CheckKind, CheckState, Place, Rec};
use super::{Engine, EngineError, EngineResult, USUAL};
use crate::util::{random_hex, same_secret};

#[derive(Default)]
pub(super) struct Access {
    // Per-service labels stay stable as tasks leave, without disclosing client IDs.
    pub(super) labels: RandomState,
    launch: Option<(String, Instant)>,
    session: Option<(String, Instant)>,
    panels: Vec<Panel>,
    refreshed: Option<Instant>,
    pub(super) previews: Vec<std::sync::Weak<super::observe::Subscription>>,
}

// Only the selected request gets a short-lived local alias. The original viewer
// credential never enters the dashboard. A delayed close can only close its own panel.
const LEASE: Duration = Duration::from_secs(20);
/// How long after one device's last touch another may not touch the same request: two people, or one with
/// two devices, never answer it at the same moment. Watching it takes nothing from anyone.
const TOUCHING: Duration = Duration::from_secs(4);
/// Requests one session or device has open at once, its tabs and its reloads counted. One more ends the
/// oldest, which a browser that went away can leave open for [`LEASE`].
const PANELS: usize = 4;
/// How long a page with nothing on it may leave one question open, and how often that looks for an answer.
/// Each look also counts the page as open (`dashboard_visible`). Shorter than the page's own patience.
const WAIT: Duration = Duration::from_secs(10);
const LOOK: Duration = Duration::from_millis(500);

struct Panel {
    owner: String,
    key: String,
    request: String,
    page: String,
    seen: Instant,
}

impl Panel {
    fn matches(&self, key: &str) -> bool {
        same_secret(self.key.as_bytes(), key.as_bytes())
    }
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access").finish_non_exhaustive()
    }
}

fn valid(slot: Option<&(String, Instant)>, key: &str, lifetime: Duration) -> bool {
    slot.is_some_and(|(token, made)| {
        same_secret(token.as_bytes(), key.as_bytes()) && made.elapsed() < lifetime
    })
}

fn new_key() -> Result<String, EngineError> {
    random_hex(24).map_err(|e| EngineError(e.to_string()))
}

/// Another device touched the request a moment ago ([`TOUCHING`]).
const ELSEWHERE: &str = "Another device is using this page. Try again in a moment.";

fn denied() -> EngineError {
    EngineError(crate::engine_api::LIVE_AGAIN.into())
}

impl Access {
    fn exchange(&mut self, key: &str) -> EngineResult {
        if !valid(self.launch.as_ref(), key, Duration::from_secs(60)) {
            return Err(denied());
        }
        let session = new_key()?;
        self.launch = None;
        self.refreshed = None;
        self.session = Some((session.clone(), Instant::now()));
        Ok(json!({"session": session}))
    }

    /// A device needs no more than its key: only the remote HTTP adapter makes one, after checking the
    /// route, the owner's identity and the exact Origin, and the local one takes nothing shaped like it
    /// (SR-105).
    pub(super) fn accepts(&self, key: &str) -> bool {
        key.starts_with("device-") || valid(self.session.as_ref(), key, Duration::from_hours(8))
    }
}

// An agent label is intentionally short. Group on the actual identity instead.
// A site, profile or task change must never hide an independent request.
#[derive(Eq, Hash, PartialEq)]
struct Group {
    owner: String,
    profile: crate::bridge::Profile,
    origin: String,
    initiative: String,
}

struct Request {
    group: Option<Group>,
    id: String,
    kind: &'static str,
    since: Instant,
    site: String,
    note: Option<String>,
    /// The owner took the page from its agent ([`super::record`]'s `taken`).
    taken: bool,
    /// The owner chose Chrome for it ([`Place::Chrome`]).
    kept: bool,
}

impl Engine {
    /// `shared`: at the address every device uses, which the caller found working here. Its page there
    /// outlives a reload and a restart.
    pub(super) async fn launch_dashboard(&self, shared: bool) -> EngineResult {
        // A cold profile can take seconds to connect. Queue only the window operation.
        self.require_browser(&USUAL.into()).await?;
        self.setup.serializer.run(self.open_dashboard_tab(shared)).await
    }

    async fn open_dashboard_tab(&self, shared: bool) -> EngineResult {
        // Both addresses are excluded from browser_tabs and browser_attach.
        let url = if shared {
            let base = self.setup.remote_base.as_ref().ok_or_else(denied)?;
            format!("{base}/view")
        } else {
            let key = new_key()?;
            let url = format!("http://127.0.0.1:{}/view/live#{key}", self.setup.port);
            self.st().dashboard.launch = Some((key, Instant::now()));
            url
        };
        if self.bridge().op_in(USUAL, "createTab", json!({"url":url})).await.is_err() {
            if !shared {
                self.st().dashboard.launch = None;
            }
            return Err(EngineError("Could not open Phantab Live in Chrome.".into()));
        }
        Ok(json!({"opened":true}))
    }

    /// `list` for a page with nothing on it: answers as soon as there is something, or after [`WAIT`]. One
    /// question in ten seconds then does for ten, and a request still shows at once.
    async fn wait_for_work(&self, key: &str) -> EngineResult {
        let until = Instant::now() + WAIT;
        loop {
            {
                // The computer's own page may have been replaced meanwhile.
                let access = &mut self.st().dashboard;
                if !access.accepts(key) {
                    return Err(denied());
                }
                access.refreshed = Some(Instant::now());
            }
            let list = self.dashboard_list();
            let empty = ["waiting", "active"].iter().all(|k| list[k].as_array().is_none_or(Vec::is_empty));
            if !empty || Instant::now() >= until {
                return Ok(list);
            }
            tokio::time::sleep(LOOK).await;
        }
    }

    pub(super) async fn dashboard_call(&self, key: &str, action: &str, request: &str) -> EngineResult {
        if action == "start" {
            if !valid(self.st().dashboard.launch.as_ref(), key, Duration::from_secs(60)) {
                return Err(denied());
            }
            let reply = self.st().dashboard.exchange(key)?;
            self.close_panels(|p| !p.owner.starts_with("device-"));
            return Ok(reply);
        }
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        match action {
            "list" => {
                let held = {
                    let access = &mut self.st().dashboard;
                    access.refreshed = Some(Instant::now());
                    let mut panels = access.panels.iter_mut();
                    let held =
                        panels.find(|p| p.owner == key && p.matches(request) && p.seen.elapsed() < LEASE);
                    held.map(|p| p.seen = Instant::now()).is_some()
                };
                let mut list = self.dashboard_list();
                // A phone that was away longer than the lease learns to open its request again, and one
                // that came by a link to one request learns which of these that is.
                if !request.is_empty() {
                    list["panel"] = json!(held);
                    // A device came by the remote listener, where only a link's token works.
                    let page = self.viewer_page(request, key.starts_with("device-"));
                    let linked = page.and_then(|id| self.find(&id)).and_then(|r| self.pending_request(&r));
                    list["linked"] = json!(linked.map(|item| item.id));
                }
                Ok(list)
            }
            "wait" => self.wait_for_work(key).await,
            "take" => self.take_control(key, request).await,
            // Each moves a window or a debugger, as `take` does. Live asks `bring` by itself, the owner `here`.
            "focus" | "here" | "bring" => {
                // Finished even when the phone locks and drops its request: a page brought here halfway
                // would be neither in Chrome with the owner nor in Live.
                let engine = self.arc().ok_or_else(denied)?;
                let page = self.requested(request).map(|(r, _)| r.id.clone()).unwrap_or_default();
                let (action, key, request) = (action.to_owned(), key.to_owned(), request.to_owned());
                let act = async move {
                    let act = async {
                        if action == "focus" {
                            engine.focus_request(&key, &request).await
                        } else {
                            engine.bring_here(&key, &request, action == "here").await
                        }
                    };
                    engine.setup.serializer.owner(&page, act).await
                };
                tokio::spawn(act).await.map_err(|_| denied())?
            }
            "select" => self.select_request(key, request),
            "close" => {
                self.close_panels(|p| p.owner == key && p.matches(request));
                Ok(json!({"state":"closed"}))
            }
            _ => Err(denied()),
        }
    }

    fn dashboard_list(&self) -> Value {
        let (records, labels) = {
            let st = self.st();
            (st.records.clone(), st.dashboard.labels.clone())
        };
        let mut tasks = Vec::new();
        let mut active = Vec::new();
        for r in records {
            let agent = {
                let s = r.lock();
                if !s.owned || s.closed || s.mode == "existing-tab" {
                    continue;
                }
                let agent = format!("{:04X}", labels.hash_one(&s.owner) & 0xffff);
                if !s.paused {
                    drop(s);
                    if let Some(work) = self.recent_page(&r, &labels) {
                        active.push(work.card(&agent));
                    }
                    continue;
                }
                agent
            };
            let Some(item) = self.pending_request(&r) else { continue };
            let mut task = json!({
                "id":item.id, "site":item.site, "kind":item.kind, "note":item.note,
                "agent":agent, "seconds":item.since.elapsed().as_secs()
            });
            if item.taken {
                task["taken"] = json!(true);
            }
            if item.kept {
                task["kept"] = json!(true);
            }
            tasks.push((item.since, item.group, task));
        }
        tasks.sort_by_key(|(since, _, _)| *since);
        let mut groups = HashMap::<Group, usize>::new();
        let mut waiting = Vec::<Value>::new();
        for (_, group, task) in tasks {
            if let Some(group) = group {
                let index = *groups.entry(group).or_insert(waiting.len());
                if let Some(first) = waiting.get_mut(index) {
                    if let Some(more) = first["more"].as_array_mut() {
                        more.push(task);
                    } else {
                        first["more"] = json!([task]);
                    }
                    continue;
                }
            }
            waiting.push(task);
        }
        // A page left open across an update sees by the version that it is the old one.
        json!({"waiting":waiting, "active":active, "version":env!("CARGO_PKG_VERSION")})
    }

    fn pending_request(&self, r: &Rec) -> Option<Request> {
        if self.echo_marked(r) {
            return None;
        }
        let (mut item, url, local) = {
            let mut s = r.lock();
            if s.sign_in.is_some()
                || s.sign_in_leftover.is_some()
                || s.sign_in_blanking
                || s.sign_up_on_page.is_some()
                || s.closed
                || !s.owned
                || !s.paused
                || s.handback
                || s.mode == "existing-tab"
            {
                return None;
            }
            let (kind, serial, since) =
                if let Some(v) = s.verification.as_ref().filter(|v| v.current().live()) {
                    // Nothing is waiting for a person during the site's self-clear grace period.
                    // A reset reloads the page inside the same request; it stays the owner's.
                    let owners = matches!(v.current(), CheckState::WithOwner | CheckState::Resetting);
                    if !owners || !v.shown || v.owner_done || v.declined {
                        return None;
                    }
                    let kind = match v.kind {
                        CheckKind::Passkey => "passkey",
                        CheckKind::Wall | CheckKind::Widget => "verification",
                    };
                    (kind, v.id, v.started)
                } else {
                    let (serial, since) = s.reveal?;
                    ("handoff", serial, since)
                };
            let url = s.page.url();
            let site = website_origin(&url)?;
            let id = format!("{}-{}-{serial}", r.id, s.generation);
            let note = HandoffNote::current(&mut s.task_note, &url).map(str::to_owned);
            let group = if kind == "verification" && s.verification.as_ref().is_some_and(|v| v.origin == site)
            {
                s.initiative.as_ref().map(|initiative| Group {
                    owner: s.owner.clone(),
                    profile: r.profile.clone(),
                    origin: site.clone(),
                    initiative: initiative.clone(),
                })
            } else {
                None
            };
            let taken = s.reveal.is_some_and(|(serial, _)| s.taken == Some(serial));
            let kept = s.place == Place::Chrome;
            (Request { group, id, kind, since, site, note, taken, kept }, url, s.viewer_token.is_some())
        };
        // Take the engine and page locks separately. A note belongs only to that reveal.
        if local {
            let mut state = self.st();
            let viewer = state.viewers.iter_mut().find(|v| v.page == r.id && !v.remote)?;
            item.note = viewer.note_for(&url).map(str::to_owned);
        }
        Some(item)
    }

    pub(super) fn dashboard_visible(&self) -> bool {
        self.st().dashboard.refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(8))
    }

    /// Only a real duplicate in a recently refreshed queue may skip its window.
    /// Check the same identities the list uses, never a site's name or short agent label.
    pub(super) fn queue_retry(&self, r: &Rec, id: u64) -> bool {
        if !self.dashboard_visible() {
            return false;
        }
        let Some(item) = self.pending_request(r) else { return false };
        let Some(group) = item.group else { return false };
        let records = self.st().records.clone();
        if !records.iter().any(|other| {
            other.id != r.id
                && self
                    .pending_request(other)
                    .is_some_and(|prior| prior.since <= item.since && prior.group.as_ref() == Some(&group))
        }) {
            return false;
        }
        let isolated = {
            let s = r.lock();
            if !s.workspace && s.isolated.is_none() {
                return false;
            }
            s.isolated.is_some()
        };
        if isolated && self.local_viewer(r).is_err() {
            return false;
        }
        let mut s = r.lock();
        let Some(v) = s.verification.as_mut().filter(|v| v.id == id) else { return false };
        v.queued = true;
        true
    }

    fn close_panels(&self, remove: impl Fn(&Panel) -> bool) {
        let old: Vec<_> = self.st().dashboard.panels.extract_if(.., |p| remove(p)).collect();
        for p in old {
            // Another tab of the same device may still hold it.
            let kept = self.st().dashboard.panels.iter().any(|q| q.page == p.page && q.owner == p.owner);
            if !kept && let Some(r) = self.find(&p.page) {
                self.let_go_of(&r, &p.owner);
            }
        }
    }

    /// Ends the press `owner` left down on the page, if it is the one touching it, and its claim.
    fn let_go_of(&self, r: &Rec, owner: &str) {
        let id = self.st().dashboard.labels.hash_one(owner);
        {
            let mut s = r.lock();
            if s.viewer_controller.is_none_or(|(by, _)| by != id) {
                return;
            }
            s.viewer_controller = None;
        }
        Self::release_held(r);
    }

    fn expire_panel(&self, key: String) {
        let Some(engine) = self.arc() else { return };
        let weak = std::sync::Arc::downgrade(&engine);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LEASE).await;
                let Some(e) = weak.upgrade() else { return };
                let seen = e.st().dashboard.panels.iter().find(|p| p.matches(&key)).map(|p| p.seen);
                match seen {
                    None => return,
                    Some(seen) if seen.elapsed() >= LEASE => {
                        e.close_panels(|p| p.matches(&key));
                        return;
                    }
                    Some(_) => {}
                }
            }
        });
    }

    // Called before reading a body and again in the view's turn. A click
    // queued before a switch must never land in the next handoff.
    pub(super) fn panel_viewer(&self, key: &str) -> Option<String> {
        let (page, request) = {
            let st = self.st();
            let access = &st.dashboard;
            let p = access.panels.iter().find(|p| p.matches(key))?;
            if p.seen.elapsed() >= LEASE || !access.accepts(&p.owner) {
                return None;
            }
            (p.page.clone(), p.request.clone())
        };
        let r = self.find(&page)?;
        let item = self.pending_request(&r)?;
        if item.id != request || item.kind == "passkey" {
            return None;
        }
        r.lock().viewer_token.clone()
    }

    /// Input from one device at a time. A request can be open on several, and in several tabs: reading a
    /// picture claims nothing, and a touch claims the request for [`TOUCHING`], or for as long as its
    /// finger is down. A device is told apart by its key, the browsers behind one check link by what each
    /// calls itself.
    pub(super) fn claim_viewer(&self, r: &Rec, token: &str, args: &Value) -> EngineResult<()> {
        let id = {
            let live = &self.st().dashboard;
            match live.panels.iter().find(|p| p.matches(token)) {
                Some(p) => live.labels.hash_one(&p.owner),
                None => live.labels.hash_one((token, args["controller"].as_str())),
            }
        };
        let moved = {
            let mut s = r.lock();
            if s.handback {
                return Err(EngineError("Control has been returned to the agent.".into()));
            }
            let other = s.viewer_controller.filter(|(by, _)| *by != id);
            if let Some((_, seen)) = other {
                let quiet = if s.pointer_held.is_some() { LEASE } else { TOUCHING };
                if seen.elapsed() < quiet {
                    return Err(EngineError(ELSEWHERE.into()));
                }
            }
            s.viewer_controller = Some((id, Instant::now()));
            other.is_some()
        };
        if moved {
            Self::release_held(r);
        }
        Ok(())
    }

    pub(crate) fn panel_owner(&self, token: &str, owner: Option<&str>) -> bool {
        self.st().dashboard.panels.iter().any(|p| {
            p.matches(token)
                && match owner {
                    Some(k) => same_secret(p.owner.as_bytes(), k.as_bytes()),
                    None => !p.owner.starts_with("device-"),
                }
        })
    }

    pub(super) fn taken_panel(&self, key: &str, r: &Rec) -> EngineResult {
        let item = self.pending_request(r).ok_or_else(denied)?;
        let mut result = self.select_request(key, &item.id)?;
        result["request"] = json!(item.id);
        Ok(result)
    }

    /// The page and the request `id` names, while it still waits for its owner.
    fn requested(&self, id: &str) -> Option<(std::sync::Arc<Rec>, Request)> {
        let records = self.st().records.clone();
        records.into_iter().find_map(|r| self.pending_request(&r).filter(|p| p.id == id).map(|p| (r, p)))
    }

    /// Opens a request inside Phantab Live, or says it is `elsewhere`: in its Chrome window. It moves no
    /// window and attaches nothing, so Live may ask it by itself and as often as it needs.
    fn select_request(&self, key: &str, request: &str) -> EngineResult {
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        let Some((r, item)) = self.requested(request) else {
            return Ok(json!({"state":"ended"}));
        };
        let (inline, here, kept) = {
            let s = r.lock();
            // Another device is bringing it here: in a moment it opens on this one too, by its new name.
            if s.place == Place::Opening {
                return Ok(json!({"state":"opening"}));
            }
            let isolated = s.mode == "isolated-headless" && s.viewer_token.is_some();
            let attached = s.isolated.is_none() && s.tab_id.is_some() && s.detached.is_none();
            // With the owner as an ordinary tab, or a tab that lost its debugger while they used it here.
            let here = s.isolated.is_none() && s.tab_id.is_some() && item.kind != "passkey";
            (isolated || attached && !s.handed, here, here && s.place == Place::Chrome)
        };
        if item.kind == "passkey" || !inline {
            return Ok(json!({"state":"elsewhere", "here":here, "kept":kept}));
        }
        // Shared handoffs normally have only a desktop tab. Create a
        // private viewer for the alias without sending its token over HTTP.
        self.local_viewer(&r)?;
        // A tab that reloaded in the middle of a press never sends its release.
        self.let_go_of(&r, key);
        let token = format!("panel-{}", new_key()?);
        let oldest = {
            let panels = &mut self.st().dashboard.panels;
            panels.push(Panel {
                owner: key.to_owned(),
                key: token.clone(),
                request: item.id,
                page: r.id.clone(),
                seen: Instant::now(),
            });
            let mine: Vec<_> = panels.iter().filter(|p| p.owner == key).map(|p| p.key.clone()).collect();
            mine[..mine.len().saturating_sub(PANELS)].to_vec()
        };
        self.close_panels(|p| oldest.contains(&p.key));
        self.expire_panel(token.clone());
        Ok(json!({"state":"inline", "panel":token}))
    }

    /// Brings a page that is with its owner as an ordinary Chrome tab (SR-69) into Phantab Live, which is in
    /// sight: the debugger goes back on it, as a page with a check link keeps it, and it stays theirs. Unless
    /// they `asked` for it here, one they put in Chrome stays there.
    async fn bring_here(&self, key: &str, request: &str, asked: bool) -> EngineResult {
        // The request can end or be replaced while this waits in the queue.
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        let Some((r, item)) = self.requested(request) else {
            return Ok(json!({"state":"ended"}));
        };
        // Whether it was handed and where it was, when it has to be attached again.
        let was = {
            let mut s = r.lock();
            if item.kind == "passkey" || s.isolated.is_some() || s.tab_id.is_none() {
                None
            } else if s.place == Place::Chrome && !asked {
                return Ok(json!({"state":"elsewhere", "here":true, "kept":true}));
            } else if s.handed || s.detached.is_some() {
                if s.handed_url.is_none() {
                    s.handed_url = Some(s.page.url());
                }
                Some((std::mem::take(&mut s.handed), std::mem::replace(&mut s.place, Place::Opening)))
            } else {
                None
            }
        };
        if let Some((handed, place)) = was {
            let failed = self.recover(&r).await.is_err();
            let mut s = r.lock();
            // Given back meanwhile, it is its agent's.
            if s.place == Place::Opening {
                (s.handed, s.place) = if failed { (handed, place) } else { (false, Place::Live) };
            }
            if failed {
                return Ok(json!({"state":"unavailable"}));
            }
        }
        // Attached again, the request has a new id.
        self.taken_panel(key, &r).or_else(|_| Ok(json!({"state":"ended"})))
    }

    /// Brings a request's own Chrome window to the front on this computer. A page Live had is an ordinary tab
    /// again there, and stays one until the owner asks for it in Live: no open Live takes it back by itself.
    async fn focus_request(&self, key: &str, request: &str) -> EngineResult {
        // The check can end or be replaced while this click waits in the window queue.
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        let Some((r, _)) = self.requested(request) else {
            return Ok(json!({"state":"ended"}));
        };
        let (queued, isolated, tab) = {
            let s = r.lock();
            let queued = s.verification.as_ref().filter(|v| v.queued).map(|v| v.id);
            let isolated = s.isolated.is_some();
            (queued, isolated, if isolated { s.viewer_tab } else { s.tab_id })
        };
        let opened = if let Some(id) = queued {
            self.reveal_queued(&r, id).await
        } else if let Some(tab) = tab {
            self.bridge().op_in(&r.profile, "focus", json!({"tabId":tab})).await.is_ok()
        } else if isolated {
            // Chrome closed the viewer tab while its handoff was still alive.
            self.show_inner(&r, false).await.is_ok()
        } else {
            false
        };
        if opened {
            self.hand_to_owner(&r).await;
            let handed = {
                let mut s = r.lock();
                if s.handed {
                    s.place = Place::Chrome;
                }
                s.handed
            };
            if handed {
                self.close_panels(|p| p.page == r.id);
                self.drop_local_viewer(&r);
            }
        }
        Ok(json!({"state": if opened { "opened" } else { "unavailable" }}))
    }

    /// Ends what Live opened of a page that is an ordinary tab again, so that a handover can take the page
    /// (`super::handover`). What its agent said of the task goes back to the page.
    fn drop_local_viewer(&self, r: &Rec) {
        let note = self.st().viewers.iter().find(|v| v.page == r.id && !v.remote).map(|v| v.note.clone());
        let Some(note) = note else { return };
        {
            let mut s = r.lock();
            s.viewer_token = None;
            s.task_note = s.task_note.take().or(note);
        }
        self.st().viewers.retain(|v| v.page != r.id || v.remote);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn dashboard_keys_expire_and_do_not_appear_in_debug_output() {
        let mut access = Access::default();
        let key = new_key().unwrap();
        access.launch = Some((key.clone(), Instant::now()));
        assert!(!format!("{access:?}").contains(&key));
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(access.exchange(&key).is_err());
        access.launch = Some((key.clone(), Instant::now()));
        let session = access.exchange(&key).unwrap();
        let token = session["session"].as_str().unwrap();
        assert!(access.accepts(token));
        assert!(!format!("{access:?}").contains(token));
        tokio::time::advance(Duration::from_hours(8)).await;
        assert!(!access.accepts(token));
    }
}
