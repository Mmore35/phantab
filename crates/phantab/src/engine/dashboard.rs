//! The owner's request list. Polling reads cached records only, outside the
//! browser queue. Only an explicit selection can focus a window.
mod devices;

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use super::handoff_wake::website_origin;
use super::ops::HandoffNote;
use super::record::{CheckKind, CheckState, Rec};
use super::{Engine, EngineError, EngineResult, USUAL};
use crate::util::{random_hex, same_secret};

#[derive(Default)]
pub(super) struct Access {
    // Per-service labels stay stable as tasks leave, without disclosing client IDs.
    pub(super) labels: RandomState,
    launch: Option<(String, Instant)>,
    session: Option<(String, Instant)>,
    devices: devices::Devices,
    panels: Vec<Panel>,
    refreshed: Option<Instant>,
    pub(super) previews: Vec<std::sync::Weak<super::observe::Subscription>>,
}

// Only the selected request gets a short-lived local alias. The original viewer
// credential never enters the dashboard. A delayed close can only close its own panel.
const LEASE: Duration = Duration::from_secs(20);

struct Panel {
    owner: String,
    key: String,
    request: String,
    page: String,
    seen: Instant,
    holding: bool,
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

fn devices_file() -> std::path::PathBuf {
    crate::paths::runtime_dir().join("live-devices.json")
}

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

    pub(super) fn accepts(&self, key: &str) -> bool {
        valid(self.session.as_ref(), key, Duration::from_hours(8))
            || (key.starts_with("device-") && self.devices.accepts(key))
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
}

impl Engine {
    pub(super) async fn launch_dashboard(&self) -> EngineResult {
        // A cold profile can take seconds to connect. Queue only the window operation.
        self.require_browser(&USUAL.into()).await?;
        self.setup.serializer.run(self.open_dashboard_tab()).await
    }

    async fn open_dashboard_tab(&self) -> EngineResult {
        let key = new_key()?;
        // /view is already excluded from browser_tabs and browser_attach.
        let url = format!("http://127.0.0.1:{}/view/live#{key}", self.setup.port);
        self.st().dashboard.launch = Some((key, Instant::now()));
        if self.bridge().op_in(USUAL, "createTab", json!({"url":url})).await.is_err() {
            self.st().dashboard.launch = None;
            return Err(EngineError("Could not open Phantab Live in Chrome.".into()));
        }
        Ok(json!({"opened":true}))
    }

    pub(super) async fn dashboard_call(&self, key: &str, action: &str, request: &str) -> EngineResult {
        if action == "start" {
            if !valid(self.st().dashboard.launch.as_ref(), key, Duration::from_secs(60)) {
                return Err(denied());
            }
            return self
                .setup
                .serializer
                .run(async {
                    let reply = self.st().dashboard.exchange(key)?;
                    self.close_panels(|p| !p.owner.starts_with("device-"));
                    Ok(reply)
                })
                .await;
        }
        // Only the remote HTTP adapter constructs a device key, after checking
        // the route, identity and exact Origin.
        if key.starts_with("device-") {
            let devices = &mut self.st().dashboard.devices;
            if action == "connect" {
                return devices.connect(&devices_file(), key, request);
            }
            devices.load(&devices_file())?;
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
                // A phone that was away longer than the lease learns to open its request again.
                if !request.is_empty() {
                    list["panel"] = json!(held);
                }
                Ok(list)
            }
            "take" => self.take_control(key, request).await,
            "focus" | "select" | "close" => {
                self.setup.serializer.run(self.select_request(key, action, request)).await
            }
            _ => Err(denied()),
        }
    }

    /// The one-use link that connects a phone, for the owner's own command line only.
    pub(super) fn connect_link(&self) -> EngineResult {
        let base = self.setup.remote_base.as_ref().ok_or_else(denied)?;
        let code = self.st().dashboard.devices.invite()?;
        Ok(json!({"link": format!("{base}/view#connect-{code}")}))
    }

    /// Disconnects every phone, and ends what each holds.
    pub(super) async fn forget_devices(&self) -> EngineResult {
        self.setup
            .serializer
            .run(async {
                self.st().dashboard.devices.forget(&devices_file())?;
                self.close_panels(|p| p.owner.starts_with("device-"));
                Ok(json!({"forgotten":true}))
            })
            .await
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
            tasks.push((
                item.since,
                item.group,
                json!({
                    "id":item.id, "site":item.site, "kind":item.kind, "note":item.note,
                    "agent":agent, "seconds":item.since.elapsed().as_secs()
                }),
            ));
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
        json!({"waiting":waiting, "active":active})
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
            (Request { group, id, kind, since, site, note }, url, s.viewer_token.is_some())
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
            if p.holding
                && let Some(r) = self.find(&p.page)
            {
                Self::release_held(&r);
            }
        }
    }

    fn expire_panel(&self, key: String) {
        let Some(engine) = self.arc() else { return };
        let weak = std::sync::Arc::downgrade(&engine);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(LEASE).await;
                let Some(e) = weak.upgrade() else { return };
                let done = e
                    .setup
                    .serializer
                    .run(async {
                        let stale = {
                            let st = e.st();
                            let Some(p) = st.dashboard.panels.iter().find(|p| p.matches(&key)) else {
                                return true;
                            };
                            p.seen.elapsed() >= LEASE
                        };
                        if stale {
                            e.close_panels(|p| p.matches(&key));
                        }
                        stale
                    })
                    .await;
                if done {
                    return;
                }
            }
        });
    }

    // Called before reading a body and again in the viewer serializer. A click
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

    // An old link can also be open in several browsers. Reading a frame
    // never claims control. Only input renews the individual viewer lease.
    pub(super) fn claim_viewer(&self, r: &Rec, token: &str, args: &Value) -> EngineResult<()> {
        let id = {
            let st = self.st();
            if st.dashboard.panels.iter().any(|p| p.page == r.id && p.seen.elapsed() < LEASE) {
                return Err(EngineError("This handoff is open in Phantab Live.".into()));
            }
            st.dashboard.labels.hash_one((token, args["controller"].as_str()))
        };
        let mut s = r.lock();
        if s.handback {
            return Err(EngineError("Control has been returned to the agent.".into()));
        }
        if s.viewer_controller.is_some_and(|(owner, seen)| owner != id && seen.elapsed() < LEASE) {
            return Err(EngineError("Another browser is handling this request.".into()));
        }
        s.viewer_controller = Some((id, Instant::now()));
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

    pub(super) fn other_pointer(&self, page: &str) {
        if let Some(p) = self.st().dashboard.panels.iter_mut().find(|p| p.page == page) {
            p.holding = false;
        }
    }

    pub(super) fn track_panel_press(&self, token: &str, args: &Value) {
        if let Some(p) = self.st().dashboard.panels.iter_mut().find(|p| p.matches(token)) {
            match args["type"].as_str() {
                Some("down") => p.holding = true,
                Some("up") => p.holding = false,
                _ => {}
            }
        }
    }

    pub(super) async fn taken_panel(&self, key: &str, r: &Rec) -> EngineResult {
        let item = self.pending_request(r).ok_or_else(denied)?;
        let mut result = self.select_request(key, "select", &item.id).await?;
        result["request"] = json!(item.id);
        Ok(result)
    }

    async fn select_request(&self, key: &str, action: &str, request: &str) -> EngineResult {
        // The check can end or be replaced while this click waits in the window queue.
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        if action == "close" {
            self.close_panels(|p| p.owner == key && p.matches(request));
            return Ok(json!({"state":"closed"}));
        }
        let records = self.st().records.clone();
        let Some((r, item)) =
            records.iter().find_map(|r| self.pending_request(r).filter(|p| p.id == request).map(|p| (r, p)))
        else {
            return Ok(json!({"state":"ended"}));
        };
        let linked = r.lock().viewer_controller.is_some_and(|(_, seen)| seen.elapsed() < LEASE);
        if linked
            || self
                .st()
                .dashboard
                .panels
                .iter()
                .any(|p| p.request == request && p.owner != key && p.seen.elapsed() < LEASE)
        {
            return Ok(json!({"state":"busy"}));
        }
        self.close_panels(|p| p.owner == key || p.page == r.id);
        let inline = {
            let s = r.lock();
            (s.mode == "isolated-headless" && s.viewer_token.is_some())
                || (key.starts_with("device-") && s.tab_id.is_some() && !s.handed && s.detached.is_none())
        };
        if action == "select" && inline && item.kind != "passkey" {
            // Shared handoffs normally have only a desktop tab. Create a
            // private viewer for the alias without sending its token over HTTP.
            self.local_viewer(r)?;
            let token = format!("panel-{}", new_key()?);
            self.st().dashboard.panels.push(Panel {
                owner: key.to_owned(),
                key: token.clone(),
                request: item.id,
                page: r.id.clone(),
                seen: Instant::now(),
                holding: false,
            });
            self.expire_panel(token.clone());
            return Ok(json!({"state":"inline", "panel":token}));
        }
        let queued = r.lock().verification.as_ref().filter(|v| v.queued).map(|v| v.id);
        if let Some(id) = queued {
            let opened = self.reveal_queued(r, id).await;
            return Ok(json!({"state": if opened { "opened" } else { "unavailable" }}));
        }
        let (isolated, tab) = {
            let s = r.lock();
            (s.isolated.is_some(), if s.isolated.is_some() { s.viewer_tab } else { s.tab_id })
        };
        let opened = if let Some(tab) = tab {
            self.bridge().op_in(&r.profile, "focus", json!({"tabId":tab})).await.is_ok()
        } else if isolated {
            // Chrome closed the viewer tab while its handoff was still alive.
            self.show_inner(r, false).await.is_ok()
        } else {
            false
        };
        Ok(json!({"state": if opened { "opened" } else { "unavailable" }}))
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
