//! The local owner's request list. Polling reads cached records only, outside the
//! browser queue. Only an explicit selection can focus a window.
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
    labels: RandomState,
    launch: Option<(String, Instant)>,
    session: Option<(String, Instant)>,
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

fn denied() -> EngineError {
    EngineError("Open Phantab Live again.".into())
}

impl Access {
    fn exchange(&mut self, key: &str) -> EngineResult {
        if !valid(self.launch.as_ref(), key, Duration::from_secs(60)) {
            return Err(denied());
        }
        let session = new_key()?;
        self.launch = None;
        self.session = Some((session.clone(), Instant::now()));
        Ok(json!({"session": session}))
    }

    fn accepts(&self, key: &str) -> bool {
        valid(self.session.as_ref(), key, Duration::from_hours(8))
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
            return self.st().dashboard.exchange(key);
        }
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        match action {
            "list" => Ok(self.dashboard_list()),
            "focus" => self.setup.serializer.run(self.focus_request(key, request)).await,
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
                    // Never call get() here: that would refresh the activity we measure.
                    let Some(at) = s.dashboard_activity else { continue };
                    let age = at.elapsed().as_secs();
                    if age < 90
                        && !s.orphaned
                        && s.detached.is_none()
                        && s.sign_in.is_none()
                        && !s.sign_in_blanking
                        && s.sign_up_on_page.is_none()
                        && let Some(site) = website_origin(&s.page.url())
                    {
                        active.push(json!({"agent":agent,"site":site,"seconds":age}));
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
        let (mut item, url, local) = {
            let mut s = r.lock();
            if s.closed || !s.owned || !s.paused || s.handback || s.mode == "existing-tab" {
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

    async fn focus_request(&self, key: &str, request: &str) -> EngineResult {
        // The check can end or be replaced while this click waits in the window queue.
        if !self.st().dashboard.accepts(key) {
            return Err(denied());
        }
        let records = self.st().records.clone();
        let Some(r) = records.iter().find(|r| self.pending_request(r).is_some_and(|p| p.id == request))
        else {
            return Ok(json!({"state":"ended"}));
        };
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
