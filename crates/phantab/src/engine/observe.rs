//! Read-only previews of recently active agent work. A dashboard key is never a
//! viewer key. Only a separate, explicit takeover enters the usual show path.
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use super::cast::{REARM_AFTER, View, chunk};
use super::handoff_wake::website_origin;
use super::record::{Place, Rec};
use super::{Engine, EngineError, EngineResult};
use crate::bridge::TabId;

pub(super) struct Active {
    id: String,
    group: u64,
    site: String,
    age: u64,
    tab: Option<TabId>,
    pointer: Option<(f64, f64)>,
    /// What keeps the page's picture private, for the owner to read in its place.
    private: Option<&'static str>,
}

impl Active {
    pub(super) fn card(&self, agent: &str) -> Value {
        json!({"id":self.id, "site":self.site, "seconds":self.age, "agent":agent, "group":format!("{:016x}",self.group), "preview":self.tab.is_some(), "private":self.private})
    }
}

/// How long after its last action an agent's page stays on Phantab Live. An agent thinks for minutes
/// between two actions, and a tile that comes and goes with that is hard to follow.
const RECENT: Duration = Duration::from_mins(5);

pub(super) struct Subscription {
    owner: String,
    id: String,
    over: Notify,
}

/// Previews one session or device reads at once. One more ends its oldest: a phone that reloads or loses
/// its network can leave the old ones open unread, and they must not keep the new ones out.
const PREVIEWS: usize = 8;

/// The longest a preview of a page that holds still goes without asking for its picture again.
const ASK_AT_LEAST_EVERY: Duration = Duration::from_secs(30);

fn ended() -> EngineError {
    EngineError("Preview unavailable.".into())
}

impl Engine {
    /// A page that may be watched and taken over: [`Self::recent_page`] without the private ones.
    pub(super) fn active_page(&self, r: &Rec, labels: &RandomState) -> Option<Active> {
        self.recent_page(r, labels).filter(|a| a.private.is_none())
    }

    // Neither get() nor a screenshot sweep belongs here. Observing cannot make
    // a page active, change a page or reattach an abandoned debugger.
    pub(super) fn recent_page(&self, r: &Rec, labels: &RandomState) -> Option<Active> {
        if self.echo_marked(r) {
            return None;
        }
        let s = r.lock();
        let age = s.dashboard_activity?.elapsed();
        if age >= RECENT
            || !s.owned
            || s.closed
            || s.orphaned
            || s.paused
            || s.handed
            || s.mode == "existing-tab"
            || s.detached.is_some()
            || s.recovering.is_some()
        {
            return None;
        }
        let private = if s.sign_in.is_some()
            || s.sign_in_leftover.is_some()
            || s.sign_in_blanking
            || s.sign_up_on_page.is_some()
        {
            Some("signing in")
        } else if s.verification.as_ref().is_some_and(|v| v.current().live()) {
            Some("checking")
        } else {
            None
        };
        let site = website_origin(&s.page.url())?;
        let id = labels.hash_one((&r.id, &s.owner, &site, s.generation, s.watch_epoch, s.tab_id));
        let tab = s.tab_id.filter(|_| {
            private.is_none() && s.workspace && s.mode == "shared-hidden" && s.isolated.is_none()
        });
        let pointer = s.agent_pointer.and_then(|(when, x, y, epoch)| {
            (epoch == s.watch_epoch
                && when.elapsed() < Duration::from_millis(1500)
                && (0.0..=1.0).contains(&x)
                && (0.0..=1.0).contains(&y))
            .then_some((x, y))
        });
        Some(Active {
            id: format!("work-{id:016x}"),
            group: labels.hash_one(&s.owner),
            site,
            age: age.as_secs(),
            tab,
            pointer,
            private,
        })
    }

    fn lookup_work(&self, key: &str, id: &str) -> Option<Arc<Rec>> {
        let (records, labels) = {
            let st = self.st();
            if !st.dashboard.accepts(key) {
                return None;
            }
            (st.records.clone(), st.dashboard.labels.clone())
        };
        records.into_iter().find(|r| self.active_page(r, &labels).is_some_and(|a| a.id == id))
    }

    pub(super) async fn take_control(&self, key: &str, id: &str) -> EngineResult {
        // Finish the transition even when a browser cancels its HTTP request.
        let engine = self.arc().ok_or_else(ended)?;
        let Some(page) = self.lookup_work(key, id).map(|r| r.id.clone()) else {
            return Ok(json!({"state":"ended"}));
        };
        let (key, id) = (key.to_owned(), id.to_owned());
        tokio::spawn(async move {
            engine
                .setup
                .serializer
                .owner(&page, async {
                    let Some(r) = engine.lookup_work(&key, &id) else { return json!({"state":"ended"}) };
                    let paired = key.starts_with("device-");
                    let owner = r.lock().owner.clone();
                    let shown = engine.show_for(&owner, &json!({"pageId":r.id}), paired).await;
                    let mut reads = HashMap::new();
                    if shown.is_ok() {
                        let mut s = r.lock();
                        s.taken = s.reveal.map(|(serial, _)| serial);
                        if paired {
                            // From here on its agent reads none of it, nor learns where the owner goes.
                            s.handed_url = Some(s.page.url());
                            s.place = Place::Live;
                            reads = std::mem::take(&mut s.calls);
                        } else if s.handed {
                            // The owner is told it is theirs in Chrome, so it stays there.
                            s.place = Place::Chrome;
                        }
                    }
                    if shown.is_ok() && paired {
                        // Nor does a wait or a trace it left running.
                        for (_, read) in reads {
                            let _ = read.send(true);
                        }
                        engine.stop_trace_of(&r.id).await;
                        return engine
                            .taken_panel(&key, &r)
                            .unwrap_or_else(|_| json!({"state":"unavailable"}));
                    }
                    json!({"state": if shown.is_ok() { "opened" } else { "unavailable" }})
                })
                .await
        })
        .await
        .map_err(|_| ended())
    }

    pub(super) async fn observe(
        &self,
        key: &str,
        id: &str,
        expanded: bool,
    ) -> EngineResult<mpsc::Receiver<Bytes>> {
        let r = self.lookup_work(key, id).ok_or_else(ended)?;
        let sub = Arc::new(Subscription { owner: key.to_owned(), id: id.to_owned(), over: Notify::new() });
        let labels = {
            let mut st = self.st();
            let live = &mut st.dashboard;
            if !live.accepts(key) {
                return Err(ended());
            }
            live.previews.retain(|w| w.strong_count() > 0);
            let mine: Vec<_> =
                live.previews.iter().filter_map(Weak::upgrade).filter(|p| p.owner == key).collect();
            for old in mine.iter().take((mine.len() + 1).saturating_sub(PREVIEWS)) {
                old.over.notify_one();
            }
            live.previews.push(Arc::downgrade(&sub));
            live.labels.clone()
        };
        let tab =
            self.active_page(&r, &labels).filter(|p| p.id == id).and_then(|p| p.tab).ok_or_else(ended)?;
        // Outside the queue: a preview changes nothing in the page, and the agent's call it would wait for
        // is often the very page load the owner wants to see. Each picture is checked again as it goes out.
        let view = tokio::time::timeout(
            Duration::from_secs(2),
            self.preview_cast(&r.profile, tab, !expanded, labels.hash_one(id)),
        )
        .await
        .map_err(|_| ended())??;
        let (tx, rx) = mpsc::channel(1);
        let engine = self.arc().ok_or_else(ended)?;
        let key = key.to_owned();
        tokio::spawn(async move {
            tokio::select! {
                () = sub.over.notified() => {}
                () = view.over() => {}
                () = engine.preview_loop(&key, &r, &sub, &view, tx) => {}
            }
        });
        Ok(rx)
    }

    async fn preview_loop(
        &self,
        key: &str,
        r: &Arc<Rec>,
        sub: &Subscription,
        view: &View,
        tx: mpsc::Sender<Bytes>,
    ) {
        let mut frames = view.frames();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last = Instant::now();
        let mut pointer = None;
        let mut pending = false;
        // The last picture sent, and when one last came or was asked for.
        let mut shown: Option<Bytes> = None;
        let mut asked = Instant::now();
        let mut ask_after = REARM_AFTER;
        let mut age = 0;
        loop {
            let changed = tokio::select! {
                () = tx.closed() => return,
                result = frames.changed() => {
                    if result.is_err() { return; }
                    asked = Instant::now();
                    true
                }
                _ = tick.tick() => false,
            };
            let labels = {
                let st = self.st();
                if !st.dashboard.accepts(key) {
                    return;
                }
                st.dashboard.labels.clone()
            };
            if !self.alive(r) {
                return;
            }
            let Some(active) = self.active_page(r, &labels).filter(|a| a.id == sub.id) else { return };
            // On a page that stopped changing, nothing else brings a picture Chrome did not send: without
            // this, the preview stays empty or shows the page before its last change. Ever less often until
            // the page changes or the agent acts.
            if active.age < age || active.pointer.is_some_and(|p| pointer != Some(p)) {
                ask_after = REARM_AFTER;
            }
            age = active.age;
            if asked.elapsed() >= ask_after {
                asked = Instant::now();
                ask_after = (ask_after * 2).min(ASK_AT_LEAST_EVERY);
                tokio::select! {
                    () = tx.closed() => return,
                    () = self.ask_again(r, view, || {
                        self.active_page(r, &labels).is_some_and(|a| a.id == sub.id)
                    }) => {}
                }
                // The page may have gone private meanwhile: nothing goes out before it is checked again.
                continue;
            }
            // If the socket falls behind, retry the newest frame on the next tick.
            // The page may stop painting immediately after a change.
            pending |= changed;
            if !pending && pointer == active.pointer && last.elapsed() < Duration::from_secs(2) {
                continue;
            }
            let Ok(room) = tx.try_reserve() else {
                if last.elapsed() >= Duration::from_secs(5) {
                    return;
                }
                continue;
            };
            let frame = if pending { frames.borrow_and_update().clone() } else { None };
            pending = false;
            // Asked again, a still page answers with the picture the reader already has.
            let jpeg = frame.map(|f| f.jpeg.clone()).filter(|jpeg| shown.as_ref() != Some(jpeg));
            if jpeg.is_none() && pointer == active.pointer && last.elapsed() < Duration::from_secs(2) {
                continue;
            }
            pointer = active.pointer;
            let info = json!({"kind":"preview","id":sub.id,"pointer":pointer});
            let Some(packet) = chunk(&info, jpeg.as_deref().unwrap_or_default()) else { return };
            if jpeg.is_some() {
                shown = jpeg;
                ask_after = REARM_AFTER;
            }
            room.send(packet);
            last = Instant::now();
        }
    }
}
