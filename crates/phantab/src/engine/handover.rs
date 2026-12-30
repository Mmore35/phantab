//! A service handing its pages to the next one: the restart an update takes, with no agent losing its
//! page (docs/ARCHITECTURE.md, Handover).
//!
//! The service that goes ([`Engine::handover_out`]) refuses while anything lives only in its memory
//! that the next one could not carry on: an owner holding a page the debugger is still attached to, a
//! hand-off's wake watch, a sign-in or sign-up, a verification hand-off, an isolated page, a trace, a
//! call in flight, or a secret a site showed back while pages remain (redaction keeps the value itself,
//! which is never written down). A page handed to its owner with the debugger detached (THREAT-MODEL
//! SR-69) is carried: the next service holds it for them, unattached, until they give it back. Otherwise
//! it closes its spare window, tells each linked profile's extension that the link's drop is a
//! handover, and writes `handover.json` in the runtime folder: each record's ID, owner, tab, window and
//! flags (a held page's address at its hand-off too, which the agent could already read), the tab marks
//! (THREAT-MODEL SR-90) and how long ago each client was last seen. No token, no page content. The
//! service then exits without closing its pages, and the extension keeps their tabs attached and their
//! hidden windows open for up to [`WAIT`].
//!
//! The next service, whoever starts it, reads and deletes the file at start ([`Engine::take_handover`])
//! when it is fresh, and on each profile's link adopts its pages: the same IDs, tabs and windows, hidden
//! ones re-hidden and kept rendering. A page its owner holds is not attached: the next service only
//! checks its tab is still there, and attaches it at the hand-back, as the going one would have. It then
//! tells the extension the handover is done, which cleans up
//! what was not taken back. A call that comes in meanwhile waits for that, for at most [`WAIT`]; a profile
//! whose link has not come back by then loses its pages, as after any dropped link.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use phantab_window::{HideStrategy, NativeHandle};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use phantab_cdp::{Page, PageOptions};

use super::Engine;
use super::marks::TabMark;
use super::record::{Detached, Fields, Place, Rec, RecState};
use crate::bridge::{Profile, TabId};
use crate::engine_api::{EngineError, EngineResult};

/// The file the going service leaves in the runtime folder.
pub(crate) const FILE: &str = "handover.json";
/// The longest the extension keeps a dropped link's tabs, and the next service waits for a profile.
pub(crate) const WAIT: Duration = Duration::from_secs(60);
/// A file older than this is a crash's leftover, not a handover: the extension has cleaned up by then.
const FRESH: Duration = Duration::from_secs(120);
/// The file's layout: 2 when a record is held by its owner ([`SavedRec::held`]), which a service from
/// before that does not read, so it takes nothing rather than attach a page its owner holds; else 1, which
/// every service reads. Another is not read.
const FORMAT: u64 = 2;
/// The layout with no held record.
const FORMAT_PLAIN: u64 = 1;

/// `handover.json`.
#[derive(Debug, Serialize, Deserialize)]
struct Saved {
    format: u64,
    written_ms: u64,
    version: String,
    records: Vec<SavedRec>,
    /// Client ID and how long ago it was last seen (ms), so each keeps the rest of its grace.
    clients: Vec<(String, u64)>,
    /// Shared tabs a script ran on: (profile, tab).
    script_marks: Vec<(String, TabId)>,
    /// Documents a password was filled into: (profile, tab, `timeOrigin`).
    fill_marks: Vec<(String, TabId, u64)>,
    /// Shared tabs whose screenshots are refused: (profile, tab).
    echo_marks: Vec<(String, TabId)>,
}

/// One record, as the next service rebuilds it.
#[allow(clippy::struct_excessive_bools, reason = "the record's flags, one field each")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SavedRec {
    id: String,
    profile: String,
    profile_name: Option<String>,
    owner: String,
    owned: bool,
    mode: String,
    tab_id: TabId,
    window_id: Option<Value>,
    workspace: bool,
    native: Option<i64>,
    shown_once: bool,
    orphaned: bool,
    /// Set when the page is with its owner with no debugger attached (SR-69): the next service does not
    /// attach it, and holds it paused for them until their hand-back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    held: Option<Held>,
}

/// A record its owner holds, as handed over.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Held {
    /// The owner already said they are done (`r.handback`); the agent's resume is still to come.
    handback: bool,
    /// The address the page had when it was handed to the owner, which is all the going service knew of
    /// it: where the owner went since is theirs (SR-69), so the next service never asks the tab for it.
    #[serde(default)]
    url: String,
    /// The owner chose Chrome for it, so no Live brings it over by itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    chrome: bool,
}

/// What the next service has yet to take back.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    records: HashMap<Profile, Vec<SavedRec>>,
    until: Option<tokio::time::Instant>,
}

impl Pending {
    /// Whether a handover's pages are still being waited for.
    pub(crate) fn waiting(&self) -> bool {
        self.until.is_some()
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether the page is with its owner with no debugger attached (SR-69), so the next service can hold it
/// for them as it is: no route, no call, no viewer, a tab. A page the owner holds with the debugger still
/// attached (a passkey hand-off, a remote viewer, a check the quiet read cannot see) is not: its session
/// would end with this service.
fn held(s: &RecState) -> bool {
    s.handed && s.paused && s.isolated.is_none() && s.tab_id.is_some() && s.viewer_token.is_none()
}

/// Why a handover is refused now, if it is.
fn refusal(r: &Rec) -> Option<&'static str> {
    let s = r.lock();
    if s.isolated.is_some() {
        return Some("an isolated page runs in a browser of the service's own");
    }
    // A page with its owner is paused, and handed when detached (SR-69); checked on all three so a
    // hand-back that clears `paused` first still keeps it out unless it is wholly with its owner.
    if (s.paused || s.handback || s.handed) && !held(&s) {
        return Some("the owner holds a page");
    }
    // The wake watch reads the page through this service's extension link and wakes its waiter; neither
    // crosses. It ends within its expiry.
    if s.wake.is_some() {
        return Some("a hand-off's wake watch is running on a page");
    }
    if s.sign_in.is_some()
        || s.sign_in_blanking
        || s.sign_up_on_page.is_some()
        || s.sign_in_leftover.is_some()
    {
        return Some("a sign-in or sign-up is on a page");
    }
    if s.verification.as_ref().is_some_and(|v| v.current().live()) {
        return Some("a verification hand-off is on a page");
    }
    if !s.calls.is_empty() || s.recovering.is_some() {
        return Some("a call is still running on a page");
    }
    None
}

/// The record IDs a handover takes: phantab's own UUIDs, nothing else.
fn is_record_id(id: &str) -> bool {
    id.len() == 36 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

impl Engine {
    fn handover_path(&self) -> PathBuf {
        self.setup.runtime.join(FILE)
    }

    /// The going service's half. `clients`: each client ID and how long ago it was last seen.
    pub(crate) async fn handover_out(&self, clients: Vec<(String, Duration)>) -> EngineResult {
        let records = self.st().records.clone();
        // A held page's window is shown, so the extension marks it shown and keeps it through the handover;
        // a hidden one it would close with the agent's windows.
        for r in &records {
            let is_held = held(&r.lock());
            if is_held && self.reads_hidden(r).await {
                return Err(EngineError(
                    "Handover refused: a page with its owner is in a hidden window. Retry once it is over, or close the page."
                        .to_owned(),
                ));
            }
        }
        {
            let mut st = self.st();
            let why = if let Some(why) = records.iter().find_map(|r| refusal(r)) {
                Some(why)
            } else if st.checks.values().any(|c| c.reload.deadline().is_some()) {
                Some("the phantab bridge is reloading to run this version")
            } else if st.closing() {
                Some("Chrome is closing for the restart its owner asked for, and this service opens it again")
            } else if st.trace.is_some() {
                Some("a trace is running")
            } else if !st.creating.is_empty() {
                Some("a page is being opened")
            } else if !st.echoes.is_empty() && !records.is_empty() {
                Some(
                    "a sign-in saw a site show a secret back, and redacting it needs the value, which only this service holds",
                )
            } else {
                None
            };
            if let Some(why) = why {
                return Err(EngineError(format!(
                    "Handover refused: {why}. Retry once it is over, or close the page."
                )));
            }
            // From this look on no bridge reload starts (`reload`); a refusal below lets them again.
            st.handing = true;
        }
        let result = self.hand_over_pages(records, clients).await;
        self.st().handing = false;
        result
    }

    /// [`Engine::handover_out`] once nothing refuses it.
    async fn hand_over_pages(
        &self,
        records: Vec<Arc<Rec>>,
        clients: Vec<(String, Duration)>,
    ) -> EngineResult {
        self.close_spare(|_| true).await;
        let mut armed: Vec<Profile> = Vec::new();
        for r in &records {
            if armed.contains(&r.profile) {
                continue;
            }
            let ms = u64::try_from(WAIT.as_millis()).unwrap_or(u64::MAX);
            if let Err(e) = self.bridge().op_in(&r.profile, "handover", json!({ "ms": ms })).await {
                for p in &armed {
                    let _ = self.bridge().op_in(p, "handoverDone", json!({})).await;
                }
                let e = e.to_string();
                return Err(EngineError(if e.contains("Unknown bridge operation") {
                    "Handover refused: the phantab bridge code Chrome runs is from before handovers, so its agent pages cannot be passed on. The handover goes ahead once they are closed, and the next service reloads the bridge itself.".to_owned()
                } else {
                    format!("Handover refused: the extension did not take it ({e}).")
                }));
            }
            armed.push(r.profile.clone());
        }
        let saved = self.saved(&records, clients);
        let count = saved.records.len();
        if let Err(e) = write_private(&self.handover_path(), &saved) {
            for p in &armed {
                let _ = self.bridge().op_in(p, "handoverDone", json!({})).await;
            }
            return Err(EngineError(format!("Handover refused: writing {FILE} failed ({e}).")));
        }
        self.handed.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(json!({ "handedOver": count }))
    }

    fn saved(&self, records: &[Arc<Rec>], clients: Vec<(String, Duration)>) -> Saved {
        let shared = |m: &TabMark| match m {
            TabMark::Tab(p, t) => Some((p.to_string(), *t)),
            TabMark::Page(_) => None,
        };
        let records: Vec<SavedRec> = records
            .iter()
            .filter_map(|r| {
                let s = r.lock();
                Some(SavedRec {
                    id: r.id.clone(),
                    profile: r.profile.to_string(),
                    profile_name: r.profile_name.clone(),
                    owner: s.owner.clone(),
                    owned: s.owned,
                    mode: s.mode.clone(),
                    tab_id: s.tab_id?,
                    window_id: s.window_id.clone(),
                    workspace: s.workspace,
                    native: s.native.map(|h| h.0),
                    shown_once: s.shown_once,
                    orphaned: s.orphaned,
                    // Cut as every report of it is: a page can grow its hash to megabytes.
                    held: held(&s).then(|| Held {
                        handback: s.handback,
                        url: super::report_url(&s.agent_url()),
                        chrome: s.place == Place::Chrome,
                    }),
                })
            })
            .collect();
        let st = self.st();
        Saved {
            format: if records.iter().any(|r| r.held.is_some()) { FORMAT } else { FORMAT_PLAIN },
            written_ms: now_ms(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            records,
            clients: clients
                .into_iter()
                .map(|(c, age)| (c, u64::try_from(age.as_millis()).unwrap_or(u64::MAX)))
                .collect(),
            script_marks: st.script_marks.iter().filter_map(shared).collect(),
            fill_marks: st
                .fill_marks
                .iter()
                .filter_map(|(m, origin)| shared(m).map(|(p, t)| (p, t, *origin)))
                .collect(),
            echo_marks: st.echo_marks.iter().filter_map(shared).collect(),
        }
    }

    /// The next service's start: reads and deletes a fresh `handover.json`, keeps its marks, and holds
    /// its records until their profiles link. Returns the clients to seed, with how long ago each was
    /// seen.
    pub(crate) fn take_handover(&self) -> Vec<(String, Duration)> {
        let path = self.handover_path();
        let Ok(bytes) = std::fs::read(&path) else { return Vec::new() };
        let _ = std::fs::remove_file(&path);
        let saved = match serde_json::from_slice::<Saved>(&bytes) {
            Ok(s) if (FORMAT_PLAIN..=FORMAT).contains(&s.format) => s,
            _ => {
                tracing::warn!("{FILE} unreadable; not taken");
                return Vec::new();
            }
        };
        let age = Duration::from_millis(now_ms().saturating_sub(saved.written_ms));
        if age > FRESH || saved.written_ms > now_ms() + 5_000 {
            tracing::warn!(
                age_ms = u64::try_from(age.as_millis()).unwrap_or(u64::MAX),
                "{FILE} is stale; not taken"
            );
            return Vec::new();
        }
        let tab = |(p, t): (String, TabId)| TabMark::Tab(Profile::from(p), t);
        let mut pending = Pending::default();
        for r in saved.records.into_iter().filter(|r| is_record_id(&r.id)) {
            pending.records.entry(Profile::from(r.profile.as_str())).or_default().push(r);
        }
        let waiting = !pending.records.is_empty();
        {
            let mut st = self.st();
            st.script_marks.extend(saved.script_marks.into_iter().map(tab));
            st.fill_marks.extend(saved.fill_marks.into_iter().map(|(p, t, o)| (tab((p, t)), o)));
            st.echo_marks.extend(saved.echo_marks.into_iter().map(tab));
            if waiting {
                pending.until = Some(tokio::time::Instant::now() + WAIT);
                st.pending = pending;
            }
        }
        tracing::info!(from = %saved.version, "taking over a handover");
        if waiting {
            self.restoring.send_replace(true);
            let me = self.me.clone();
            tokio::spawn(async move {
                tokio::time::sleep(WAIT).await;
                if let Some(engine) = me.upgrade() {
                    engine.handover_expired();
                }
            });
        }
        saved.clients.into_iter().map(|(c, ms)| (c, Duration::from_millis(ms).saturating_add(age))).collect()
    }

    /// The wait is over: profiles that did not link lose their pages.
    fn handover_expired(&self) {
        let left = std::mem::take(&mut self.st().pending.records);
        if !left.is_empty() {
            tracing::warn!(
                profiles = left.len(),
                "handover: a profile did not link in time; its pages ended"
            );
        }
        self.st().pending.until = None;
        self.restoring.send_replace(false);
    }

    /// `profile` linked: adopts its handed-over pages, then tells the extension the handover is done.
    pub(crate) fn on_link_restore(&self, profile: &Profile) {
        let Some(saved) = self.st().pending.records.remove(profile) else { return };
        let Some(engine) = self.arc() else { return };
        let profile = profile.clone();
        tokio::spawn(async move {
            for s in saved {
                let id = s.id.clone();
                if let Err(e) = engine.restore_one(&profile, s).await {
                    tracing::warn!(page = %id, error = %e.0, "handover: page not taken back");
                }
            }
            let _ = engine.bridge().op_in(&profile, "handoverDone", json!({})).await;
            let done = {
                let mut st = engine.st();
                if st.pending.records.is_empty() {
                    st.pending.until = None;
                }
                st.pending.until.is_none()
            };
            if done {
                engine.restoring.send_replace(false);
            }
        });
    }

    async fn restore_one(&self, profile: &Profile, s: SavedRec) -> EngineResult<()> {
        if let Some(held) = s.held.clone() {
            return self.restore_held(profile, s, held).await;
        }
        let linked = self.page_for(profile, s.tab_id, s.workspace).await?;
        let native = s.native.map(NativeHandle);
        // As `hidden_workspace`: a page its owner holds comes back through `restore_held`.
        if s.owned && s.workspace {
            // The screencast that keeps a hidden window rendering ended with the old session.
            let _ = self.bridge().op_in(profile, "keepRendering", json!({ "tabId": s.tab_id })).await;
            if let Err(e) = Self::prepare(&linked.page).await {
                self.close_link(&linked.link);
                return Err(e);
            }
            // The old service's hook kept the window hidden; this one's takes over.
            if let (HideStrategy::OsHook, Some(handle)) = (self.strategy(), native) {
                let kept = self.windows.keep_hidden(handle, true).await;
                let hidden = self.windows.hide(handle).await;
                if let Err(e) = kept.and(hidden) {
                    tracing::warn!(error = %e, "handover: re-hiding a window failed");
                }
            }
        }
        let page = linked.page.clone();
        let r = Arc::new(Rec::new(
            s.id,
            self.me.clone(),
            linked.page,
            s.owner,
            Fields {
                profile: profile.clone(),
                profile_name: s.profile_name,
                owned: Some(s.owned),
                mode: s.mode,
                tab_id: Some(s.tab_id),
                window_id: s.window_id,
                workspace: s.workspace,
                native,
                link: Some(linked.link),
                isolated: None,
            },
        ));
        {
            let mut st = r.lock();
            st.shown_once = s.shown_once;
            st.orphaned = s.orphaned;
            // Restoring a record isn't new browser work.
            st.dashboard_activity = None;
        }
        self.st().records.push(Arc::clone(&r));
        self.watch(&r, &page, 0);
        Ok(())
    }

    /// A page its owner holds, taken back as they have it: no debugger, paused, handed (SR-69). Their
    /// hand-back re-attaches it (`hand_back`), as the going service would have. A tab they closed while no
    /// service was linked is not taken back. The page keeps the address it had at the hand-off, and its
    /// site lease under `siteLock: exclusive`, as on the going service.
    async fn restore_held(&self, profile: &Profile, s: SavedRec, held: Held) -> EngineResult<()> {
        // Only whether the tab is there: its address now is the owner's to know.
        self.bridge().op_in(profile, "tab", json!({ "tabId": s.tab_id })).await?;
        let r = Arc::new(Rec::new(
            s.id,
            self.me.clone(),
            Page::unattached(&held.url, PageOptions::default()),
            s.owner,
            Fields {
                profile: profile.clone(),
                profile_name: s.profile_name,
                owned: Some(s.owned),
                mode: s.mode,
                tab_id: Some(s.tab_id),
                window_id: s.window_id,
                workspace: s.workspace,
                native: s.native.map(NativeHandle),
                link: None,
                isolated: None,
            },
        ));
        {
            let mut st = r.lock();
            st.shown_once = s.shown_once;
            st.orphaned = s.orphaned;
            st.paused = true;
            st.handed = true;
            if held.chrome {
                st.place = Place::Chrome;
            }
            // Rebuild the waiting row from the hold. No task note or key crosses a restart.
            st.reveal = Some((0, tokio::time::Instant::now()));
            // Nobody wrote down whether the owner took it, so Live does not hand it back by itself.
            st.taken = Some(0);
            st.handback = held.handback;
            st.detached = Some(Detached {
                message: super::recover::HANDED_BACK.to_owned(),
                at: tokio::time::Instant::now(),
                name: None,
                handoff: true,
                menu: "frame",
            });
        }
        // No watch: the page has no session to end. A tab closed from here on ends the record as any does.
        self.st().records.push(Arc::clone(&r));
        // A page handed to its owner holds its site (GUARDRAILS), as `show` locked it on the going service.
        if let Err(e) = self.lock_site(&r, None) {
            tracing::warn!(page = %r.id, error = %e.0, "handover: a held page's site lease was not taken back");
        }
        Ok(())
    }

    /// Until the pages of a handover are taken back, or [`WAIT`] is over.
    pub(crate) async fn restored(&self) {
        let mut rx = self.restoring.subscribe();
        let until = self.st().pending.until;
        let Some(until) = until else { return };
        let _ = tokio::time::timeout_at(until, rx.wait_for(|busy| !*busy)).await;
    }
}

/// Writes `saved` to `path` through a fresh temp file and a rename, owner-only (mode 0600 on unix, the
/// runtime folder's owner-only DACL on Windows), as the endpoint is (THREAT-MODEL SR-11).
fn write_private(path: &Path, saved: &Saved) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&serde_json::to_vec(saved).map_err(std::io::Error::other)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_ids_are_uuids_only() {
        assert!(is_record_id("0f8e3c1a-2b4d-4e6f-8a9b-0c1d2e3f4a5b"));
        assert!(!is_record_id("../../x"));
        assert!(!is_record_id(""));
    }

    #[test]
    fn the_file_holds_no_token_field() {
        let saved = Saved {
            format: FORMAT,
            written_ms: 1,
            version: "0".into(),
            records: vec![],
            clients: vec![("session:a".into(), 5)],
            script_marks: vec![("Default".into(), 7)],
            fill_marks: vec![],
            echo_marks: vec![],
        };
        let text = serde_json::to_string(&saved).unwrap();
        assert!(!text.contains("token"));
        let back: Saved = serde_json::from_str(&text).unwrap();
        assert_eq!(back.script_marks, vec![("Default".to_owned(), 7)]);
    }
}
