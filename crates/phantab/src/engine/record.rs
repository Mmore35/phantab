//! One agent page and its mutable state.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use futures_util::future::{BoxFuture, Shared};
use phantab_cdp::{Browser, Page};
use phantab_window::NativeHandle;
use serde_json::Value;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::Engine;
use super::relay::Link;
use crate::bridge::{Profile, TabId};
use crate::signin::{Leftover, OnPage, Phase};
use crate::util::lock;

/// `r.detached`: why Chrome detached the page and who did it.
#[derive(Debug, Clone)]
pub(crate) struct Detached {
    pub message: String,
    pub at: Instant,
    /// The other extension's name, or `The other extension` for one that cannot be named; `None` when no
    /// other extension's frame was seen, and for a hand-off.
    pub name: Option<String>,
    /// A hand-off to the owner (`Engine::hand_to_owner`), which Chrome and other extensions had no part in.
    pub handoff: bool,
    /// `autofill menu` or `frame`.
    pub menu: &'static str,
}

pub(crate) type Recovery = Shared<BoxFuture<'static, Result<(), String>>>;

#[derive(Debug)]
pub(crate) struct Rec {
    pub id: String,
    /// The Chrome profile its tab is in (`bridge::USUAL` for the usual one and for an isolated page). A
    /// record never moves: every op on it goes through this profile's link.
    pub profile: Profile,
    /// Chrome's name for a profile other than the usual one (`Work`), else its folder; `describe` reports it
    /// as `profileName` beside the folder. `None` for the usual profile, so its pages read as they always did.
    pub profile_name: Option<String>,
    /// For the sign-in call, which holds the record (`crate::signin::SignInRecord`).
    pub engine: Weak<Engine>,
    st: Mutex<RecState>,
    /// Woken by each `detach`, so a failed call waits for the detach event rather than polling for it.
    pub detached_event: Notify,
}

#[allow(clippy::struct_excessive_bools, reason = "a page record's independent flags, one field each")]
pub(crate) struct RecState {
    pub page: Page,
    /// Bumped each time `page` is replaced, so a watch on the old page does not end the record.
    pub generation: u64,
    /// The relay route of a shared page; `None` for an isolated one.
    pub link: Option<Link>,
    pub isolated: Option<Arc<Browser>>,
    pub owner: String,
    pub owned: bool,
    pub mode: String,
    pub paused: bool,
    pub touched: Instant,
    pub dashboard_activity: Option<Instant>,
    /// Revoke a preview even if a short sensitive operation ends between two frames.
    pub watch_epoch: u64,
    pub agent_pointer: Option<(Instant, f64, f64, u64)>,
    /// When the focus last may have moved, until the next action has waited for a menu (`super::focus`). A
    /// new page counts: it may focus a field as it loads.
    pub focus_moved: Option<Instant>,
    /// Optional display grouping only. Never used for ownership, waits or site locking.
    pub initiative: Option<String>,
    pub detaches: u64,
    pub tab_id: Option<TabId>,
    pub window_id: Option<Value>,
    /// A hidden agent window this engine created (a truthy `nativeHandle`). True on every
    /// platform for a `shared-hidden` page; `native` is its OS handle where the OS hides it.
    pub workspace: bool,
    pub native: Option<NativeHandle>,
    /// The owner has seen this window: it closes with its page, never kept as a spare (`window::Spare`).
    pub shown_once: bool,
    pub orphaned: bool,
    pub handback: bool,
    pub viewer_token: Option<String>,
    pub viewer_tab: Option<TabId>,
    pub detached: Option<Detached>,
    /// Handed to the owner with the debugger detached (`Engine::hand_to_owner`, THREAT-MODEL SR-69): every
    /// read is refused until the hand-back re-attaches it. `detached` is set beside it.
    pub handed: bool,
    /// Where Phantab Live has a page that was handed to its owner.
    pub place: Place,
    /// The address the page had at its hand-off, once it was in Phantab Live: where the owner goes from there
    /// is theirs, so the agent is told this one until it has the page back (SR-69).
    pub handed_url: Option<String>,
    pub recovering: Option<Recovery>,
    pub recoveries: Vec<Instant>,
    /// Calls in flight on the page (`r.calls`): sending `true` aborts one.
    pub calls: HashMap<u64, watch::Sender<bool>>,
    pub next_call: u64,
    /// Identifies a successful ordinary reveal until handback, independently of check ids.
    pub reveal: Option<(u64, Instant)>,
    /// The reveal by which the owner took the page from its agent, in Live: it waits for their **Done**.
    pub taken: Option<u64>,
    pub task_note: Option<super::ops::HandoffNote>,
    pub closed: bool,
    pub sign_in: Option<Phase>,
    /// What an unconfirmed sign-in left for the re-blank: digests, never a value.
    pub sign_in_leftover: Option<Arc<Leftover>>,
    /// `r.signInAccount`: the account key a sign-in used, and when.
    pub sign_in_account: Option<(String, Instant)>,
    pub sign_in_blanking: bool,
    /// While a sign-up's password sits in the page: digests, never a value.
    pub sign_up_on_page: Option<Arc<OnPage>>,
    /// The individual viewer that most recently sent input, for this request.
    pub viewer_controller: Option<(u64, Instant)>,
    /// Viewer actions in the last second (SR-8).
    pub viewer_actions: VecDeque<Instant>,
    /// Viewer pointer moves in the last second, counted apart: a drag sends many.
    pub viewer_moves: VecDeque<Instant>,
    /// When the owner last sent the page input from a view (`super::fields`).
    pub owner_input: Option<Instant>,
    /// Where the owner's relayed pointer is held down, until its release arrives.
    pub pointer_held: Option<(f64, f64)>,
    /// The verification check on the page: live, or ended and not yet reported (`super::verify`).
    pub verification: Option<Verification>,
    /// The live watch of a hand-off armed with `wakeOn` (`super::handoff_wake`); taken when it ends.
    pub wake: Option<super::handoff_wake::Armed>,
    /// When this page last popped a check up for the owner by itself (the per-page rate limit).
    pub verify_history: VecDeque<Instant>,
    /// The page's turn at its site's sign-in or check, and its wait for another session's
    /// (`super::site_turn`).
    pub site_turn: Option<super::site_turn::Turn>,
    pub site_wait: Option<super::site_turn::SiteWait>,
    /// What `browser_emulate` set on the page, as the page list shows it (THREAT-MODEL SR-91); empty
    /// when none. A re-attach starts a new debugging session, which has none.
    pub emulation: serde_json::Map<String, Value>,
    /// The last follow snapshots' tokens and what each bound (`super::follow`).
    pub follows: VecDeque<super::follow::Follow>,
}

/// What kind of verification check a page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckKind {
    /// The whole page is the check: nothing else on it can be used until it clears.
    Wall,
    /// A check inside a form (a widget next to other content).
    Widget,
    /// Not a check: the site asked for the owner's passkey, which only he can give (a sign-in's
    /// `wall` / `passkey`). It goes through the same hand-off.
    Passkey,
}

/// Where a passkey hand-off started, to tell when the owner has given it: the page's address without
/// its fragment, and its passkey requests then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasskeyFrom {
    pub url: String,
    pub asks: phantab_cdp::PasskeyAsks,
}

/// Where a verification hand-off stands, as `verification.state` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckState {
    /// Found; nothing touches it while it gets the chance to clear by itself.
    Checking,
    /// Shown to the owner.
    WithOwner,
    /// The site rejected the check: Phantab reloads the page for a fresh one, on the same link (SR-102).
    Resetting,
    Cleared,
    /// The owner chose Skip.
    Declined,
    Expired,
    /// The page or site reached its automatic pop-up limit.
    Suspected,
    /// The site rejected the check once more after [`MAX_RESETS`](super::verify::MAX_RESETS) resets.
    Rejected,
}

impl CheckState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Checking => "checking",
            Self::WithOwner => "with-owner",
            Self::Resetting => "resetting",
            Self::Cleared => "cleared",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Suspected => "suspected",
            Self::Rejected => "rejected",
        }
    }

    pub fn live(self) -> bool {
        matches!(self, Self::Checking | Self::WithOwner | Self::Resetting)
    }
}

/// One verification hand-off on a record.
#[allow(clippy::struct_excessive_bools, reason = "independent facts about one hand-off, not a state machine")]
pub(crate) struct Verification {
    /// Tells a watcher its hand-off is still the record's current one.
    pub id: u64,
    pub kind: CheckKind,
    pub started: Instant,
    /// `started`, as an ISO time for the agent.
    pub since: String,
    /// Waiters (`browser_wait {verification:true}`) watch this.
    pub state: watch::Sender<CheckState>,
    /// An explicit request can arrive while the watcher is giving a wall time to clear.
    pub asked: watch::Sender<bool>,
    /// The owner already held the page, so its end leaves the page with him.
    pub prior_paused: bool,
    /// The check reached the owner through a window or the local queue.
    pub shown: bool,
    /// An additional page in a waiting initiative, available in a visible dashboard.
    pub queued: bool,
    /// Whether the pop-up's window ended up in front of the owner's others; `None` before it, or where the
    /// OS hook does not show windows.
    pub on_screen: Option<bool>,
    /// The site, for the refusal message and the per-site rate limit.
    pub origin: String,
    /// The remote viewer token, minted at the pop-up (`None` without `remoteViewer`).
    pub link_token: Option<String>,
    /// The wake token, minted with the link: it lets `phantab check-wait` learn when this check ends,
    /// and nothing else (no page content, no control). Never in a log.
    pub watch_token: Option<String>,
    /// The owner pressed Done and Phantab saw the page clear.
    pub owner_done: bool,
    /// The owner pressed Skip.
    pub declined: bool,
    /// For [`CheckKind::Passkey`]: where it started.
    pub passkey: Option<PasskeyFrom>,
    /// How often the site rejected the check and Phantab reloaded the page for a fresh one (SR-102).
    pub resets: u8,
    /// The site rejected it once more than Phantab resets: the view says so before the link dies.
    pub rejected: bool,
    /// It ended after a reset with the page still reading as a rejection: not reported as passed.
    pub still_rejected: bool,
    /// The document the last reset's reload is to replace: while the page still shows it, the reload has
    /// not arrived.
    pub replacing: Option<String>,
    /// The document the last reset's reload brought. Only this one may be reset again though Chrome calls
    /// its history entry `reload`.
    pub reset_to: Option<String>,
    /// When the last reset reloaded the page: its check may still be drawing.
    pub reset_at: Option<Instant>,
    /// The site's other sessions wait for it (`super::site_turn`): it is in front of the whole page, asks
    /// for the passkey, or is on a page that asks for a sign-in. A check in an ordinary form is not.
    pub holds: bool,
    /// It ended unanswered and its page was closed.
    pub closed_page: bool,
}

impl Verification {
    pub fn current(&self) -> CheckState {
        *self.state.borrow()
    }
}

impl std::fmt::Debug for Verification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the link token.
        f.debug_struct("Verification")
            .field("kind", &self.kind)
            .field("state", &self.current())
            .field("prior_paused", &self.prior_paused)
            .field("shown", &self.shown)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RecState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the viewer token.
        f.debug_struct("RecState")
            .field("mode", &self.mode)
            .field("owned", &self.owned)
            .field("paused", &self.paused)
            .field("tab_id", &self.tab_id)
            .field("detached", &self.detached.as_ref().map(|d| &d.message))
            .finish_non_exhaustive()
    }
}

/// The fields a new record starts with besides its page and owner (`fields` in `record()`).
#[derive(Debug, Default)]
pub(crate) struct Fields {
    pub profile: Profile,
    pub profile_name: Option<String>,
    pub owned: Option<bool>,
    pub mode: String,
    pub tab_id: Option<TabId>,
    pub window_id: Option<Value>,
    pub workspace: bool,
    pub native: Option<NativeHandle>,
    pub link: Option<Link>,
    pub isolated: Option<Arc<Browser>>,
}

/// Where a page that was handed to its owner is, as Phantab Live has it (SR-69).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Place {
    /// Live has not touched it since its hand-off.
    #[default]
    Unset,
    /// On its way into Live: the debugger goes back on it.
    Opening,
    Live,
    /// The owner chose Chrome for it, so no Live brings it over by itself.
    Chrome,
}

impl RecState {
    /// Handed to the owner and in their hands in Phantab Live, or on its way there: as much theirs as an
    /// ordinary tab, though the debugger is on it.
    pub fn in_live(&self) -> bool {
        matches!(self.place, Place::Opening | Place::Live)
    }

    /// The page is its agent's again, and nothing of the hand-off is left on it.
    pub fn give_back(&mut self) {
        self.paused = false;
        self.reveal = None;
        self.task_note = None;
        self.handback = false;
        self.viewer_controller = None;
        self.place = Place::Unset;
        self.handed_url = None;
    }

    /// The page's address as its agent may know it.
    pub fn agent_url(&self) -> String {
        self.handed_url.clone().unwrap_or_else(|| self.page.url())
    }
}

impl Rec {
    pub fn new(id: String, engine: Weak<Engine>, page: Page, owner: String, f: Fields) -> Self {
        Self {
            id,
            profile: f.profile,
            profile_name: f.profile_name,
            engine,
            detached_event: Notify::new(),
            st: Mutex::new(RecState {
                page,
                generation: 0,
                link: f.link,
                isolated: f.isolated,
                owner,
                owned: f.owned.unwrap_or(true),
                mode: f.mode,
                paused: false,
                touched: Instant::now(),
                dashboard_activity: Some(Instant::now()),
                watch_epoch: 0,
                agent_pointer: None,
                focus_moved: Some(Instant::now()),
                initiative: None,
                detaches: 0,
                tab_id: f.tab_id,
                window_id: f.window_id,
                workspace: f.workspace,
                native: f.native,
                shown_once: false,
                orphaned: false,
                handback: false,
                viewer_token: None,
                viewer_tab: None,
                detached: None,
                handed: false,
                place: Place::Unset,
                handed_url: None,
                recovering: None,
                recoveries: Vec::new(),
                calls: HashMap::new(),
                next_call: 0,
                reveal: None,
                taken: None,
                task_note: None,
                closed: false,
                sign_in: None,
                sign_in_leftover: None,
                sign_in_account: None,
                sign_in_blanking: false,
                sign_up_on_page: None,
                viewer_controller: None,
                viewer_actions: VecDeque::new(),
                viewer_moves: VecDeque::new(),
                owner_input: None,
                pointer_held: None,
                verification: None,
                wake: None,
                verify_history: VecDeque::new(),
                site_turn: None,
                site_wait: None,
                emulation: serde_json::Map::new(),
                follows: VecDeque::new(),
            }),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, RecState> {
        lock(&self.st)
    }

    pub fn page(&self) -> Page {
        self.lock().page.clone()
    }

    pub fn is_isolated(&self) -> bool {
        self.lock().isolated.is_some()
    }

    /// `hiddenWorkspace(r)`: an agent window nobody can see.
    pub fn hidden_workspace(&self) -> bool {
        let s = self.lock();
        s.owned && s.workspace && !s.paused
    }

    /// In a phantab-made window, shown or not.
    pub fn workspace(&self) -> bool {
        self.lock().workspace
    }
}
