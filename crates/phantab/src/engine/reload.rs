//! A bridge whose code Chrome has not reloaded (`staleBridge`) is reloaded by phantab, so an update is in
//! use without the owner. Chrome can keep running an old worker under new files, across its own restarts
//! too (Chrome 158 ran the worker of 0.6.2 under the files of 0.6.8, and passkeys were refused), and only a
//! reload makes it read them. The engine opens the bridge's own `reload.html` in a hidden window: a page of
//! the files on disk, so any bridge version can be sent to it with the `createWindow` op every bridge has,
//! and its script calls `chrome.runtime.reload()`. Only when:
//! - Developer mode is on at `chrome://extensions` in that profile ([`bridge::developer_mode`]): with it
//!   off, Chrome 158 turns an unpacked extension off when it reloads, and only the owner turns it back on;
//! - the bridge's files are this version's and hold the page, so the reload brings this version in;
//! - nothing in the profile would be lost: no agent page, none being opened, no kept window, no handover;
//! - the link has been up a moment ([`SETTLE`]) and no reload was tried in the last [`RETRY`], so files
//!   Chrome does not take are not reloaded again and again.
//!
//! A reload drops the link; the bridge connects again by itself, now with this version's code.

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};

use super::{Engine, log_profile};
use crate::bridge::{self, EXTENSION_ID, Profile, USUAL};
use crate::engine_api::{EngineError, EngineResult};
use crate::util::{iso_now, uuid_v4};
use phantab_window::{HideStrategy, TOKEN_PREFIX, WindowSpec};

/// The page in the bridge's files that reloads it (extension/reload.html).
pub(crate) const PAGE: &str = "reload.html";
/// How long a stale link is left first.
pub(crate) const SETTLE: Duration = Duration::from_secs(20);
/// How often stale bridges are looked at.
pub(crate) const TICK: Duration = Duration::from_secs(15);
/// The least time between two reloads of one profile's bridge.
const RETRY: Duration = Duration::from_secs(3600);

/// When phantab last reloaded a profile's bridge: for [`RETRY`], and as `staleBridge` states it.
pub(crate) type Tried = (tokio::time::Instant, String);

/// What becomes of a stale bridge, as `staleBridge` tells it after what Chrome runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    /// phantab reloads it once the profile holds nothing.
    Reload,
    /// The files at this folder are not this version's: a reload would not bring it in.
    OldFiles(PathBuf),
    /// A reload would turn the bridge off.
    DevModeOff,
    /// phantab reloaded it at this time, and Chrome still runs the old code.
    Tried(String),
}

/// The words `staleBridge` ends with when phantab is about to reload the bridge: the one case worth
/// waiting for (`phantab update --health`).
pub(crate) const RELOADS: &str =
    "phantab reloads the bridge itself once no agent page is open in this Chrome profile.";

impl Plan {
    /// The words `staleBridge` ends with.
    pub(crate) fn advice(&self) -> String {
        match self {
            Plan::Reload => RELOADS.to_owned(),
            Plan::OldFiles(dir) => format!(
                "The bridge's files at {} are not this version's: `phantab update` installs them, and phantab then reloads the bridge itself.",
                dir.display()
            ),
            Plan::DevModeOff => "Developer mode is off at chrome://extensions in this Chrome profile, and with it off a reload turns the bridge off: turn Developer mode on there once, and phantab reloads the bridge itself.".to_owned(),
            Plan::Tried(at) => format!(
                "phantab reloaded the bridge at {at} and Chrome still runs the old code: reload \"phantab bridge\" once at chrome://extensions."
            ),
        }
    }
}

/// Whether the bridge files in `dir` are this version's and hold [`PAGE`].
fn files_current(dir: &std::path::Path) -> bool {
    let version = std::fs::read(dir.join("manifest.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|m| m.get("version").and_then(Value::as_str).map(str::to_owned));
    version.as_deref() == Some(env!("CARGO_PKG_VERSION")) && dir.join(PAGE).is_file()
}

impl Engine {
    /// The bridge files `profile` loads: the usual profile's install, or another profile's copy.
    fn extension_dir(&self, profile: &str) -> PathBuf {
        if profile == USUAL {
            self.setup.extension_path.clone()
        } else {
            crate::paths::profile_extension_dir_in(&self.setup.runtime, profile)
        }
    }

    /// What becomes of `profile`'s stale bridge, whose last reload was `tried` (its check's). Reads files:
    /// the bridge's manifest and the profile's (Secure) Preferences. Takes no lock.
    pub(crate) fn reload_plan(&self, profile: &str, tried: Option<&Tried>) -> Plan {
        let dir = self.extension_dir(profile);
        if !files_current(&dir) {
            return Plan::OldFiles(dir);
        }
        let on = self
            .setup
            .config
            .user_data_dir
            .as_deref()
            .is_some_and(|udd| bridge::developer_mode(udd, self.folder(profile)));
        if !on {
            return Plan::DevModeOff;
        }
        match tried {
            Some((when, at)) if when.elapsed() < RETRY => Plan::Tried(at.clone()),
            _ => Plan::Reload,
        }
    }

    /// Whether a reload of `profile`'s bridge would lose anything: an agent page, one being opened, a kept
    /// window, a handover's pages, or a handover out of this service.
    fn bridge_busy(&self, profile: &Profile) -> bool {
        if self.handed.load(std::sync::atomic::Ordering::Acquire) {
            return true;
        }
        let st = self.st();
        st.records.iter().any(|r| r.profile == *profile)
            || st.creating.keys().any(|(p, _)| p == profile)
            || st.spare.is_some()
            || st.pending.waiting()
    }

    /// Reloads each stale bridge that is due: stale for `settle`, and its [`Plan`] is [`Plan::Reload`]
    /// with the profile holding nothing. The engine runs this every [`TICK`] with [`SETTLE`].
    pub(crate) async fn reload_stale(&self, settle: Duration) {
        let due: Vec<(Profile, Option<Tried>)> = self
            .st()
            .checks
            .iter()
            .filter(|(_, c)| c.stale_bridge.is_some() && c.stale_since.is_some_and(|t| t.elapsed() >= settle))
            .map(|(p, c)| (p.clone(), c.reload_tried.clone()))
            .collect();
        for (profile, tried) in due {
            if !self.bridge().connected_in(&profile)
                || self.reload_plan(&profile, tried.as_ref()) != Plan::Reload
                || self.bridge_busy(&profile)
            {
                continue;
            }
            let at = iso_now();
            Engine::check_mut(&mut self.st(), &profile).reload_tried =
                Some((tokio::time::Instant::now(), at));
            self.log.note(&format!(
                "reloading the bridge{}: Chrome runs code of another version under this version's files",
                log_profile(&profile)
            ));
            if let Err(e) = self.open_reload_page(&profile).await {
                self.log.note(&format!("bridge reload{} failed: {}", log_profile(&profile), e.0));
            }
        }
    }

    /// Opens [`PAGE`] in a hidden window of `profile`; the page reloads the bridge, which closes it.
    async fn open_reload_page(&self, profile: &Profile) -> EngineResult<()> {
        let token = format!("{TOKEN_PREFIX}{}", uuid_v4().map_err(|e| EngineError(e.to_string()))?);
        let spec = WindowSpec::workspace(token.clone());
        let strategy = self.strategy();
        let mut guard = match strategy {
            HideStrategy::OsHook => Some(self.windows.arm_hide(&spec).await?),
            HideStrategy::ExtensionMinimize | HideStrategy::None => None,
        };
        let url = format!("chrome-extension://{}/{PAGE}#{token}", EXTENSION_ID.as_str());
        let args = match strategy {
            HideStrategy::ExtensionMinimize => json!({ "url": url, "state": "minimized" }),
            HideStrategy::OsHook | HideStrategy::None => json!({
                "url": url, "left": spec.left, "top": spec.top, "width": spec.width, "height": spec.height,
            }),
        };
        let made = self.bridge().op_in(profile, "createWindow", args).await;
        if let Some(g) = guard.as_mut() {
            g.settle().await;
        }
        // The page may reload the bridge before its answer comes: a dropped link is the reload.
        match made {
            Ok(_) => Ok(()),
            Err(e) if !self.bridge().connected_in(profile) => {
                tracing::debug!(error = %e, "the bridge dropped while opening its reload page");
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
}
