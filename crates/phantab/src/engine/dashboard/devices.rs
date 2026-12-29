//! Only verifier hashes survive a restart. The browser holds the random device
//! credential in an `HttpOnly` cookie. The HTTP layer binds it to the route and
//! identity before calling the engine. No HTTP input can supply a verifier.
use std::path::Path;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::{EngineError, EngineResult, denied, json, random_hex, same_secret};
use crate::engine_api::SAVED_DEVICES;
use crate::util::{hex, unix_ms};

const DAY: u64 = 24 * 3600 * 1000;
const MONTH: u64 = 30 * DAY;
/// How long a connect link works, on as many devices as the owner opens it on.
const INVITED: Duration = Duration::from_hours(1);
/// How long the code in the tab `phantab watch` opens works, once.
const HERE: Duration = Duration::from_mins(1);
/// Devices kept connected. One more replaces the one unused longest.
const DEVICES: usize = 8;

#[derive(Default)]
pub(super) struct Devices {
    invite: Option<(String, Instant)>,
    here: Option<(String, Instant)>,
    paired: Option<Vec<(String, u64)>>,
}

fn verifier(key: &str) -> String {
    hex(&Sha256::digest(key.as_bytes()))
}

impl Devices {
    pub(super) fn accepts(&self, key: &str) -> bool {
        let hash = verifier(key);
        self.paired
            .iter()
            .flatten()
            .any(|(v, until)| same_secret(v.as_bytes(), hash.as_bytes()) && unix_ms() < *until)
    }

    /// The code of a new connect link. It replaces the last one.
    pub(super) fn invite(&mut self) -> EngineResult<String> {
        // Long enough that no one guesses it, so a wrong one needs no counting.
        let code = random_hex(24).map_err(|_| denied())?;
        self.invite = Some((code.clone(), Instant::now()));
        Ok(code)
    }

    /// The code for the one tab Phantab itself opens in the owner's Chrome. A connect link the owner has
    /// yet to open on a phone keeps working.
    pub(super) fn invite_here(&mut self) -> EngineResult<String> {
        let code = random_hex(24).map_err(|_| denied())?;
        self.here = Some((code.clone(), Instant::now()));
        Ok(code)
    }

    pub(super) fn uninvite_here(&mut self) {
        self.here = None;
    }

    /// Reads the connected devices once, so a restarted service knows them at a device's first call.
    pub(super) fn load(&mut self, path: &Path) -> EngineResult<()> {
        if self.paired.is_none() {
            self.paired = Some(match std::fs::read(path) {
                // A file nobody can read back connects nobody, and the next link replaces it.
                Ok(data) => serde_json::from_slice(&data).unwrap_or_default(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(EngineError(format!("{SAVED_DEVICES}: {e}"))),
            });
        }
        Ok(())
    }

    /// Connects a device by a link's code, or with no code renews one already connected.
    pub(super) fn connect(&mut self, path: &Path, key: &str, code: &str) -> EngineResult {
        self.load(path)?;
        let now = unix_ms();
        let mut devices = self.paired.clone().ok_or_else(denied)?;
        devices.retain(|(_, until)| now < *until);
        let hash = verifier(key);
        if code.is_empty() {
            let known = devices.iter_mut().find(|(v, _)| same_secret(v.as_bytes(), hash.as_bytes()));
            let (_, until) = known.ok_or_else(denied)?;
            // A device in use stays connected. One write a day is enough for that, and one that fails
            // costs nothing yet: the device is still known, and its next renewal tries again.
            if *until < now + MONTH - DAY {
                *until = now + MONTH;
                let _ = self.store(path, devices);
            }
            return Ok(json!({}));
        }
        let good = |slot: &Option<(String, Instant)>, lifetime| {
            slot.as_ref().is_some_and(|(expected, made)| {
                made.elapsed() < lifetime && same_secret(expected.as_bytes(), code.as_bytes())
            })
        };
        let here = good(&self.here, HERE);
        if !here && !good(&self.invite, INVITED) {
            return Err(denied());
        }
        if devices.len() >= DEVICES
            && let Some(oldest) =
                devices.iter().enumerate().min_by_key(|(_, (_, until))| *until).map(|(i, _)| i)
        {
            devices.remove(oldest);
        }
        devices.push((hash, now + MONTH));
        let reply = self.store(path, devices)?;
        if here {
            self.here = None;
        }
        Ok(reply)
    }

    /// Disconnects every device and ends the last link.
    pub(super) fn forget(&mut self, path: &Path) -> EngineResult {
        self.invite = None;
        self.here = None;
        self.store(path, Vec::new())
    }

    fn store(&mut self, path: &Path, devices: Vec<(String, u64)>) -> EngineResult {
        // This is the service's owner-only runtime directory (SR-11).
        let failed = |e: String| EngineError(format!("{SAVED_DEVICES}: {e}"));
        let tmp = path.with_extension(format!("{}.tmp", random_hex(8).map_err(|e| failed(e.to_string()))?));
        let data = serde_json::to_vec(&devices).map_err(|e| failed(e.to_string()))?;
        std::fs::write(&tmp, data).map_err(|e| failed(e.to_string()))?;
        std::fs::rename(tmp, path).map_err(|e| failed(e.to_string()))?;
        self.paired = Some(devices);
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn dashboard_one_link_connects_every_device_until_it_expires_is_replaced_or_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paired.json");
        let mut d = Devices::default();
        let old = d.invite().unwrap();
        tokio::time::advance(INVITED).await;
        assert!(d.connect(&path, "device-phone", &old).is_err());
        let replaced = d.invite().unwrap();
        let code = d.invite().unwrap();
        assert!(d.connect(&path, "device-phone", &replaced).is_err());
        for key in ["device-phone", "device-desktop"] {
            assert!(d.connect(&path, key, &"0".repeat(48)).is_err());
            d.connect(&path, key, &code).unwrap();
            let file = std::fs::read_to_string(&path).unwrap();
            assert!(!file.contains(key) && !file.contains(&code));
        }
        tokio::time::advance(INVITED).await;
        assert!(d.connect(&path, "device-other", &code).is_err());
        let mut fresh = Devices::default();
        fresh.connect(&path, "device-phone", "").unwrap();
        assert!(fresh.accepts("device-desktop"));
        assert!(!fresh.accepts("device-other"));
        let last = fresh.invite().unwrap();
        fresh.forget(&path).unwrap();
        assert!(!fresh.accepts("device-phone"));
        assert!(fresh.connect(&path, "device-phone", &last).is_err());
        assert!(Devices::default().connect(&path, "device-phone", "").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn dashboard_own_tab_connects_once_beside_an_open_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paired.json");
        let mut d = Devices::default();
        let link = d.invite().unwrap();
        let here = d.invite_here().unwrap();
        d.connect(&path, "device-here", &here).unwrap();
        assert!(d.connect(&path, "device-other", &here).is_err());
        let late = d.invite_here().unwrap();
        tokio::time::advance(HERE).await;
        assert!(d.connect(&path, "device-other", &late).is_err());
        // Neither the tab nor its lapsed code touched the owner's link.
        d.connect(&path, "device-phone", &link).unwrap();
        let last = d.invite_here().unwrap();
        d.forget(&path).unwrap();
        assert!(d.connect(&path, "device-here", &last).is_err());
        let failed = d.invite_here().unwrap();
        d.uninvite_here();
        assert!(d.connect(&path, "device-here", &failed).is_err());
    }

    #[test]
    fn dashboard_device_in_use_is_renewed_and_a_ninth_replaces_the_one_unused_longest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paired.json");
        let mut d = Devices::default();
        let now = unix_ms();
        let days = |n: u64| now + n * DAY;
        let old: Vec<_> = (0..8).map(|n| (verifier(&format!("device-{n}")), days(2 + n))).collect();
        d.store(&path, old).unwrap();
        // The first to lapse is in use again, so the second is now the oldest.
        d.connect(&path, "device-0", "").unwrap();
        let code = d.invite().unwrap();
        d.connect(&path, "device-new", &code).unwrap();
        let mut fresh = Devices::default();
        fresh.load(&path).unwrap();
        assert!(fresh.accepts("device-0") && fresh.accepts("device-2") && fresh.accepts("device-new"));
        assert!(!fresh.accepts("device-1"));
        assert_eq!(fresh.paired.as_ref().unwrap().len(), 8);
        // A disk that cannot be written neither disconnects a device in use nor ends a link.
        let lost = dir.path().join("gone").join("paired.json");
        fresh.paired = Some(vec![(verifier("device-0"), days(2))]);
        fresh.connect(&lost, "device-0", "").unwrap();
        let code = fresh.invite().unwrap();
        let error = fresh.connect(&lost, "device-late", &code).unwrap_err();
        assert!(error.0.starts_with(SAVED_DEVICES) && !fresh.accepts("device-late"));
        fresh.connect(&path, "device-late", &code).unwrap();
        // A lapsed device needs a new link, and a damaged file connects nobody.
        d.store(&path, vec![(verifier("device-late"), now - 1)]).unwrap();
        assert!(d.connect(&path, "device-late", "").is_err());
        std::fs::write(&path, "{").unwrap();
        let mut damaged = Devices::default();
        assert!(damaged.connect(&path, "device-0", "").is_err());
        let code = damaged.invite().unwrap();
        damaged.connect(&path, "device-0", &code).unwrap();
    }
}
