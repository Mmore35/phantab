//! Only verifier hashes survive a restart. The browser holds the random device
//! credential in an `HttpOnly` cookie. The HTTP layer binds it to the route and
//! identity before calling the engine. No HTTP input can supply a verifier.
use std::path::Path;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::{EngineError, EngineResult, denied, json, random_hex, same_secret};
use crate::util::{hex, unix_ms};

const MONTH: u64 = 30 * 24 * 3600 * 1000;

#[derive(Default)]
pub(super) struct Devices {
    invite: Option<(String, Instant, u8)>,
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

    pub(super) fn invite(&mut self) -> EngineResult {
        let code = random_hex(6).map_err(|_| denied())?;
        self.invite = Some((code.clone(), Instant::now(), 5));
        Ok(json!({"code": code}))
    }

    pub(super) fn connect(&mut self, path: &Path, key: &str, code: &str) -> EngineResult {
        if self.paired.is_none() {
            self.paired = Some(match std::fs::read(path) {
                Ok(data) => serde_json::from_slice(&data).map_err(|_| denied())?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(_) => return Err(denied()),
            });
        }
        if code.is_empty() {
            return self.accepts(key).then(|| json!({})).ok_or_else(denied);
        }
        let (expected, made, attempts) = self.invite.as_mut().ok_or_else(denied)?;
        if *attempts == 0 || made.elapsed() >= Duration::from_secs(120) {
            return Err(denied());
        }
        *attempts -= 1;
        if !same_secret(expected.as_bytes(), code.as_bytes()) {
            return Err(denied());
        }
        self.invite = None;
        let now = unix_ms();
        let mut devices = self.paired.clone().ok_or_else(denied)?;
        devices.retain(|(_, until)| now < *until);
        if devices.len() >= 8 {
            return Err(denied());
        }
        devices.push((verifier(key), now + MONTH));
        self.save(path, devices)
    }

    pub(super) fn save(&mut self, path: &Path, devices: Vec<(String, u64)>) -> EngineResult {
        // This is the service's owner-only runtime directory (SR-11).
        let tmp = path.with_extension(format!("{}.tmp", random_hex(8).map_err(|_| denied())?));
        let data = serde_json::to_vec(&devices).map_err(|_| denied())?;
        std::fs::write(&tmp, data).map_err(|_| denied())?;
        std::fs::rename(tmp, path).map_err(|_| EngineError("Could not save paired devices.".into()))?;
        self.paired = Some(devices);
        self.invite = None;
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn dashboard_pairing_expires_is_single_use_and_survives_restart_until_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("paired.json");
        let mut d = Devices::default();
        let code = d.invite().unwrap();
        let old = code["code"].as_str().unwrap();
        tokio::time::advance(Duration::from_secs(121)).await;
        assert!(d.connect(&path, "device-phone", old).is_err());
        for key in ["device-phone", "device-desktop"] {
            let code = d.invite().unwrap();
            let code = code["code"].as_str().unwrap();
            d.connect(&path, key, code).unwrap();
            assert!(d.connect(&path, "device-other", code).is_err());
            let file = std::fs::read_to_string(&path).unwrap();
            assert!(!file.contains(key) && !file.contains(code));
        }
        let mut fresh = Devices::default();
        fresh.connect(&path, "device-phone", "").unwrap();
        assert!(fresh.accepts("device-desktop"));
        assert!(!fresh.accepts("device-other"));
        fresh.save(&path, vec![]).unwrap();
        assert!(!fresh.accepts("device-phone"));
        assert!(Devices::default().connect(&path, "device-phone", "").is_err());
    }
}
