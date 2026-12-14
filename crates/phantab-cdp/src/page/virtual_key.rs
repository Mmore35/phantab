//! One saved passkey in a CDP virtual authenticator, for the one sign-in that loads it (THREAT-MODEL
//! SR-93). [`Page::arm_passkey`] turns on the tab's `WebAuthn` environment, adds one authenticator
//! that holds one credential, and turns on the frame's direct mode ([`PASSKEY_DIRECT`]); the
//! [`VirtualKey`] it answers takes it down again (direct mode and the environment only once it is the
//! tab's last key): awaited by [`VirtualKey::remove`] or, dropped without it (a call cancelled
//! mid-way), from a spawned task. [`Page::arm_passkey_on_load`] also
//! starts the tab's next top documents in direct mode ([`passkey_direct_on_load`]), for a page that
//! asks on load: the request already waiting cannot move to the key, so the caller opens the page
//! again. Nothing here keeps or logs the key.

use std::fmt;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

use super::{FrameId, PASSKEY_DIRECT, Page};
use crate::CdpError;
use crate::handle::Arg;

/// The credential to load, its binary fields in standard base64 as CDP takes them. Borrowed: the
/// caller keeps the values in its own zeroizing holders. The JSON that carries them to Chrome is the
/// CDP layer's to drop, as a page-call argument's is.
pub struct VirtualPasskey<'a> {
    /// The credential's raw id.
    pub credential_id: &'a str,
    /// The site the credential is for, which Chrome holds the request's origin to.
    pub rp_id: &'a str,
    /// The account's user handle; a credential without one is not discoverable, so only a request
    /// that names its id finds it.
    pub user_handle: Option<&'a str>,
    /// The P-256 private key as PKCS#8 DER.
    pub private_key: &'a str,
}

impl fmt::Debug for VirtualPasskey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VirtualPasskey([redacted])")
    }
}

/// The authenticator: CTAP 2.1 on the device itself, with resident keys and user verification, and a
/// presence that answers at once. `isUserVerified` is asserted without a live check: the owner unlocked
/// the vault the key came from, which is the verification the provider vouches for (SR-93).
fn authenticator() -> Value {
    json!({"options": {
        "protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal",
        "hasResidentKey": true, "hasUserVerification": true, "isUserVerified": true,
        "automaticPresenceSimulation": true,
    }})
}

/// Turns [`super::PASSKEY_WATCH`]'s direct mode on in a new top document, as its own new-document script
/// after the watch's: the watch has already run there, and no page script has. Never in a frame: only
/// the document the sign-in opens asks the armed key.
///
/// Only until `until`, in milliseconds since the epoch on the page's clock, the machine's: past it the
/// script does nothing. One whose removal was lost (a call dropped while Chrome added it, or a reply
/// with no identifier) so ends by itself, instead of starting every later document in direct mode
/// (THREAT-MODEL SR-93).
#[must_use]
pub fn passkey_direct_on_load(until: u128) -> String {
    format!(
        "(() => {{ try {{ if (!(Date.now() < {until})) return; const w = window.__phantabPasskeys; \
         if (window === window.top && w && typeof w.direct === 'function') w.direct(true); }} \
         catch (e) {{}} }})();"
    )
}

/// How long [`passkey_direct_on_load`] can act: one reload and the request it makes again, well
/// inside a sign-in call.
const ON_LOAD_FOR: Duration = Duration::from_secs(120);

/// The step of [`Page::arm_passkey`] that failed, so a caller can say which one Chrome refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArmStep {
    /// `WebAuthn.enable`: the tab's `WebAuthn` environment.
    Environment,
    /// `WebAuthn.addVirtualAuthenticator`, or an answer without its id.
    Authenticator,
    /// `WebAuthn.addCredential`: the key itself.
    Key,
    /// `Page.addScriptToEvaluateOnNewDocument` for [`passkey_direct_on_load`], or an answer without its id.
    OnLoad,
    /// The frame's direct mode ([`PASSKEY_DIRECT`]): the call failed, or the watch did not turn it on.
    Direct,
}

/// Why [`Page::arm_passkey`] failed: the step, and what came back there. For every step but
/// [`ArmStep::Direct`] that is Chrome's or the bridge's own text, which names a method and never echoes
/// the key; [`ArmStep::Direct`] runs in the page, so its error can be the page's own text. Boxed: a
/// `CdpError` is large.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{step:?}: {error}")]
pub struct ArmError {
    /// The step that failed.
    pub step: ArmStep,
    /// Its error.
    pub error: Box<CdpError>,
}

/// Tags an error with the step it came from.
fn at<T>(step: ArmStep, r: Result<T, CdpError>) -> Result<T, ArmError> {
    r.map_err(|error| ArmError { step, error: Box::new(error) })
}

/// What [`Page::arm_passkey`] set up, until it is removed.
pub struct VirtualKey {
    page: Page,
    frame: FrameId,
    authenticator: Option<String>,
    /// [`passkey_direct_on_load`]'s identifier, while it is added.
    on_load: Option<String>,
    /// Whether anything may still be up: cleared once a teardown has started.
    live: bool,
    /// Its place in the tab's count of armed keys (`Inner::passkeys`), once it has one.
    counted: Option<Counted>,
}

/// A key's place in its tab's count of armed keys (`Inner::passkeys`). The teardown gives it back under
/// the count's lock, and a teardown waits for that lock, so only shutdown cuts one off before it. One
/// that never runs (no runtime left to run it) or is cut off before that step gives the place back as
/// it drops, when the lock is free. With the lock held (another key's teardown cut off by shutdown too)
/// the place is lost, when nothing can arm a key again anyway.
struct Counted(Option<Page>);

impl Counted {
    /// Gives the place back under the count's lock; the number of keys left.
    fn give_back(mut self, keys: &mut usize) -> usize {
        self.0 = None;
        *keys = keys.saturating_sub(1);
        *keys
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        if let Some(page) = self.0.take()
            && let Ok(mut keys) = page.inner.passkeys.try_lock()
        {
            *keys = keys.saturating_sub(1);
        }
    }
}

impl fmt::Debug for VirtualKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VirtualKey")
    }
}

/// The on-load script and direct mode off first, so a request the page makes from here goes where it
/// would have gone anyway, then the authenticator and its key, then the environment. Each step runs
/// whatever the last answered. Chrome drops all of it with the debugging session too.
///
/// Chrome keeps one `WebAuthn` environment for the tab, and `WebAuthn.disable` takes it down with every
/// authenticator in it. So while another key is up on the tab (a later sign-in's, armed before this
/// one's teardown ran), only this key's own on-load script and authenticator go: its direct mode and
/// the environment are that key's. The tab's count is held from the decision to the last step, and a
/// new key counts itself before it turns the environment on, so a new key is never turned off.
async fn teardown(
    page: Page,
    frame: FrameId,
    authenticator: Option<String>,
    on_load: Option<String>,
    counted: Option<Counted>,
) {
    if let Some(id) = on_load {
        let _ = page.send("Page.removeScriptToEvaluateOnNewDocument", json!({"identifier": id})).await;
    }
    let Some(counted) = counted else { return };
    let mut keys = page.inner.passkeys.lock().await;
    let last = counted.give_back(&mut keys) == 0;
    if last {
        let _ = page.evaluate_main(&frame, PASSKEY_DIRECT, vec![Arg::Value(json!(false))]).await;
    }
    let removed = match authenticator {
        Some(id) => {
            page.send("WebAuthn.removeVirtualAuthenticator", json!({"authenticatorId": id})).await.is_ok()
        }
        None => false,
    };
    // A quiet tab normally retains only its empty environment. A lost id or failed
    // removal still requires the full reset, even if another key finishes last.
    let reset = &page.inner.reset_passkeys;
    if !removed {
        reset.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if last && (!page.options().quiet_passkeys || reset.swap(false, std::sync::atomic::Ordering::Relaxed)) {
        let _ = page.send("WebAuthn.disable", json!({})).await;
        if page.options().quiet_passkeys {
            let _ = page.send("WebAuthn.enable", json!({"enableUI": false})).await;
        }
    }
    drop(keys);
}

impl VirtualKey {
    async fn arm(&mut self, key: &VirtualPasskey<'_>, on_load: bool) -> Result<(), ArmError> {
        *self.page.inner.passkeys.lock().await += 1;
        self.counted = Some(Counted(Some(self.page.clone())));
        at(ArmStep::Environment, self.page.send("WebAuthn.enable", json!({"enableUI": false})).await)?;
        let reply = at(
            ArmStep::Authenticator,
            self.page.send("WebAuthn.addVirtualAuthenticator", authenticator()).await,
        )?;
        let id = at(
            ArmStep::Authenticator,
            reply
                .get("authenticatorId")
                .and_then(Value::as_str)
                .ok_or_else(|| CdpError::Other("WebAuthn.addVirtualAuthenticator returned no id".into())),
        )?
        .to_owned();
        self.authenticator = Some(id.clone());
        // `signCount: -1`: the first assertion counts 0, as a synced passkey's always does (Bitwarden
        // keeps 0); backed up and eligible, as a synced passkey is.
        let mut credential = json!({
            "credentialId": key.credential_id, "isResidentCredential": key.user_handle.is_some(),
            "rpId": key.rp_id, "privateKey": key.private_key, "signCount": -1,
            "backupEligibility": true, "backupState": true,
        });
        if let Some(handle) = key.user_handle {
            credential["userHandle"] = json!(handle);
        }
        at(
            ArmStep::Key,
            self.page
                .send("WebAuthn.addCredential", json!({"authenticatorId": id, "credential": credential}))
                .await,
        )?;
        if on_load {
            let until =
                SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default() + ON_LOAD_FOR;
            let source = passkey_direct_on_load(until.as_millis());
            let reply = at(
                ArmStep::OnLoad,
                self.page
                    .send(
                        "Page.addScriptToEvaluateOnNewDocument",
                        json!({"source": source, "runImmediately": false}),
                    )
                    .await,
            )?;
            let id = at(
                ArmStep::OnLoad,
                reply.get("identifier").and_then(Value::as_str).ok_or_else(|| {
                    CdpError::Other("Page.addScriptToEvaluateOnNewDocument returned no id".into())
                }),
            )?;
            self.on_load = Some(id.to_owned());
        }
        let on = at(
            ArmStep::Direct,
            self.page.evaluate_main(&self.frame, PASSKEY_DIRECT, vec![Arg::Value(json!(true))]).await,
        )?;
        if on != json!(true) {
            return Err(ArmError {
                step: ArmStep::Direct,
                error: Box::new(CdpError::Other("the frame's passkey watch is not running".into())),
            });
        }
        Ok(())
    }

    /// Takes down everything [`Page::arm_passkey`] set up, and waits for it. The teardown runs as a
    /// task of its own, so a caller cancelled while it waits (its future dropped) stops only the wait:
    /// the key still comes down and the tab's count still drops, and a later key's teardown can still
    /// be the last.
    pub async fn remove(mut self) {
        self.live = false;
        let tearing = tokio::spawn(teardown(
            self.page.clone(),
            self.frame.clone(),
            self.authenticator.take(),
            self.on_load.take(),
            self.counted.take(),
        ));
        if let Err(e) = tearing.await {
            // A panic in the teardown still reaches the caller, as it did when it ran inline.
            if e.is_panic() {
                std::panic::resume_unwind(e.into_panic());
            }
        }
    }
}

impl Drop for VirtualKey {
    fn drop(&mut self) {
        if !std::mem::replace(&mut self.live, false) {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(teardown(
                self.page.clone(),
                self.frame.clone(),
                self.authenticator.take(),
                self.on_load.take(),
                self.counted.take(),
            ));
        }
        // With no runtime nothing more can be sent, and Chrome drops the rest with the session; `counted`
        // still gives the key's place back as it drops.
    }
}

impl Page {
    /// Loads `key` into a virtual authenticator of its own on this tab, and sends `frame`'s requests to
    /// the browser's own `navigator.credentials` methods ([`PASSKEY_DIRECT`]), so the next request the
    /// frame makes for the key's site is answered with it. Sent on the root session, whose environment
    /// covers the tab's frame tree. Arm before the page asks: Chrome does not move a request already
    /// waiting to an authenticator added after it.
    ///
    /// # Errors
    /// Any step Chrome refused, or a frame with no passkey watch running, with the step it was
    /// ([`ArmError`]). Whatever was set up by then is taken down before this answers.
    pub async fn arm_passkey(
        &self,
        frame: &FrameId,
        key: &VirtualPasskey<'_>,
    ) -> Result<VirtualKey, ArmError> {
        self.arm_passkey_with(frame, key, false).await
    }

    /// [`Self::arm_passkey`], and every new top document of the tab starts in direct mode too
    /// ([`passkey_direct_on_load`]) until the key is removed: for a page that asks on load, which the
    /// caller then opens again.
    ///
    /// # Errors
    /// As [`Self::arm_passkey`]; an on-load script that could not be added is one of its steps.
    pub async fn arm_passkey_on_load(
        &self,
        frame: &FrameId,
        key: &VirtualPasskey<'_>,
    ) -> Result<VirtualKey, ArmError> {
        self.arm_passkey_with(frame, key, true).await
    }

    async fn arm_passkey_with(
        &self,
        frame: &FrameId,
        key: &VirtualPasskey<'_>,
        on_load: bool,
    ) -> Result<VirtualKey, ArmError> {
        let mut armed = VirtualKey {
            page: self.clone(),
            frame: frame.clone(),
            authenticator: None,
            on_load: None,
            live: true,
            counted: None,
        };
        match armed.arm(key, on_load).await {
            Ok(()) => Ok(armed),
            Err(e) => {
                armed.remove().await;
                Err(e)
            }
        }
    }
}
