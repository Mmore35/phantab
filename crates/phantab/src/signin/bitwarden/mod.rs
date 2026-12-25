//! The built-in Bitwarden source (docs/BITWARDEN.md; THREAT-MODEL SR-62 to SR-67): saved logins from the
//! owner's vault through the official `bw` CLI, without a provider command in between. The answer is
//! the same [`Answer`] the command provider gives, so the pipeline's checks after it (the held account,
//! the guard file, the leak sweep) are unchanged.
//!
//! One call: every URL `https` → ask-first sites → the stored session ([`vault`]), used only with the
//! `bw` it was made with ([`pin`]; else `locked`) → `bw status` →
//! `bw sync` when the local copy is old → one `bw list items --url <page>` → one login by each entry's
//! match setting, as Bitwarden's clients ([`matching`]) → its username and password → `bw get totp <id>`
//! only when the page asks for a code. A call that wants `passkey`, alone, gets the login's one saved
//! passkey instead ([`passkey_of`]; THREAT-MODEL SR-93).

pub(crate) mod cli;
pub(crate) mod config;
mod create;
mod key;
pub(crate) mod matching;
pub(crate) mod pin;
pub(crate) mod policy;
pub(crate) mod vault;

use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::time::Instant;

use self::cli::{Call, Ran};
use self::config::Config;
use self::vault::{SessionKey, SessionVault};
use super::Outcome;
use super::provider::Answer;
use super::seal::Request;
use super::secret::{NotTaken, Passkey, Scrubbed, Secret, Values};
use super::source::{CreateRequest, Created, CredentialSource, SaveKeyRequest};

/// The least time left in which a call still runs `bw sync` before it lists, and the time the sync leaves
/// for the list after it.
const SYNC_NEEDS: Duration = Duration::from_secs(20);

/// When this process last started a `bw sync` for each CLI data folder. A source is made per call, so
/// this outlives it. A sync that fails or is cut off leaves `lastSync` old, and without this record every
/// call started another one, which spent the time its list needed: on a slow machine each call then
/// answered `busy`, however often the agent called again.
static SYNC_STARTED: LazyLock<Mutex<Vec<(PathBuf, Instant)>>> = LazyLock::new(Mutex::default);

/// Whether a call may start a `bw sync` for `data_dir` now: none started for it in this process, or the
/// last one at least `every` ago. A yes counts as the start.
fn sync_due(data_dir: &std::path::Path, every: Duration) -> bool {
    let now = Instant::now();
    let mut started = SYNC_STARTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match started.iter_mut().find(|(dir, _)| dir == data_dir) {
        Some((_, at)) if now.saturating_duration_since(*at) < every => false,
        Some((_, at)) => {
            *at = now;
            true
        }
        None => {
            started.push((data_dir.to_owned(), now));
            true
        }
    }
}

/// What `bw status` says, without the email or server it also prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultState {
    Unlocked,
    Locked,
    Unauthenticated,
}

/// The vault's state and when it last synced (milliseconds since 1970), from `bw status --raw`. `held`:
/// the pinned files `connect` holds, so `bw` is started by their resolved paths.
pub(crate) async fn status(
    config: &Config,
    session: Option<&SessionKey>,
    held: Option<&pin::Held>,
    deadline: Instant,
) -> Result<(VaultState, Option<i64>), Outcome> {
    let call = Call { held, ..Call::new(&["status", "--raw"], session) };
    let out = match cli::run(config, &call, deadline).await {
        Ran::Out(out) => out,
        Ran::TimedOut => return Err(Outcome::of("busy")),
        // The stored key was made with another `bw`: the owner connects again.
        Ran::Unpinned => return Err(Outcome::of("locked")),
        Ran::Failed | Ran::TooBig => return Err(Outcome::of("provider-failed")),
    };
    let v = Scrubbed(serde_json::from_slice(&out).map_err(|_| Outcome::of("provider-failed"))?);
    let state = match v.0.get("status").and_then(Value::as_str) {
        Some("unlocked") => VaultState::Unlocked,
        Some("locked") => VaultState::Locked,
        Some("unauthenticated") => VaultState::Unauthenticated,
        _ => return Err(Outcome::of("provider-failed")),
    };
    Ok((state, v.0.get("lastSync").and_then(Value::as_str).and_then(policy::parse_time)))
}

fn now_millis() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
}

/// The built-in source over one config and one session store.
pub(crate) struct BitwardenSource {
    config: Config,
    vault: Arc<dyn SessionVault>,
}

impl BitwardenSource {
    /// Lookup, one-time codes, sign-up saves, a setup key put in a saved login, and a login's saved
    /// passkey for phantab's own authenticator (docs/VAULTS.md § Capabilities; THREAT-MODEL SR-93, SR-99).
    pub(crate) const CAPS: super::caps::Caps = super::caps::Caps::LOOKUP
        .with(super::caps::Caps::TOTP)
        .with(super::caps::Caps::CREATE)
        .with(super::caps::Caps::UPDATE)
        .with(super::caps::Caps::PASSKEY_RELEASE);

    pub(crate) fn new(config: Config, vault: Box<dyn SessionVault>) -> Self {
        BitwardenSource { config, vault: Arc::from(vault) }
    }

    /// The one login for `request`: the open session, every candidate's whole item, and which of them it
    /// is. What a sign-in reads and what a setup key is saved to are chosen here, so they are the same.
    async fn login(
        &self,
        request: &Request,
        deadline: Instant,
    ) -> Result<(SessionKey, Scrubbed, usize), Outcome> {
        let c = &self.config;
        let mut hosts = Vec::new();
        for url in &request.urls {
            hosts.push(matching::page_origin(url).ok_or(Outcome::of("refused"))?);
        }
        if hosts.is_empty() {
            return Err(Outcome::of("refused"));
        }
        let sites = policy::sites(&c.ask_first, c.policy_file.as_deref(), now_millis())
            .map_err(|()| Outcome::of("refused"))?;
        if hosts.iter().any(|o| sites.iter().any(|s| policy::host_on(o.host(), s))) {
            return Err(Outcome::of("ask-first"));
        }
        let session = self.open_vault(deadline).await?;
        let page = request.urls[0].as_str();
        let raw = match cli::run(
            c,
            &Call::new(&["list", "items", "--url", page, "--raw"], Some(&session)),
            deadline,
        )
        .await
        {
            Ran::Out(out) => out,
            Ran::TimedOut => return Err(Outcome::of("busy")),
            Ran::Unpinned => return Err(Outcome::of("locked")),
            Ran::Failed | Ran::TooBig => return Err(Outcome::of("provider-failed")),
        };
        // Every candidate's whole item is in here: it is scrubbed when this call ends.
        let parsed = serde_json::from_slice::<Value>(&raw);
        drop(raw);
        let mut list = Scrubbed(parsed.map_err(|_| Outcome::of("provider-failed"))?);
        let Some(items) = list.0.as_array_mut() else { return Err(Outcome::of("provider-failed")) };
        let chosen = matching::choose(
            items,
            &request.urls,
            request.account.as_deref(),
            request.account_key.as_deref(),
        )?;
        let item = &items[chosen];
        if !no_reprompt(item.get("reprompt")) {
            // The owner asked Bitwarden to ask for the master password before this login is used.
            return Err(Outcome::of("refused"));
        }
        if matching::entries(item).iter().any(|(uri, _)| sites.iter().any(|s| policy::uri_names(uri, s))) {
            return Err(Outcome::of("ask-first"));
        }
        Ok((session, list, chosen))
    }

    async fn decide(&self, request: &Request, deadline: Instant) -> Result<Answer, Outcome> {
        let (session, mut list, chosen) = self.login(request, deadline).await?;
        let item = list.0.get_mut(chosen).ok_or(Outcome::of("provider-failed"))?;
        let id = item.get("id").and_then(Value::as_str).unwrap_or_default().to_owned();
        let has_totp = item.pointer("/login/totp").and_then(Value::as_str).is_some_and(|t| !t.is_empty());
        // A login saved with a passkey and no password: a password call is the passkey's wall
        // (README § When a site wants your passkey), and only whether the list is empty is read for it.
        // Only a `passkey` call reads more.
        let has_passkey =
            item.pointer("/login/fido2Credentials").and_then(Value::as_array).is_some_and(|c| !c.is_empty());
        let mut values = Values::default();
        for name in &request.want {
            match *name {
                "username" => {
                    values.username = Some(take(item, "/login/username").ok_or(Outcome::of("none"))?);
                }
                "password" => {
                    // The vault's own wall, not the page's: the page asks for a password.
                    let none = if has_passkey {
                        Outcome::with("wall", "passkey").why("passkey-only-login")
                    } else {
                        Outcome::of("none")
                    };
                    values.password = Some(take(item, "/login/password").ok_or(none)?);
                }
                "passkey" => values.passkey = Some(passkey_of(item)?),
                _ => {}
            }
        }
        drop(list);
        if request.want.contains(&"code") {
            if !has_totp {
                return Err(Outcome::with("wall", "code-not-saved"));
            }
            values.code = Some(self.code(&id, &session, deadline).await?);
        }
        Ok(Answer::Ok { values, account_key: matching::account_key(&id) })
    }

    /// The stored session, used only on an unlocked vault, after a `bw sync` when the local copy is old.
    async fn open_vault(&self, deadline: Instant) -> Result<SessionKey, Outcome> {
        let c = &self.config;
        // The load can wait on the owner: macOS may ask once for Keychain access after a binary update. It
        // runs off the runtime's threads and within the call's deadline; one that runs out answers
        // provider-failed while the prompt stays up for the owner, and a later call finds the key.
        let vault = Arc::clone(&self.vault);
        let load = tokio::task::spawn_blocking(move || vault.load());
        let session = match tokio::time::timeout_at(deadline, load).await {
            Ok(Ok(Ok(Some(key)))) => key,
            Ok(Ok(Ok(None))) => return Err(Outcome::of("locked")),
            _ => return Err(Outcome::of("provider-failed")),
        };
        let (state, last_sync) = status(c, Some(&session), None, deadline).await?;
        if state != VaultState::Unlocked {
            return Err(Outcome::of("locked"));
        }
        let old_copy = last_sync.is_none_or(|at| {
            now_millis().saturating_sub(at) >= i64::try_from(c.sync_after.as_millis()).unwrap_or(i64::MAX)
        });
        if old_copy
            && deadline.saturating_duration_since(Instant::now()) > SYNC_NEEDS
            && sync_due(&c.data_dir, c.sync_after)
        {
            // Offline, refused or slow, the local copy still answers. The sync gets only the time the list
            // after it does not need: one given the whole deadline used it up and failed a sign-in that the
            // local copy could have answered. One that did not finish is not tried again until
            // `sync_after` has passed ([`sync_due`]), so the next call has the whole time for its list.
            match cli::run(c, &Call::new(&["sync"], Some(&session)), deadline - SYNC_NEEDS).await {
                Ran::Unpinned => return Err(Outcome::of("locked")),
                Ran::Out(_) | Ran::Failed | Ran::TooBig | Ran::TimedOut => {}
            }
        }
        Ok(session)
    }

    async fn code(&self, id: &str, session: &SessionKey, deadline: Instant) -> Result<Secret, Outcome> {
        let out =
            match cli::run(&self.config, &Call::new(&["get", "totp", id], Some(session)), deadline).await {
                Ran::Out(out) => out,
                Ran::TimedOut => return Err(Outcome::of("busy")),
                Ran::Unpinned => return Err(Outcome::of("locked")),
                Ran::Failed | Ran::TooBig => return Err(Outcome::with("wall", "code-not-saved")),
            };
        let code = std::str::from_utf8(&out).map(str::trim).unwrap_or_default();
        if code.len() < 4 || code.len() > 10 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Outcome::with("wall", "code-not-saved"));
        }
        Ok(Secret::new(code.to_owned()))
    }
}

/// Whether an item's `reprompt` lets it be used without the master password: only when it is missing,
/// `null` or the integer `0` (`CipherRepromptType.None`). Anything else refuses, so a value a later
/// Bitwarden writes another way (`1.0`, `"1"`, `true`, a new type) never reads as "no reprompt".
fn no_reprompt(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        // `as_u64` is `None` for a float, so `0.0` refuses too.
        Some(Value::Number(n)) => n.as_u64() == Some(0),
        Some(_) => false,
    }
}

/// The login's one saved passkey, as [`super::secret::Passkey`] holds it, then
/// checked as a command provider's is ([`Passkey::take`]). None saved is `none`. Two, a key that is not
/// ES256 on P-256, a counter that is not `"0"` or a field Bitwarden wrote another way is `wall` /
/// `passkey`: the owner can still give it. Each says which ([`Outcome::why`]), a field written another
/// way by its name: `key-shape` alone left no one able to tell what to fix. The strings move out of
/// the item into a scrubbed object.
fn passkey_of(item: &mut Value) -> Result<Passkey, Outcome> {
    let wall = |why| Outcome::with("wall", "passkey").why(why);
    let Some(Value::Array(saved)) = item.pointer_mut("/login/fido2Credentials") else {
        return Err(Outcome::of("none").why("none-saved"));
    };
    let one = match saved.as_mut_slice() {
        [] => return Err(Outcome::of("none").why("none-saved")),
        [one] => one,
        _ => return Err(wall("several-saved")),
    };
    let is = |name: &str, want: &str| {
        one.get(name).and_then(Value::as_str).is_some_and(|v| v.eq_ignore_ascii_case(want))
    };
    if !is("keyType", "public-key") || !is("keyAlgorithm", "ECDSA") || !is("keyCurve", "P-256") {
        return Err(wall("key-type"));
    }
    let counter = match one.get("counter") {
        Some(Value::String(c)) if c == "0" => 0,
        Some(Value::Number(n)) if n.as_u64() == Some(0) => 0,
        Some(Value::String(c)) if c.parse::<u64>().is_ok() => return Err(wall("key-counts")),
        Some(Value::Number(n)) if n.is_u64() => return Err(wall("key-counts")),
        _ => return Err(wall("key-shape-counter")),
    };
    // A host name reads the same in either case; Chrome compares it in lower case.
    let rp_id = one.get("rpId").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
    let mut moved = |name: &str| match one.get_mut(name) {
        Some(Value::String(s)) if !s.is_empty() => Some(std::mem::take(s)),
        _ => None,
    };
    let id = Secret::new(moved("credentialId").ok_or(wall("key-shape-id"))?);
    let credential_id = Secret::new(raw_id(id.expose()).ok_or(wall("key-shape-id"))?);
    let key = Scrubbed(json!({
        "credentialId": credential_id.expose(), "rpId": rp_id, "userHandle": moved("userHandle"),
        "privateKey": moved("keyValue"), "counter": counter,
    }));
    Passkey::take(&key.0).map_err(|e| match e {
        NotTaken::Counter => wall("key-shape-counter"),
        NotTaken::Counts => wall("key-counts"),
        NotTaken::Site => wall("key-shape-site"),
        NotTaken::Id => wall("key-shape-id"),
        NotTaken::User => wall("key-shape-user"),
        NotTaken::Key => wall("key-shape-key"),
    })
}

/// Bitwarden's credential id as the protocol's base64: a GUID is its sixteen bytes in the order
/// written (its `guidToRawFormat`), and `b64.` marks any other id's bytes in base64
/// ([`Passkey::take`] checks them).
fn raw_id(id: &str) -> Option<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    if let Some(b64) = id.strip_prefix("b64.") {
        return Some(b64.to_owned());
    }
    let hex: Vec<u8> = id.bytes().filter(|b| *b != b'-').collect();
    let dashes = id.bytes().filter(|b| *b == b'-').count();
    if hex.len() != 32 || !(dashes == 0 || dashes == 4) || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let bytes: Vec<u8> = hex
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()
        .ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// Moves one non-empty string out of the item into a [`Secret`], leaving an empty string behind.
fn take(item: &mut Value, pointer: &str) -> Option<Secret> {
    match item.pointer_mut(pointer) {
        Some(Value::String(s)) if !s.is_empty() => Some(Secret::new(std::mem::take(s))),
        _ => None,
    }
}

#[async_trait]
impl CredentialSource for BitwardenSource {
    fn caps(&self) -> super::caps::Caps {
        Self::CAPS
    }

    async fn ask(&self, request: &Request, budget: Duration) -> Answer {
        self.decide(request, Instant::now() + budget).await.unwrap_or_else(Answer::Not)
    }

    async fn create(&self, request: &CreateRequest, budget: Duration) -> Created {
        match self.make(request, Instant::now() + budget).await {
            Ok((password, saved)) => Created::Ok { password, saved },
            Err(why) => Created::Not(why),
        }
    }

    async fn save_key(&self, request: &SaveKeyRequest, budget: Duration) -> Outcome {
        self.keep(request, Instant::now() + budget).await.unwrap_or_else(|why| why)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{no_reprompt, raw_id};

    #[test]
    fn credential_ids_are_read_as_bitwarden_writes_them() {
        assert_eq!(raw_id("00010203-0405-0607-0809-0a0b0c0d0e0f").as_deref(), Some("AAECAwQFBgcICQoLDA0ODw"));
        assert_eq!(raw_id("000102030405060708090A0B0C0D0E0F").as_deref(), Some("AAECAwQFBgcICQoLDA0ODw"));
        assert_eq!(raw_id("b64.AQID-_8").as_deref(), Some("AQID-_8"));
        assert_eq!(raw_id("b64.AQID+/8=").as_deref(), Some("AQID+/8="), "checked by Passkey::take");
        for bad in ["", "0001-0203", "00010203-0405-0607-0809-0a0b0c0d0e0g", "c"] {
            assert_eq!(raw_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_a_missing_null_or_integer_zero_reprompt_passes() {
        assert!(no_reprompt(None));
        for ok in [json!(null), json!(0)] {
            assert!(no_reprompt(Some(&ok)), "{ok}");
        }
        for refused in [
            json!(1),
            json!(2),
            json!(-1),
            json!(1.0),
            json!(0.0),
            json!(0.5),
            json!("0"),
            json!("1"),
            json!(true),
            json!(false),
            json!({}),
            json!([]),
        ] {
            assert!(!no_reprompt(Some(&refused)), "{refused}");
        }
    }
}
