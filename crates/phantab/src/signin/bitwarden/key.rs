//! `browser_save_authenticator`'s save in the owner's vault (THREAT-MODEL SR-99; docs/BITWARDEN.md §
//! Authenticator keys). The login is the one a sign-in on the page would use, chosen by the same code with
//! the same refusals ([`BitwardenSource::login`]). Its one-time-code field is empty: the key goes in. It
//! holds this key: nothing is written. It holds another: `key-exists`, unless the call said `replace`, and
//! then the old value is kept in a hidden field of the same login, so a setup the site never finished
//! loses nothing. Written with `bw edit item <id>`, the encoded login on the child's stdin → read back
//! with `bw get item <id>`, and only a vault that holds the key answers `saved` → `bw sync`, best effort.

use serde_json::{Value, json};
use tokio::time::Instant;

use super::cli::{self, Call};
use super::create::{encoded, json_of, set_string};
use super::{BitwardenSource, take};
use crate::signin::Outcome;
use crate::signin::secret::Scrubbed;
use crate::signin::setup_key::SetupKey;
use crate::signin::source::SaveKeyRequest;

/// The hidden field an earlier key is kept in.
const EARLIER_KEY: &str = "Earlier authenticator key";
/// Bitwarden's type number of a hidden custom field.
const HIDDEN: u8 = 1;

impl BitwardenSource {
    /// Puts the key in the login's one-time-code field. Both sides are the call's answer.
    pub(super) async fn keep(&self, request: &SaveKeyRequest, deadline: Instant) -> Result<Outcome, Outcome> {
        let c = &self.config;
        let failed = || Outcome::of("provider-failed");
        let (session, mut list, chosen) = self.login(&request.login, deadline).await?;
        let item = list.0.get_mut(chosen).ok_or_else(failed)?;
        let id = item.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()).ok_or_else(failed)?;
        let id = id.to_owned();
        // An organization can hide a login's password and key from a member: the CLI then prints both as
        // null. Such a login may well hold a key, so it is not written to.
        let text = |at: &str| item.pointer(at).and_then(Value::as_str).is_some_and(|t| !t.is_empty());
        if text("/organizationId") && !text("/login/password") {
            return Err(Outcome::of("refused"));
        }
        let earlier = take(item, "/login/totp");
        if let Some(held) = &earlier {
            if SetupKey::saved(held.expose()).is_some_and(|k| k.same(&request.key)) {
                return Ok(Outcome::of("saved"));
            }
            if !request.replace {
                return Err(Outcome::of("key-exists"));
            }
        }
        let mut login = Scrubbed(item.take());
        drop(list);
        if let Some(held) = &earlier {
            let field = json!({"name": EARLIER_KEY, "value": held.expose(), "type": HIDDEN});
            let fields = login.0.as_object_mut().ok_or_else(failed)?.entry("fields").or_insert(Value::Null);
            match fields {
                Value::Array(fields) => fields.push(field),
                none => *none = Value::Array(vec![field]),
            }
        }
        let key = request.key.to_save();
        let values = login.0.get_mut("login").and_then(Value::as_object_mut).ok_or_else(failed)?;
        values.entry("totp").or_insert(Value::Null);
        set_string(&mut login.0, "/login/totp", key.expose()).ok_or_else(failed)?;
        let input = encoded(&login.0).ok_or_else(failed)?;
        drop(login);
        let edit = ["edit", "item", id.as_str()];
        let call = Call { stdin: Some(input.as_bytes()), ..Call::new(&edit, Some(&session)) };
        // From here on the key may be in the vault whatever goes wrong, `bw` running out of time included, so
        // every failure is the one answer that says so. It prints the whole login back: only its id is read.
        let edited = json_of(c, &call, deadline).await.map_err(|_| failed())?;
        drop(input);
        let same = edited.0.get("id").and_then(Value::as_str) == Some(id.as_str());
        drop(edited);
        if !same {
            return Err(failed());
        }
        let mut back = json_of(c, &Call::new(&["get", "item", &id], Some(&session)), deadline)
            .await
            .map_err(|_| failed())?;
        let held = take(&mut back.0, "/login/totp")
            .and_then(|t| SetupKey::saved(t.expose()))
            .is_some_and(|k| k.same(&request.key));
        drop(back);
        if !held {
            return Err(failed());
        }
        // Offline or refused, the write already reached the server: the next sign-in's sync picks it up.
        let _ = cli::run(c, &Call::new(&["sync"], Some(&session)), deadline).await;
        Ok(Outcome::of("saved"))
    }
}
