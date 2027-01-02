//! The opt-in for a site that signs in with an e-mailed code and keeps no password (THREAT-MODEL
//! SR-97): `passwordlessSite`, the site's host name, beside `account`, the e-mail address the owner
//! authorized for it. When no saved login fits, the call types that address into the site's own
//! e-mail step and presses its own continue control, as it does with a saved username. Nothing else
//! changes: it never types a password, never makes an account, reads no mail and passes no human
//! check. If the site sends a code, the agent enters it only if it may read the owner's
//! mail for this sign-in, else the owner does.
//!
//! It applies only when every frame URL of the form, and the URL it posts to, is on that site or a
//! name under it; the form asks for the username alone (no password, no code field); and the vault
//! answered `none` for want of a login, so a saved login it can fill still wins.
//!
//! Typing the address holds the page (SR-67) under this module's own account key, which no vault
//! issued and which says so by its prefix: while it holds the page it never goes to a vault, whatever a
//! later call's arguments, and a login a vault gives is refused as another account's. The first
//! code-only step after the address answers `wall` / `emailed-code` (or `next-step` / `code-or-passkey`
//! on the address submit itself) without asking a vault for a code, and marks
//! the key so a later code step (an authenticator's) answers as the vault does.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

use super::label::Outcome;
use super::secret::{Secret, Values};
use super::web::registrable;

/// The argument's name.
pub(crate) const ARG: &str = "passwordlessSite";

/// The opt-in a call made, checked: the site, lower case, and the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OptIn {
    pub(crate) site: String,
    pub(crate) account: String,
}

/// `passwordlessSite` and `account` from a call's arguments: `None` when the call did not opt in, or
/// why the call is refused before anything is done.
///
/// # Errors
/// The message for a `passwordlessSite` that is not a site's own host name, or one without an e-mail
/// address in `account`.
pub(crate) fn opt_in(args: &Value) -> Result<Option<OptIn>, String> {
    let site = match args.get(ARG) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.to_ascii_lowercase(),
        Some(_) => return Err(BAD_SITE.into()),
    };
    if !site_name(&site) {
        return Err(BAD_SITE.into());
    }
    let Some(account) = args.get("account").and_then(Value::as_str).filter(|a| email(a)) else {
        return Err(NO_ADDRESS.into());
    };
    Ok(Some(OptIn { site, account: account.to_owned() }))
}

const BAD_SITE: &str = "passwordlessSite must be the site's own host name, such as claude.ai: not a URL, and not a shared suffix such as co.uk.";
const NO_ADDRESS: &str =
    "passwordlessSite needs account: the e-mail address the owner signs in to that site with.";

/// A host name a site owns: lower-case letters, digits, `-` and inner dots, and either a name with a
/// registrable domain of its own or `localhost` / an IPv4 address (which then cover every port, and
/// names under `localhost`, on that machine: for a test; the call's own rules refuse plain HTTP
/// elsewhere). Never a public suffix (`ai`, `co.uk`,
/// `github.io`), which would cover other people's sites.
fn site_name(site: &str) -> bool {
    let shaped = !site.is_empty()
        && site.len() <= 253
        && !site.starts_with(['.', '-'])
        && !site.ends_with(['.', '-'])
        && !site.contains("..")
        && site.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    shaped
        && (registrable(site).is_some() || site == "localhost" || site.parse::<std::net::Ipv4Addr>().is_ok())
}

/// An address as a person types one: one `@`, a local part of at most 64 bytes, a domain with a dot,
/// at most 254 bytes in all, and no space or control character.
pub(crate) fn email(text: &str) -> bool {
    let Some((local, domain)) = text.split_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && text.len() <= 254
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether every host is the site or a name under it.
pub(crate) fn covers(site: &str, hosts: &[String]) -> bool {
    !hosts.is_empty()
        && hosts.iter().all(|h| h == site || h.strip_suffix(site).is_some_and(|head| head.ends_with('.')))
}

/// The address to type, as a saved username is typed, and its account key, for an opted-in call on a
/// form on `hosts` that asks for `want` alone, after the vault answered `outcome`. Only a `none` for
/// want of a login falls through (a plain one, or `no-login`); every other answer stands.
pub(crate) fn step(
    opt_in: Option<&OptIn>,
    hosts: &[String],
    want: &[&str],
    outcome: &Outcome,
) -> Option<(Values, String)> {
    let o = opt_in?;
    let no_login = outcome.status == "none" && matches!(outcome.why, None | Some("no-login"));
    if !no_login || want != ["username"] || !covers(&o.site, hosts) {
        return None;
    }
    let values = Values { username: Some(Secret::new(o.account.clone())), ..Values::default() };
    Some((values, account_key(&o.site, &o.account)))
}

/// The prefix of the key the address holds a page under, until its code step is answered. The `.` keeps
/// it apart from a named vault's `name:` prefix, whose names are `a-z`, digits and `-` alone.
const TYPED: &str = "phantab.passwordless:";
/// The prefix of that key once its code step was answered.
const CODED: &str = "phantab.passwordless-coded:";

/// The guard file's key for an address on a site: `phantab.passwordless:`, the site, `:`, and the first
/// 32 hex digits of the SHA-256 of `phantab-sign-in-passwordless:{site}\n{address}`, the address in lower
/// case. Stable, so a stop on it lasts. It names the site, as the guard file's entry for it does, and not
/// the address.
pub(crate) fn account_key(site: &str, account: &str) -> String {
    let text = format!("phantab-sign-in-passwordless:{site}\n{}", account.to_lowercase());
    let mut hex = crate::util::hex(&Sha256::digest(text.as_bytes()));
    hex.truncate(32);
    format!("{TYPED}{site}:{hex}")
}

/// Whether a key is this module's, which no vault issued and none is sent.
pub(crate) fn ours(key: &str) -> bool {
    key.starts_with(TYPED) || key.starts_with(CODED)
}

/// The key to hold once the code step after the address is answered: for a key whose code step was not
/// answered yet, on a form on `hosts` its site covers.
pub(crate) fn coded(key: &str, hosts: &[String]) -> Option<String> {
    let rest = key.strip_prefix(TYPED)?;
    let (site, _) = rest.split_once(':')?;
    covers(site, hosts).then(|| format!("{CODED}{rest}"))
}

/// Whether a held key and the key a call would act under are the same account.
pub(crate) fn same(held: &str, key: &str) -> bool {
    let plain = |k: &str| k.strip_prefix(CODED).map_or_else(|| k.to_owned(), |rest| format!("{TYPED}{rest}"));
    plain(held) == plain(key)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn hosts(h: &[&str]) -> Vec<String> {
        h.iter().map(|s| (*s).to_owned()).collect()
    }

    fn claude() -> OptIn {
        OptIn { site: "claude.ai".into(), account: "owner@example.com".into() }
    }

    #[test]
    fn no_opt_in_without_the_argument() {
        assert_eq!(opt_in(&json!({"account": "owner@example.com"})), Ok(None));
        assert_eq!(opt_in(&json!({"passwordlessSite": null})), Ok(None));
    }

    #[test]
    fn the_site_and_address_are_taken_lower_case_site() {
        assert_eq!(
            opt_in(&json!({"passwordlessSite": "Claude.AI", "account": "owner@example.com"})),
            Ok(Some(claude()))
        );
        assert!(opt_in(&json!({"passwordlessSite": "localhost", "account": "a@b.test"})).unwrap().is_some());
        assert!(opt_in(&json!({"passwordlessSite": "127.0.0.1", "account": "a@b.test"})).unwrap().is_some());
    }

    // Must fire: anything but a site's own host name, or no address beside it.
    #[test]
    fn a_url_a_suffix_or_no_address_is_refused() {
        for site in [
            json!("https://claude.ai"),
            json!("claude.ai/login"),
            json!("ai"),
            json!("co.uk"),
            json!("github.io"),
            json!(".claude.ai"),
            json!("claude..ai"),
            json!(""),
            json!(true),
        ] {
            let r = opt_in(&json!({"passwordlessSite": site, "account": "owner@example.com"}));
            assert_eq!(r, Err(BAD_SITE.into()), "{site}");
        }
        for account in
            [json!(null), json!("owner"), json!("owner@localhost"), json!("a b@c.d"), json!("a@b@c.d")]
        {
            let r = opt_in(&json!({"passwordlessSite": "claude.ai", "account": account}));
            assert_eq!(r, Err(NO_ADDRESS.into()), "{account}");
        }
    }

    #[test]
    fn covers_the_site_and_names_under_it_only() {
        assert!(covers("claude.ai", &hosts(&["claude.ai"])));
        assert!(covers("claude.ai", &hosts(&["claude.ai", "auth.claude.ai"])));
        // Must not fire: another site, one whose name ends the same, or one frame elsewhere.
        assert!(!covers("claude.ai", &hosts(&["notclaude.ai"])));
        assert!(!covers("claude.ai", &hosts(&["claude.ai", "evil.example"])));
        assert!(!covers("claude.ai", &hosts(&["claude.ai.evil.example"])));
        assert!(!covers("claude.ai", &[]));
    }

    #[test]
    fn only_a_none_on_the_site_types_the_address() {
        let on = hosts(&["claude.ai"]);
        let none = Outcome::of("none").why("no-login");
        assert!(step(Some(&claude()), &on, &["username"], &none).is_some());
        assert!(step(Some(&claude()), &on, &["username"], &Outcome::of("none")).is_some());
        // Must not fire: no opt-in, another site, a code, a password or a username with a password, or
        // any answer but a none for want of a login.
        assert!(step(None, &on, &["username"], &none).is_none());
        assert!(step(Some(&claude()), &hosts(&["example.com"]), &["username"], &none).is_none());
        assert!(step(Some(&claude()), &on, &["code"], &none).is_none());
        assert!(step(Some(&claude()), &on, &["password"], &none).is_none());
        assert!(step(Some(&claude()), &on, &["username", "password"], &none).is_none());
        assert!(step(Some(&claude()), &on, &["password", "code"], &none).is_none());
        for not in [
            Outcome::of("locked"),
            Outcome::of("ambiguous"),
            Outcome::of("refused"),
            Outcome::of("refused").why("other-account"),
            Outcome::with("wall", "code-not-saved"),
            Outcome::of("none").why("vault-cannot-release"),
        ] {
            assert!(step(Some(&claude()), &on, &["username"], &not).is_none(), "{not:?}");
        }
    }

    #[test]
    fn the_key_says_it_is_ours_and_is_coded_once_on_its_site() {
        let on = hosts(&["claude.ai"]);
        let key = account_key("claude.ai", "owner@example.com");
        assert!(ours(&key));
        let done = coded(&key, &on).unwrap();
        assert!(ours(&done) && same(&done, &key) && same(&key, &done));
        assert!(coded(&key, &hosts(&["auth.claude.ai"])).is_some());
        // Must not fire: another site's form, a second code step, a vault's key (a vault named
        // `passwordless` included), or another address.
        assert_eq!(coded(&key, &hosts(&["bank.example"])), None);
        assert_eq!(coded(&key, &hosts(&["claude.ai", "bank.example"])), None);
        assert_eq!(coded(&done, &on), None);
        for theirs in ["3f2a", "bitwarden:3f2a", "passwordless:3f2a", "passwordless-coded:claude.ai:3f2a"] {
            assert!(!ours(theirs), "{theirs}");
            assert_eq!(coded(theirs, &on), None, "{theirs}");
        }
        assert!(!same(&key, &account_key("claude.ai", "other@example.com")));
        assert!(!same(&key, &account_key("example.com", "owner@example.com")));
        assert!(!same(&done, "3f2a"));
    }

    #[test]
    fn the_typed_value_is_the_address_and_nothing_else() {
        let Some((values, key)) =
            step(Some(&claude()), &hosts(&["claude.ai"]), &["username"], &Outcome::of("none"))
        else {
            panic!("no type step");
        };
        assert_eq!(values.username.as_ref().map(Secret::expose), Some("owner@example.com"));
        assert!(values.password.is_none() && values.code.is_none() && values.passkey.is_none());
        assert_eq!(key, account_key("claude.ai", "OWNER@example.com"));
        assert_ne!(key, account_key("claude.ai", "other@example.com"));
        assert_ne!(key, account_key("example.com", "owner@example.com"));
        assert_eq!(key.len(), "phantab.passwordless:claude.ai:".len() + 32);
        assert!(!key.contains("owner"));
    }
}
