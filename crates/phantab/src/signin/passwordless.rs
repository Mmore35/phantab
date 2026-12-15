//! The opt-in for a site that signs in with an e-mailed code and keeps no password (THREAT-MODEL
//! SR-97): `passwordlessSite`, the site's host name, beside `account`, the e-mail address the owner
//! authorized for it. When no saved login fits, the call types that address into the site's own
//! e-mail step and presses its own continue control, as it does with a saved username. Nothing else
//! changes: it never types a password, never makes an account, reads no mail and passes no human
//! check. The site's code goes to the address; the agent enters it only if it may read the owner's
//! mail for this sign-in, else the owner does.
//!
//! It applies only when every frame URL of the form, and the URL it posts to, is on that site or a
//! name under it; the form asks for the username alone (no password, no code field); and the vault
//! answered `none`, so a saved login still wins. A code step on that site after it answers `wall` /
//! `emailed-code` in place of `none`.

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
/// registrable domain of its own or `localhost` / an IPv4 address (which the page must then be on
/// exactly; the call's own rules refuse plain HTTP elsewhere). Never a public suffix (`ai`, `co.uk`,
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

/// What the call does when the vault answered `outcome`.
#[derive(Debug)]
pub(crate) enum Step {
    /// Type the address, as a saved username is typed, under this account key.
    Type(Values, String),
    /// A code step: the site e-mailed it.
    Code,
    /// The vault's answer stands.
    Not,
}

/// The step for an opted-in call on a form on `hosts` that asks for `want`, after the vault answered
/// `outcome`. Only a `none` falls through; a `none` because an owner's pin keeps this site's logins in a
/// vault that cannot release them (`vault-cannot-release`) stands, as every other answer does.
pub(crate) fn step(opt_in: Option<&OptIn>, hosts: &[String], want: &[&str], outcome: &Outcome) -> Step {
    let Some(o) = opt_in else { return Step::Not };
    if outcome.status != "none" || outcome.why == Some("vault-cannot-release") || !covers(&o.site, hosts) {
        return Step::Not;
    }
    match want {
        ["username"] => {
            let values = Values { username: Some(Secret::new(o.account.clone())), ..Values::default() };
            Step::Type(values, account_key(&o.site, &o.account))
        }
        ["code"] => Step::Code,
        _ => Step::Not,
    }
}

/// The guard file's key for an address on a site: `sha256('phantab-sign-in-passwordless:' + site + '\n'
/// + address)`, address in lower case, first 32 hex digits. Stable, so a stop on it lasts, and it names
/// neither.
pub(crate) fn account_key(site: &str, account: &str) -> String {
    let text = format!("phantab-sign-in-passwordless:{site}\n{}", account.to_lowercase());
    let mut hex = crate::util::hex(&Sha256::digest(text.as_bytes()));
    hex.truncate(32);
    hex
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
        assert!(matches!(step(Some(&claude()), &on, &["username"], &none), Step::Type(..)));
        assert!(matches!(step(Some(&claude()), &on, &["username"], &Outcome::of("none")), Step::Type(..)));
        assert!(matches!(step(Some(&claude()), &on, &["code"], &none), Step::Code));
        // Must not fire: no opt-in, another site, a password or a username with a password, or
        // any answer but a plain none.
        assert!(matches!(step(None, &on, &["username"], &none), Step::Not));
        assert!(matches!(step(Some(&claude()), &hosts(&["example.com"]), &["username"], &none), Step::Not));
        assert!(matches!(step(Some(&claude()), &on, &["password"], &none), Step::Not));
        assert!(matches!(step(Some(&claude()), &on, &["username", "password"], &none), Step::Not));
        assert!(matches!(step(Some(&claude()), &on, &["password", "code"], &none), Step::Not));
        for not in [
            Outcome::of("locked"),
            Outcome::of("ambiguous"),
            Outcome::of("refused"),
            Outcome::with("wall", "code-not-saved"),
            Outcome::of("none").why("vault-cannot-release"),
        ] {
            assert!(matches!(step(Some(&claude()), &on, &["username"], &not), Step::Not), "{not:?}");
        }
    }

    #[test]
    fn the_typed_value_is_the_address_and_nothing_else() {
        let Step::Type(values, key) =
            step(Some(&claude()), &hosts(&["claude.ai"]), &["username"], &Outcome::of("none"))
        else {
            panic!("no type step");
        };
        assert_eq!(values.username.as_ref().map(Secret::expose), Some("owner@example.com"));
        assert!(values.password.is_none() && values.code.is_none() && values.passkey.is_none());
        assert_eq!(key, account_key("claude.ai", "OWNER@example.com"));
        assert_ne!(key, account_key("claude.ai", "other@example.com"));
        assert_ne!(key, account_key("example.com", "owner@example.com"));
        assert_eq!(key.len(), 32);
        assert!(!key.contains("owner"));
    }
}
