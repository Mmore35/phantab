//! Credential holders (THREAT-MODEL SR-38). A value lives in one of these from the moment it leaves the
//! seal until the call ends; dropping it zeroizes the bytes. No `Display`, `Serialize` or `Clone`, and
//! `Debug` prints `[redacted]`, so neither a format string nor an error can carry one by accident.

use std::fmt;

use base64::Engine as _;
use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use hmac::{KeyInit as _, Mac as _};
use phantab_cdp::FrameId;
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

type HmacSha256 = hmac::Hmac<Sha256>;

/// One saved-login value: a username, a password or a one-time code.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub(crate) fn new(value: String) -> Self {
        Secret(Zeroizing::new(value))
    }

    /// The value, for the one place that needs it: the page-call argument, the sweep's comparisons.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }

    /// Constant-time equality, so a sweep's comparison says nothing about how much of a field matched.
    pub(crate) fn matches(&self, other: &str) -> bool {
        self.0.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// The values the provider released for one call, in fill order, or the one passkey.
#[derive(Default)]
pub struct Values {
    pub(crate) username: Option<Secret>,
    pub(crate) password: Option<Secret>,
    pub(crate) code: Option<Secret>,
    pub(crate) passkey: Option<Passkey>,
}

/// A saved passkey the provider released for one call (THREAT-MODEL SR-93): its binary fields as
/// standard base64, as CDP takes them, each in a [`Secret`]. Only a P-256 key (ES256) whose counter is
/// 0, as a synced passkey's is: a credential that counts would need its count kept, which the vault
/// does not do.
pub struct Passkey {
    pub(crate) credential_id: Secret,
    /// The site the key is for: a host name, not a secret, and never written anywhere.
    pub(crate) rp_id: String,
    pub(crate) user_handle: Option<Secret>,
    /// Why the saved user handle was left out: a word of [`super::label::PASSKEY_WHY`]. The key still
    /// answers a request that names it, and the word is said only if the sign-in then fails.
    pub(crate) no_handle: Option<&'static str>,
    pub(crate) private_key: Secret,
}

impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passkey([redacted])")
    }
}

/// Why a provider's `values.passkey` is not taken: the first field that is missing or not in the one
/// shape a passkey is taken in (THREAT-MODEL SR-93). It names the field and never what it held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotTaken {
    /// A counter that is no number.
    Counter,
    /// A counter other than 0: the key is the owner's to give (`wall` / `passkey`).
    Counts,
    /// The `rpId` is no host name.
    Site,
    /// The credential id.
    Id,
    /// The private key, or no object at all.
    Key,
}

/// The DER of the two object identifiers a P-256 PKCS#8 key holds: `id-ecPublicKey` and `prime256v1`.
const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// Reads base64 as Bitwarden's own clients do (`atob`): the unused last bits may be anything, and
/// [`decode`] drops white space.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone),
);

/// The bytes of a base64 field, of either alphabet and padded or not; `None` where it is no base64 or
/// empty. Zeroized on drop.
fn decode(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    // One wiped copy, changed in place: `str::replace` would leave the key in an unwiped one (SR-38).
    let mut url_safe = Zeroizing::new(text.as_bytes().to_vec());
    url_safe.retain(|b| !b.is_ascii_whitespace());
    while url_safe.last() == Some(&b'=') {
        url_safe.pop();
    }
    for b in url_safe.iter_mut() {
        match *b {
            b'+' => *b = b'-',
            b'/' => *b = b'_',
            _ => {}
        }
    }
    // Into a buffer wiped on every way out: `decode` frees a half-decoded one unwiped when it fails.
    let mut bytes = Zeroizing::new(vec![0; base64::decoded_len_estimate(url_safe.len())]);
    let len = LENIENT.decode_slice(&*url_safe, &mut bytes).ok()?;
    bytes.truncate(len);
    Some(bytes).filter(|bytes| !bytes.is_empty())
}

/// A base64 field as standard base64, in a [`Secret`], with its bytes; `None` unless it decodes to 1 to
/// `max` bytes.
fn rebase(text: &str, max: usize) -> Option<(Secret, Zeroizing<Vec<u8>>)> {
    let bytes = decode(text).filter(|bytes| bytes.len() <= max)?;
    Some((Secret::new(STANDARD.encode(&*bytes)), bytes))
}

/// The user handle, or why it is left out: Chrome takes at most 64 bytes, as `WebAuthn` allows.
fn handle(value: Option<&Value>) -> Result<Option<Secret>, &'static str> {
    let text = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(value) => value.as_str().ok_or("key-shape-user")?,
    };
    let bytes = decode(text).ok_or("key-shape-user")?;
    if bytes.len() > 64 {
        return Err("key-shape-user-long");
    }
    Ok(Some(Secret::new(STANDARD.encode(&*bytes))))
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|w| w == part)
}

/// A host name as an `rpId` may be: lowercase letters, digits, `-` and inner dots.
fn host_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && !text.starts_with('.')
        && !text.ends_with('.')
        && !text.contains("..")
        && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

impl Passkey {
    /// `values.passkey` as the protocol gives it (`credentialId`, `rpId`, `userHandle`, `privateKey`
    /// in base64, `counter` a number). The strings stay in `value`, which the caller scrubs. A user
    /// handle that cannot be used does not cost the sign-in: the key loads without it, as one saved with
    /// none does, and answers a site that names the key it wants.
    pub(crate) fn take(value: &Value) -> Result<Passkey, NotTaken> {
        let Value::Object(m) = value else { return Err(NotTaken::Key) };
        let text = |name: &str| m.get(name).and_then(Value::as_str);
        match m.get("counter").and_then(Value::as_f64) {
            None => return Err(NotTaken::Counter),
            Some(n) if n != 0.0 => return Err(NotTaken::Counts),
            Some(_) => {}
        }
        let rp_id = text("rpId").filter(|r| host_name(r)).ok_or(NotTaken::Site)?.to_owned();
        let (credential_id, _) = text("credentialId").and_then(|t| rebase(t, 1023)).ok_or(NotTaken::Id)?;
        let (user_handle, no_handle) = match handle(m.get("userHandle")) {
            Ok(user_handle) => (user_handle, None),
            Err(why) => (None, Some(why)),
        };
        let (private_key, der) = text("privateKey").and_then(|t| rebase(t, 512)).ok_or(NotTaken::Key)?;
        if !holds(&der, EC_PUBLIC_KEY) || !holds(&der, PRIME256V1) {
            return Err(NotTaken::Key);
        }
        Ok(Passkey { credential_id, rp_id, user_handle, no_handle, private_key })
    }

    /// Whether the key is for `host`: its own `rpId`, or a site under it. A key for a site the page is
    /// not on never loads (SR-93); Chrome holds the request to the same rule.
    pub(crate) fn fits(&self, host: &str) -> bool {
        host == self.rp_id || host.strip_suffix(self.rp_id.as_str()).is_some_and(|sub| sub.ends_with('.'))
    }
}

impl fmt::Debug for Values {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Values([redacted])")
    }
}

impl Values {
    /// `[values.password, values.code].filter(Boolean)`: what the sweep blanks wherever it sits.
    pub(crate) fn secrets(&self) -> Vec<&Secret> {
        [self.password.as_ref(), self.code.as_ref()]
            .into_iter()
            .flatten()
            .filter(|s| !s.expose().is_empty())
            .collect()
    }

    /// `values` as the page-call argument, keys in `want` order (`Object.keys(values)` is the fill order).
    /// The JSON value goes into the CDP layer, which does not zeroize (a gap the report names).
    pub(crate) fn page_argument(&self) -> Value {
        let mut map = serde_json::Map::new();
        for (name, value) in
            [("username", &self.username), ("password", &self.password), ("code", &self.code)]
        {
            if let Some(v) = value {
                map.insert(name.to_owned(), Value::String(v.expose().to_owned()));
            }
        }
        Value::Object(map)
    }
}

/// What a sign-in that could not confirm its cleanup leaves on the page's record for the re-blank: a
/// keyed digest of the password and the code under a random key of its own, never a value (SR-38), and
/// the frames where one was filled or seen and not confirmed blanked. The re-blank finds a value by it in
/// whatever field the value now sits, of whatever type. Dropped, with its key zeroized, once the re-blank
/// confirms or the record goes.
pub struct Leftover {
    /// `None` when no random key could be had: then nothing can be confirmed, and the page stays held.
    key: Option<Zeroizing<[u8; 32]>>,
    digests: Vec<[u8; 32]>,
    frames: Vec<FrameId>,
}

impl fmt::Debug for Leftover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Leftover([redacted])")
    }
}

impl Leftover {
    pub(crate) fn new(secrets: &[&Secret], frames: Vec<FrameId>) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        if getrandom::fill(&mut key[..]).is_err() {
            return Leftover { key: None, digests: Vec::new(), frames };
        }
        let digests = secrets.iter().filter_map(|s| digest(&key, s.expose())).collect();
        Leftover { key: Some(key), digests, frames }
    }

    /// The frames whose failed read keeps the page held, besides the main frame.
    pub(crate) fn frames(&self) -> &[FrameId] {
        &self.frames
    }

    /// Whether the re-blank can tell a value at all (it has its key).
    pub(crate) fn can_check(&self) -> bool {
        self.key.is_some()
    }

    /// Whether `value` is the password or the code, in constant time per digest.
    pub(crate) fn holds(&self, value: &str) -> bool {
        let Some(key) = &self.key else { return false };
        if value.is_empty() || self.digests.is_empty() {
            return false;
        }
        let Some(seen) = digest(key, value) else { return false };
        self.digests.iter().fold(false, |any, d| any | bool::from(d.ct_eq(&seen)))
    }
}

/// What `browser_sign_up` leaves on the page's record while its password sits in the page
/// (SR-79..SR-82): keyed digests of the password and of each form the sweep looks for (`sweep_forms`),
/// under a random key of its own, never a value, and the frames it filled. While one is held a screenshot
/// is refused, and the sweep blanks a copy anywhere but a password field and stops the page on a copy in
/// its text or address. Dropped, with its key zeroized, when navigation takes the value away.
pub struct OnPage {
    /// `None` when no random key could be had: then nothing can be told, and the page stays held.
    key: Option<Zeroizing<[u8; 32]>>,
    /// The password itself, one per fill.
    exact: Vec<[u8; 32]>,
    /// Each sweep form's length in bytes, whether it is all ASCII-graphic, and its digest.
    forms: Vec<(usize, bool, [u8; 32])>,
    frames: Vec<FrameId>,
}

impl fmt::Debug for OnPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OnPage([redacted])")
    }
}

impl OnPage {
    /// The mark for `password` filled into `frames`, joined to an earlier mark on the same page so a copy
    /// of either value is still found.
    pub(crate) fn new(password: &Secret, frames: Vec<FrameId>, earlier: Option<&OnPage>) -> Self {
        let key = match earlier.and_then(|e| e.key.clone()) {
            Some(key) => Some(key),
            None if earlier.is_some() => None,
            None => {
                let mut key = Zeroizing::new([0u8; 32]);
                getrandom::fill(&mut key[..]).is_ok().then_some(key)
            }
        };
        let (mut exact, mut forms, mut all) =
            earlier.map(|e| (e.exact.clone(), e.forms.clone(), e.frames.clone())).unwrap_or_default();
        for f in frames {
            if !all.contains(&f) {
                all.push(f);
            }
        }
        let Some(k) = &key else { return OnPage { key, exact, forms, frames: all } };
        exact.extend(digest(k, password.expose()));
        for form in super::web::sweep_forms(Some(password)) {
            let v = form.expose();
            let graphic = v.bytes().all(|b| b.is_ascii_graphic());
            forms.extend(digest(k, v).map(|d| (v.len(), graphic, d)));
        }
        OnPage { key, exact, forms, frames: all }
    }

    /// The frames phantab filled, and every frame a sweep saw a copy in.
    pub(crate) fn frames(&self) -> &[FrameId] {
        &self.frames
    }

    /// The same mark with `more` frames that matter: a frame a sweep saw a copy in holds the page while it
    /// does not answer, as a frame phantab filled does, until it answers clean or goes.
    pub(crate) fn with_frames(&self, more: &[FrameId]) -> OnPage {
        let mut frames = self.frames.clone();
        for f in more {
            if !frames.contains(f) {
                frames.push(f.clone());
            }
        }
        OnPage { key: self.key.clone(), exact: self.exact.clone(), forms: self.forms.clone(), frames }
    }

    /// Whether the sweep can tell a value at all (it has its key).
    pub(crate) fn can_check(&self) -> bool {
        self.key.is_some()
    }

    /// Whether `value` is exactly a password phantab filled, in constant time per digest.
    pub(crate) fn holds(&self, value: &str) -> bool {
        let Some(key) = &self.key else { return false };
        if value.is_empty() {
            return false;
        }
        let Some(seen) = digest(key, value) else { return false };
        self.exact.iter().fold(false, |any, d| any | bool::from(d.ct_eq(&seen)))
    }

    /// Whether `text` holds a sweep form of a password phantab filled anywhere in it. A form that is all
    /// ASCII-graphic can only sit inside a run of such bytes, so only those runs are cut into windows.
    pub(crate) fn found_in(&self, text: &str) -> bool {
        let Some(key) = &self.key else { return false };
        let bytes = text.as_bytes();
        let mut found = false;
        for (len, graphic, want) in &self.forms {
            let len = *len;
            if len == 0 || len > bytes.len() {
                continue;
            }
            let runs: Vec<&[u8]> = if *graphic {
                bytes.split(|b| !b.is_ascii_graphic()).filter(|r| r.len() >= len).collect()
            } else {
                vec![bytes]
            };
            for run in runs {
                for window in run.windows(len) {
                    let Ok(mut mac) = HmacSha256::new_from_slice(&key[..]) else { return found };
                    mac.update(window);
                    let seen: [u8; 32] = mac.finalize().into_bytes().into();
                    found |= bool::from(want.ct_eq(&seen));
                }
            }
        }
        found
    }
}

fn digest(key: &[u8; 32], value: &str) -> Option<[u8; 32]> {
    digest_bytes(key, value.as_bytes())
}

fn digest_bytes(key: &[u8; 32], value: &[u8]) -> Option<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(value);
    Some(mac.finalize().into_bytes().into())
}

/// What phantab writes where it took a value out of a result.
pub(crate) const REDACTED: &str = "[redacted]";

/// The modulus of [`Echo`]'s rolling hash, the Mersenne prime 2^61 - 1.
const ROLL_MOD: u64 = (1 << 61) - 1;
/// How many bits of a form's rolling hash [`Echo`] keeps: enough to skip nearly every window without a
/// digest, too few to say anything about a value (a 20-bit hint fits about a million values each).
const NEAR_BITS: u32 = 20;

fn roll_mul(a: u64, b: u64) -> u64 {
    let wide = u128::from(a) * u128::from(b);
    let folded = (wide & u128::from(ROLL_MOD)) + (wide >> 61);
    let folded = u64::try_from(folded).unwrap_or(u64::MAX);
    if folded >= ROLL_MOD { folded - ROLL_MOD } else { folded }
}

fn roll_add(a: u64, b: u64) -> u64 {
    let sum = a + b;
    if sum >= ROLL_MOD { sum - ROLL_MOD } else { sum }
}

fn near(hash: u64) -> u32 {
    u32::try_from(hash & ((1 << NEAR_BITS) - 1)).unwrap_or(u32::MAX)
}

/// `hits` in order, with those that overlap or touch made one.
pub(crate) fn merge_spans(mut hits: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    hits.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in hits {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// One form [`Echo`] looks for: its length, a 20-bit hint of its rolling hash, and its keyed digest.
struct EchoForm {
    len: usize,
    near: u32,
    digest: [u8; 32],
    /// The code: found only as a whole token, as the sweep finds it.
    token: bool,
}

/// What a sign-in whose sweep found the password or code shown back on the page leaves with the engine,
/// so the value never reaches the agent. Like [`Leftover`] it holds no value
/// (SR-38): each form the sweep looks for is kept as its length, a keyed digest under a random key of
/// its own, and a 20-bit hint of a rolling hash under a random base, which lets a scan skip a window
/// without a digest. [`Echo::redact`] finds each form in a text by the hint, confirms it by the digest,
/// and writes `[redacted]` in its place.
pub struct Echo {
    key: Zeroizing<[u8; 32]>,
    base: u64,
    forms: Vec<EchoForm>,
    password: bool,
}

impl fmt::Debug for Echo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Echo([redacted])")
    }
}

impl Echo {
    /// The forms of the password to redact, and the code as a whole token. `None` when no random key
    /// could be had: then nothing can be redacted, and the caller keeps the page held instead.
    pub(crate) fn new(forms: &[Secret], code: Option<&Secret>, password: bool) -> Option<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        let mut seed = Zeroizing::new([0u8; 8]);
        if getrandom::fill(&mut key[..]).is_err() || getrandom::fill(&mut seed[..]).is_err() {
            return None;
        }
        // A base in [2, 2^61 - 2], away from the degenerate 0 and 1.
        let base = 2 + u64::from_le_bytes(*seed) % (ROLL_MOD - 3);
        let mut echo = Echo { key, base, forms: Vec::new(), password };
        let found = forms.iter().map(|f| (f, false)).chain(code.map(|c| (c, true)));
        for (form, token) in found {
            let bytes = form.expose().as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let digest = digest_bytes(&echo.key, bytes)?;
            if echo.forms.iter().any(|f| f.token == token && bool::from(f.digest.ct_eq(&digest))) {
                continue;
            }
            let near = near(echo.hash(bytes));
            echo.forms.push(EchoForm { len: bytes.len(), near, digest, token });
        }
        Some(echo)
    }

    /// Whether the password was among the values (else only the code was).
    pub fn password(&self) -> bool {
        self.password
    }

    fn hash(&self, bytes: &[u8]) -> u64 {
        bytes.iter().fold(0, |h, b| roll_add(roll_mul(h, self.base), u64::from(*b)))
    }

    /// The longest form, in bytes: how far around a cut a text has to be read for [`Echo::spans`] to
    /// find a form that lies across it.
    pub(crate) fn longest(&self) -> usize {
        self.forms.iter().map(|f| f.len).max().unwrap_or(0)
    }

    /// `text` with every form in it written `[redacted]`, or `None` when it holds none.
    pub fn redact(&self, text: &str) -> Option<String> {
        let spans = self.spans(text);
        if spans.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(text.len());
        let mut done = 0;
        for (start, end) in spans {
            out.push_str(&text[done..start]);
            out.push_str(REDACTED);
            done = end;
        }
        out.push_str(&text[done..]);
        Some(out)
    }

    /// Where the forms are in `text`: byte ranges in order, each of whole characters, none touching
    /// the next ([`merge_spans`]).
    pub(crate) fn spans(&self, text: &str) -> Vec<(usize, usize)> {
        let bytes = text.as_bytes();
        let mut lens: Vec<usize> = self.forms.iter().map(|f| f.len).collect();
        lens.sort_unstable();
        lens.dedup();
        let mut hits: Vec<(usize, usize)> = Vec::new();
        for len in lens {
            if bytes.len() < len {
                continue;
            }
            // base^(len-1): what the byte leaving the window weighs.
            let top = (1..len).fold(1, |p, _| roll_mul(p, self.base));
            let mut hash = self.hash(&bytes[..len]);
            let mut at = 0;
            loop {
                let hint = near(hash);
                if self.forms.iter().any(|f| f.len == len && f.near == hint)
                    && self.confirmed(text, at, len, hint)
                {
                    hits.push((at, at + len));
                }
                if at + len >= bytes.len() {
                    break;
                }
                let out = roll_mul(u64::from(bytes[at]), top);
                hash =
                    roll_add(roll_mul(roll_add(hash, ROLL_MOD - out), self.base), u64::from(bytes[at + len]));
                at += 1;
            }
        }
        merge_spans(hits)
    }

    /// Whether the window at `at` is one of the forms whose hint is `hint`. An exact match of a form,
    /// itself whole characters, starts and ends on character boundaries; a window that does not is none.
    fn confirmed(&self, text: &str, at: usize, len: usize, hint: u32) -> bool {
        if !text.is_char_boundary(at) || !text.is_char_boundary(at + len) {
            return false;
        }
        let Some(seen) = digest_bytes(&self.key, &text.as_bytes()[at..at + len]) else { return false };
        let edge = |c: Option<char>| !c.is_some_and(char::is_alphanumeric);
        let whole = edge(text[..at].chars().next_back()) && edge(text[at + len..].chars().next());
        self.forms
            .iter()
            .filter(|f| f.len == len && f.near == hint)
            .fold(false, |any, f| any | (bool::from(f.digest.ct_eq(&seen)) && (!f.token || whole)))
    }
}

/// Zeroizes every string in a JSON value from the page or the seal before it is dropped: a read of the
/// inputs carries the filled values back, and an unsealed payload carries them all.
pub(crate) fn scrub(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => map.values_mut().for_each(scrub),
        _ => {}
    }
}

/// A JSON value that is scrubbed when dropped.
pub(crate) struct Scrubbed(pub(crate) Value);

impl Drop for Scrubbed {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}

impl fmt::Debug for Scrubbed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "S3ntinel pw+/=!";

    #[test]
    fn debug_prints_no_value() {
        let s = Secret::new(PW.to_owned());
        assert_eq!(format!("{s:?}"), "[redacted]");
        assert_eq!(format!("{s:#?}"), "[redacted]");
        let v =
            Values { username: Some(Secret::new("u".into())), password: Some(s), code: None, passkey: None };
        let text = format!("{v:?} {v:#?}");
        assert!(!text.contains(PW) && !text.contains("S3ntinel"), "{text}");
        let sc = Scrubbed(serde_json::json!({ "p": PW }));
        assert!(!format!("{sc:?}").contains(PW));
    }

    #[test]
    fn matches_and_order() {
        let v = Values {
            username: Some(Secret::new("u".into())),
            password: Some(Secret::new(PW.into())),
            code: Some(Secret::new(String::new())),
            passkey: None,
        };
        assert!(v.password.as_ref().is_some_and(|p| p.matches(PW)));
        assert!(!v.password.as_ref().is_some_and(|p| p.matches("S3ntinel")));
        // An empty code is not a secret to look for (filter(Boolean)).
        assert_eq!(v.secrets().len(), 1);
        let arg = v.page_argument();
        let keys: Vec<_> = arg.as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
        assert_eq!(keys, ["username", "password", "code"]);
    }

    #[test]
    fn leftover_knows_a_value_only_by_its_digest() {
        let (pw, code) = (Secret::new(PW.into()), Secret::new("123456".into()));
        let l = Leftover::new(&[&pw, &code], vec![FrameId("F".into())]);
        assert!(l.can_check());
        assert!(l.holds(PW) && l.holds("123456"));
        assert!(!l.holds("S3ntinel") && !l.holds("") && !l.holds("1234567"));
        assert_eq!(l.frames(), [FrameId("F".into())]);
        assert_eq!(format!("{l:?}"), "Leftover([redacted])");
        // Another sign-in's leftover has its own key: the same value, another digest.
        let other = Leftover::new(&[&pw], Vec::new());
        assert_ne!(l.digests[0], other.digests[0]);
        // A username-only sign-in leaves nothing to look for.
        assert!(!Leftover::new(&[], Vec::new()).holds(PW));
    }

    #[test]
    fn an_echo_redacts_each_form_found_by_its_digest_alone() {
        let forms: Vec<Secret> =
            [PW, "S3ntinel%20pw%2B%2F%3D!", "UzNudGluZWwgcHcrLz0h"].map(|f| Secret::new(f.into())).into();
        let code = Secret::new("914207".into());
        let e = Echo::new(&forms, Some(&code), true).unwrap();
        assert!(e.password());
        assert_eq!(format!("{e:?}"), "Echo([redacted])");
        for (text, want) in [
            ("You typed S3ntinel pw+/=!", "You typed [redacted]"),
            ("?t=S3ntinel%20pw%2B%2F%3D!&x=1", "?t=[redacted]&x=1"),
            ("#UzNudGluZWwgcHcrLz0h", "#[redacted]"),
            ("S3ntinel pw+/=!", "[redacted]"),
            ("S3ntinel pw+/=!S3ntinel pw+/=! é", "[redacted] é"),
            ("é S3ntinel pw+/=! ü S3ntinel pw+/=!", "é [redacted] ü [redacted]"),
            ("Your code 914207.", "Your code [redacted]."),
            ("code=914207&next=S3ntinel pw+/=!", "code=[redacted]&next=[redacted]"),
        ] {
            assert_eq!(e.redact(text).as_deref(), Some(want), "{want}");
        }
        // Not a form: a near miss, the code inside a longer number, nothing at all.
        for text in ["S3ntinel pw+/=", "s3ntinel pw+/=!", "order 19142078", "x914207", "", "short"] {
            assert_eq!(e.redact(text), None, "{text:?}");
        }
        // Another echo has its own key and base.
        let other = Echo::new(&forms[..1], None, false).unwrap();
        assert!(!other.password());
        assert_ne!(other.forms[0].digest, e.forms[0].digest);
        assert_eq!(other.redact("Your code 914207"), None);
        // Nothing to look for: nothing redacted.
        assert_eq!(Echo::new(&[], None, false).unwrap().redact(PW), None);
    }

    #[test]
    fn on_page_finds_a_copy_but_holds_no_value() {
        let pw = Secret::new("Xy7!kq-Lm2@wPz9_aB3%".into());
        let m = OnPage::new(&pw, vec![FrameId("F".into())], None);
        assert!(m.can_check() && m.holds(pw.expose()) && !m.holds("Xy7!kq") && !m.holds(""));
        assert!(m.found_in("before Xy7!kq-Lm2@wPz9_aB3% after"));
        assert!(m.found_in("q=Xy7!kq-Lm2%40wPz9_aB3%25&x"));
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, pw.expose());
        assert!(m.found_in(&format!("data {b64} more")));
        assert!(!m.found_in("Xy7!kq-Lm2@wPz9_aB3 nothing whole"));
        assert_eq!(format!("{m:?}"), "OnPage([redacted])");
        // A second fill joins the first: both are found, both frames kept.
        let other = Secret::new("second pw with spaces".into());
        let j = OnPage::new(&other, vec![FrameId("G".into()), FrameId("F".into())], Some(&m));
        assert!(j.holds(pw.expose()) && j.holds(other.expose()));
        assert!(j.found_in("x second pw with spaces y") && j.found_in("Xy7!kq-Lm2@wPz9_aB3%"));
        assert_eq!(j.frames(), [FrameId("F".into()), FrameId("G".into())]);
    }

    #[test]
    fn passkeys_take_only_the_protocol_shape() {
        // A fixture-shaped key: the two OIDs inside a few other bytes, no key a site would take.
        let der = [&[0x30, 0x13][..], EC_PUBLIC_KEY, PRIME256V1].concat();
        let key = STANDARD.encode(&der);
        let good = serde_json::json!({ "credentialId": "AQID-_8", "rpId": "a.test", "userHandle": "BAU",
            "privateKey": key, "counter": 0 });
        let k = Passkey::take(&good).unwrap();
        assert_eq!(format!("{k:?}"), "Passkey([redacted])");
        assert_eq!(
            (k.credential_id.expose(), k.user_handle.as_ref().unwrap().expose()),
            ("AQID+/8=", "BAU=")
        );
        assert_eq!(k.private_key.expose(), STANDARD.encode(&der));
        assert!(k.fits("a.test") && k.fits("login.a.test") && !k.fits("aa.test") && !k.fits("a.test.evil"));
        let with = |name: &str, v: Value| {
            let mut x = good.clone();
            x[name] = v;
            Passkey::take(&x).map(|_| ())
        };
        assert_eq!(with("counter", serde_json::json!(3)), Err(NotTaken::Counts));
        assert_eq!(with("userHandle", Value::Null), Ok(()));
        // The refusal names the field.
        for (name, v, why) in [
            ("counter", serde_json::json!("0"), NotTaken::Counter),
            ("rpId", serde_json::json!("A.test"), NotTaken::Site),
            ("rpId", serde_json::json!("a.test/x"), NotTaken::Site),
            ("rpId", serde_json::json!(".test"), NotTaken::Site),
            ("credentialId", serde_json::json!(""), NotTaken::Id),
            ("credentialId", serde_json::json!("not base64!"), NotTaken::Id),
            ("privateKey", serde_json::json!(STANDARD.encode([1, 2, 3])), NotTaken::Key),
        ] {
            assert_eq!(with(name, v.clone()), Err(why), "{name}: {v}");
        }
        assert_eq!(Passkey::take(&serde_json::json!("key")).map(|_| ()), Err(NotTaken::Key));
        // A user handle that cannot be used is left out, with the word for why; the key still loads.
        for (v, why) in [
            (serde_json::json!(7), "key-shape-user"),
            (serde_json::json!(""), "key-shape-user"),
            (serde_json::json!("not base64!"), "key-shape-user"),
            (serde_json::json!(STANDARD.encode([7; 65])), "key-shape-user-long"),
        ] {
            let mut x = good.clone();
            x["userHandle"] = v.clone();
            let k = Passkey::take(&x).unwrap();
            assert!(k.user_handle.is_none(), "{v}");
            assert_eq!(k.no_handle, Some(why), "{v}");
        }
        for v in [Value::Null, serde_json::json!(STANDARD.encode([7; 64]))] {
            let mut x = good.clone();
            x["userHandle"] = v.clone();
            assert_eq!(Passkey::take(&x).unwrap().no_handle, None, "{v}");
        }
        // The same bytes written another way: either alphabet, padded, with the unused last bits set, or
        // with white space in it.
        for (written, same) in
            [("-_8", "+/8="), ("+/8", "+/8="), ("+/8=", "+/8="), ("BAV", "BAU="), (" BA\nU=\r\n", "BAU=")]
        {
            let mut x = good.clone();
            x["userHandle"] = written.into();
            x["credentialId"] = written.into();
            let k = Passkey::take(&x).unwrap();
            assert_eq!(k.user_handle.as_ref().unwrap().expose(), same, "{written}");
            assert_eq!(k.credential_id.expose(), same, "{written}");
        }
    }

    #[test]
    fn scrub_clears_every_string() {
        let mut v = serde_json::json!({ "a": [PW, { "b": PW }], "n": 1 });
        scrub(&mut v);
        assert!(!v.to_string().contains("S3ntinel"));
    }
}
