//! A site's authenticator setup key: the `otpauth://totp/…` text behind a two-factor QR code, checked and
//! reduced to the part that makes codes (THREAT-MODEL SR-99). The label, the issuer and every other
//! word the page wrote are dropped, so nothing but a checked key is ever saved.

use zeroize::Zeroizing;

use super::secret::Secret;
use super::web::percent_decoded;

/// The longest `otpauth://` text read: a QR code holds at most 4,296 characters.
pub(crate) const LONGEST: usize = 4_300;
/// RFC 4226 asks for a 128-bit key; large sites hand out 80 bits, so that is the floor.
const SHORTEST_KEY: usize = 16;
const LONGEST_KEY: usize = 256;

/// The scheme an authenticator's link has.
const SCHEME: &str = "otpauth://";

/// Why a setup text was not taken, as the answer's reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotAKey {
    /// Not an `otpauth://` link at all.
    Other,
    /// A counter-based code, or a kind phantab does not know.
    NotTimeBased,
    /// No key, a key that is not base32 or of a wrong length, or settings phantab does not save.
    Shape,
}

/// The hash a code is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    fn read(text: &str) -> Option<Algorithm> {
        match text.to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Some(Algorithm::Sha1),
            "SHA256" | "SHA-256" => Some(Algorithm::Sha256),
            "SHA512" | "SHA-512" => Some(Algorithm::Sha512),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }
}

/// A checked time-based setup key.
#[derive(Debug)]
pub(crate) struct SetupKey {
    /// Base32, upper case, no spaces and no padding.
    secret: Secret,
    algorithm: Algorithm,
    digits: u8,
    period: u16,
}

impl SetupKey {
    /// Reads an `otpauth://totp/…` link as a site wrote it.
    ///
    /// # Errors
    /// [`NotAKey`] says why it is not one phantab saves.
    pub(crate) fn read(text: &str) -> Result<SetupKey, NotAKey> {
        let text = text.trim();
        let head = text.get(..SCHEME.len()).ok_or(NotAKey::Other)?;
        if !head.eq_ignore_ascii_case(SCHEME) {
            return Err(NotAKey::Other);
        }
        if text.len() > LONGEST {
            return Err(NotAKey::Shape);
        }
        let rest = &text[SCHEME.len()..];
        let (path, query) = rest.split_once('?').ok_or(NotAKey::Shape)?;
        if !path.split('/').next().is_some_and(|kind| kind.eq_ignore_ascii_case("totp")) {
            return Err(NotAKey::NotTimeBased);
        }
        let query = query.split('#').next().unwrap_or_default();
        let mut secret = None;
        let (mut algorithm, mut digits, mut period) = (Algorithm::Sha1, 6, 30);
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = name.to_ascii_lowercase();
            // What else a site adds (an issuer, a picture) is not read, so it cannot spoil the key.
            if !["secret", "algorithm", "digits", "period", "encoder"].contains(&name.as_str()) {
                continue;
            }
            let value = percent_decoded(value).ok_or(NotAKey::Shape)?;
            match name.as_str() {
                // A link that names two keys does not say which one the site means.
                "secret" if secret.is_some() => return Err(NotAKey::Shape),
                "secret" => secret = Some(bare(&value).ok_or(NotAKey::Shape)?),
                "algorithm" => algorithm = Algorithm::read(&value).ok_or(NotAKey::Shape)?,
                "digits" => {
                    digits = value.parse().ok().filter(|d| (6..=8).contains(d)).ok_or(NotAKey::Shape)?;
                }
                "period" => {
                    period = value.parse().ok().filter(|p| (10..=300).contains(p)).ok_or(NotAKey::Shape)?;
                }
                // Steam's codes are letters, made another way from the same kind of link.
                "encoder" if value.eq_ignore_ascii_case("steam") => return Err(NotAKey::NotTimeBased),
                _ => {}
            }
        }
        Ok(SetupKey { secret: secret.ok_or(NotAKey::Shape)?, algorithm, digits, period })
    }

    /// Reads what a vault's one-time-code field holds: a link, or the bare key with the usual settings.
    /// `None` for anything else (a Steam key, a note), which is then a different key.
    pub(crate) fn saved(text: &str) -> Option<SetupKey> {
        match SetupKey::read(text) {
            Ok(key) => Some(key),
            Err(NotAKey::Other) => {
                Some(SetupKey { secret: bare(text)?, algorithm: Algorithm::Sha1, digits: 6, period: 30 })
            }
            Err(_) => None,
        }
    }

    /// Another holder of the same key, for a request sent on to one source of several.
    pub(crate) fn copy(&self) -> SetupKey {
        SetupKey { secret: Secret::new(self.secret.expose().to_owned()), ..*self }
    }

    /// Whether both make the same codes.
    pub(crate) fn same(&self, other: &SetupKey) -> bool {
        let settings = |k: &SetupKey| (k.algorithm, k.digits, k.period);
        settings(self) == settings(other)
            && crate::util::same_secret(self.secret.expose().as_bytes(), other.secret.expose().as_bytes())
    }

    /// The key as a vault keeps it: bare when the settings are the usual ones, else a link phantab wrote
    /// itself, holding the settings and no word from the page.
    pub(crate) fn to_save(&self) -> Secret {
        let secret = self.secret.expose();
        if (self.algorithm, self.digits, self.period) == (Algorithm::Sha1, 6, 30) {
            return Secret::new(secret.to_owned());
        }
        // One allocation at its final size, so no shorter copy of the key is left behind.
        let mut link = String::with_capacity(secret.len() + 96);
        for part in [
            "otpauth://totp/phantab?secret=",
            secret,
            "&algorithm=",
            self.algorithm.name(),
            "&digits=",
            &self.digits.to_string(),
            "&period=",
            &self.period.to_string(),
        ] {
            link.push_str(part);
        }
        Secret::new(link)
    }

    /// The key as pages write it out: in one piece and in groups of four, with a space, a space that does
    /// not break or a dash between them, each in both cases.
    pub(crate) fn forms(&self) -> Vec<Secret> {
        let whole = self.secret.expose();
        let mut forms = Vec::with_capacity(8);
        for gap in ["", " ", "\u{a0}", "-"] {
            let mut upper = String::with_capacity(whole.len() * 2);
            for (i, c) in whole.chars().enumerate() {
                if i > 0 && i % 4 == 0 {
                    upper.push_str(gap);
                }
                upper.push(c);
            }
            let lower = upper.to_ascii_lowercase();
            forms.push(Secret::new(upper));
            forms.push(Secret::new(lower));
        }
        forms
    }
}

/// The key in base32, upper case, without the spaces, dashes and padding people write it with; `None`
/// when it is not base32, or too short or long to be a key.
fn bare(text: &str) -> Option<Secret> {
    let text = text.trim().trim_end_matches('=');
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for c in text.chars() {
        match c.to_ascii_uppercase() {
            c @ ('A'..='Z' | '2'..='7') => out.push(c),
            ' ' | '-' => {}
            _ => return None,
        }
    }
    // 1, 3 or 6 characters past a whole group of 8 cannot end a byte.
    let whole = !matches!(out.len() % 8, 1 | 3 | 6);
    ((SHORTEST_KEY..=LONGEST_KEY).contains(&out.len()) && whole)
        .then(|| Secret::new(std::mem::take(&mut *out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture key of RFC 6238's test vectors, in base32.
    const KEY: &str = "GEZDGNBVGY3TQOJQ";

    fn link(query: &str) -> String {
        format!("otpauth://totp/Example:user@a.test?{query}")
    }

    #[test]
    fn a_site_s_link_is_reduced_to_its_key() {
        let usual = SetupKey::read(&link(&format!("secret={KEY}&issuer=Example"))).unwrap();
        assert!(usual.to_save().matches(KEY));
        let odd = link(&format!("issuer=100%&image=%zz&secret={KEY}&encoder=base32"));
        assert!(SetupKey::read(&odd).unwrap().to_save().matches(KEY), "only the key's own words are read");
        let padded = format!("OTPAUTH://TOTP/x?SECRET={KEY}%3D%3D&algorithm=sha1&digits=6&period=30");
        assert!(SetupKey::read(&padded).unwrap().to_save().matches(KEY));
        let other = SetupKey::read(&link(&format!("secret={KEY}&algorithm=SHA256&digits=8&period=60")));
        let want = format!("otpauth://totp/phantab?secret={KEY}&algorithm=SHA256&digits=8&period=60");
        assert!(other.unwrap().to_save().matches(&want), "no word of the page is kept");
    }

    #[test]
    fn what_is_not_a_time_based_key_is_refused() {
        let no = |text: &str| SetupKey::read(text).err();
        assert_eq!(no("https://a.test/?secret=GEZDGNBVGY3TQOJQ"), Some(NotAKey::Other));
        assert_eq!(no(KEY), Some(NotAKey::Other), "bare text on a page is never taken for a key");
        assert_eq!(no("é"), Some(NotAKey::Other));
        assert_eq!(no(&format!("otpauth://hotp/x?secret={KEY}&counter=1")), Some(NotAKey::NotTimeBased));
        assert_eq!(no(&format!("otpauth://steam/x?secret={KEY}")), Some(NotAKey::NotTimeBased));
        assert_eq!(no(&link(&format!("secret={KEY}&encoder=steam"))), Some(NotAKey::NotTimeBased));
        for query in [
            String::new(),
            "secret=".into(),
            "secret=GEZDGNBV".into(),
            "secret=GEZDGNBVGY3TQOJ1".into(),
            format!("secret={KEY}A"),
            format!("secret={KEY}&secret={KEY}"),
            format!("secret={KEY}%"),
            format!("secret={KEY}&digits=5"),
            format!("secret={KEY}&digits=10"),
            format!("secret={KEY}&period=0"),
            format!("secret={KEY}&period=3000"),
            format!("secret={KEY}&algorithm=MD5"),
            format!("secret={}", "A".repeat(264)),
        ] {
            assert_eq!(no(&link(&query)), Some(NotAKey::Shape), "{query}");
        }
        assert_eq!(no("otpauth://totp/x"), Some(NotAKey::Shape));
        assert_eq!(no(&link(&format!("secret={KEY}&x={}", "a".repeat(LONGEST)))), Some(NotAKey::Shape));
    }

    #[test]
    fn a_saved_key_is_compared_by_the_codes_it_makes() {
        let page = SetupKey::read(&link(&format!("secret={KEY}"))).unwrap();
        for same in [KEY, "gezd gnbv gy3t qojq", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=30"] {
            assert!(SetupKey::saved(same).is_some_and(|k| k.same(&page)), "{same}");
        }
        for other in ["GEZDGNBVGY3TQOJA", "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=8"] {
            assert!(SetupKey::saved(other).is_some_and(|k| !k.same(&page)), "{other}");
        }
        for not_one in ["steam://GEZDGNBVGY3TQOJQ", "", "a note", "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ"]
        {
            assert!(SetupKey::saved(not_one).is_none(), "{not_one}");
        }
    }

    #[test]
    fn the_forms_are_what_a_page_writes() {
        let key = SetupKey::read(&link(&format!("secret={KEY}"))).unwrap();
        let forms = key.forms();
        for shown in [
            KEY,
            "gezdgnbvgy3tqojq",
            "GEZD GNBV GY3T QOJQ",
            "gezd\u{a0}gnbv\u{a0}gy3t\u{a0}qojq",
            "gezd-gnbv-gy3t-qojq",
        ] {
            assert!(forms.iter().any(|f| f.matches(shown)), "{shown}");
        }
        assert!(!format!("{key:?}").contains(KEY));
    }
}
