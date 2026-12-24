//! The service's record of its bridge link and of calls that ran out of time: `phantab.log` in the
//! runtime folder (`%LOCALAPPDATA%\phantab` on Windows), so a drop can be traced after the fact (#62).
//! `status` keeps only the last disconnect.
//!
//! One line per event, `<ISO time> <what>`: a link up (the extension's version and worker, and whether
//! the worker is a new one), a link down with its reason, a call that failed on a timeout, a call that ran
//! past the client's limit, a page Chrome detached, and a sign-in, sign-up or authenticator save that
//! answered `failed`, with its fixed reason. It never holds a page's URL, a call's arguments or anything a
//! page showed: only what the link, a detach and the calls' timing say, those fixed words, and of a call's
//! error only the timeout it reports ([`timeout_said`]). At [`MAX_BYTES`] the file becomes
//! `phantab.log.1`, replacing the one before, so the two never pass twice that.
//!
//! `timing.log` beside it has one line for every engine call, `<ISO time> <method> <ms> ms <ok|failed>`, so what
//! a change did to phantab's speed is read off real use, not guessed. It is a file of its own so that many
//! calls never push the events out. It holds nothing else: no page, no client, no argument, no error.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::util::{iso_now, lock};

/// The log's file name in the runtime folder.
pub const FILE: &str = "phantab.log";
/// The file name of the calls' times, in the same folder.
pub const TIMING_FILE: &str = "timing.log";
/// The size at which either log is moved aside and a new one started.
pub const MAX_BYTES: u64 = 256 * 1024;

#[derive(Debug)]
pub struct EventLog {
    events: Lines,
    timing: Lines,
}

/// One of the two files.
#[derive(Debug)]
struct Lines {
    path: PathBuf,
    /// One writer at a time, so a rotation never splits a line.
    writing: Mutex<()>,
}

impl Lines {
    fn at(path: PathBuf) -> Self {
        Self { path, writing: Mutex::new(()) }
    }

    /// Appends `what` as one line. A log that cannot be written is skipped: it never fails a call.
    fn add(&self, what: &str) {
        let _one = lock(&self.writing);
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() >= MAX_BYTES) {
            let _ = std::fs::rename(&self.path, self.path.with_extension("log.1"));
        }
        let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) else {
            return;
        };
        let line = what.replace(['\r', '\n'], " ");
        let _ = writeln!(file, "{} {line}", iso_now());
    }
}

impl EventLog {
    /// The log in the runtime folder `dir`.
    #[must_use]
    pub fn in_dir(dir: &Path) -> Self {
        Self { events: Lines::at(dir.join(FILE)), timing: Lines::at(dir.join(TIMING_FILE)) }
    }

    /// Appends `what` to the event log as one line.
    pub fn note(&self, what: &str) {
        self.events.add(what);
    }

    /// Notes how long a call took, in `timing.log`, and in the event log one that ran out of time: one
    /// that took `limit` or longer (the client gave up on it at that point, so its answer reached no one),
    /// or one whose error is a timeout. A call that ended in time with any other answer is not an event.
    pub fn call_ended<T>(
        &self,
        method: &str,
        took: Duration,
        out: &Result<T, impl std::fmt::Display>,
        limit: Duration,
    ) {
        self.timing.add(&format!(
            "{method} {} ms {}",
            took.as_millis(),
            if out.is_ok() { "ok" } else { "failed" }
        ));
        let said = out.as_ref().err().and_then(|e| timeout_said(&e.to_string()));
        if took >= limit {
            let ended = match (out, &said) {
                (Ok(_), _) => "ended".to_owned(),
                (Err(_), Some(t)) => format!("failed: {t}"),
                (Err(_), None) => "failed".to_owned(),
            };
            self.note(&format!(
                "call {method} ran {} s, past the client's {} s limit, and {ended}",
                took.as_secs(),
                limit.as_secs()
            ));
        } else if let Some(t) = said {
            self.note(&format!("call {method} failed on a timeout after {} s: {t}", took.as_secs()));
        }
    }
}

/// The timeout an error's text reports, as phantab words it, and nothing else of the text, which can
/// carry what a page said: the bridge's "The phantab bridge did not answer <op> in N s.", a CDP
/// command's "<Domain.method> timed out.", a navigation's "Navigation timeout of N ms exceeded".
/// A page's script can throw any of those words, so each part that varies must have the shape phantab
/// gives it (an op name, a `Domain.method`, a number), or nothing is kept: a page's own sentence that
/// merely looks like one carries no other text of it into the file.
fn timeout_said(error: &str) -> Option<String> {
    let number =
        |s: &str| !s.is_empty() && s.len() <= 12 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let op =
        |s: &str| !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if let Some(at) = error.find("The phantab bridge did not answer ") {
        let rest = &error[at + "The phantab bridge did not answer ".len()..];
        let (name, rest) = rest.split_once(" in ")?;
        let (secs, _) = rest.split_once(" s.")?;
        return (op(name) && number(secs))
            .then(|| format!("The phantab bridge did not answer {name} in {secs} s."));
    }
    if let Some(at) = error.find("Navigation timeout of ") {
        let (ms, _) = error[at + "Navigation timeout of ".len()..].split_once(" ms exceeded")?;
        return number(ms).then(|| format!("Navigation timeout of {ms} ms exceeded"));
    }
    let end = error.find(" timed out.")?;
    // Split on what is not part of a method name: phantab's own re-attach error wraps the CDP one in
    // parentheses ("re-attaching failed (Page.enable timed out. …").
    let method = error[..end].rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '.')).next()?;
    let (domain, name) = method.split_once('.')?;
    let cdp = domain.starts_with(|c: char| c.is_ascii_uppercase())
        && op(domain)
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && op(name);
    cdp.then(|| format!("{method} timed out."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(dir: &Path) -> Vec<String> {
        lines_of(dir, FILE)
    }

    fn lines_of(dir: &Path, file: &str) -> Vec<String> {
        std::fs::read_to_string(dir.join(file))
            .unwrap_or_default()
            .lines()
            .map(|l| l.split_once(' ').unwrap().1.to_owned())
            .collect()
    }

    #[test]
    fn a_call_is_noted_only_when_it_ran_out_of_time() {
        let dir = tempfile::tempdir().unwrap();
        let log = EventLog::in_dir(dir.path());
        let limit = Duration::from_secs(90);
        let ok: Result<(), String> = Ok(());
        let refused: Result<(), String> = Err("A page is needed.".to_owned());
        let bridge: Result<(), String> =
            Err("The phantab bridge did not answer createWindow in 15 s.".to_owned());
        log.call_ended("open", Duration::from_secs(3), &ok, limit);
        log.call_ended("open", Duration::from_secs(3), &refused, limit);
        log.call_ended("open", Duration::from_secs(15), &bridge, limit);
        log.call_ended("open", Duration::from_secs(95), &ok, limit);
        log.call_ended("snapshot", Duration::from_mins(288), &refused, limit);
        let cdp: Result<(), String> =
            Err("Page.enable timed out. Chrome ran the window's renderer at idle.".to_owned());
        let page_said: Result<(), String> = Err("Error: the shop said: your order timed out.".to_owned());
        let nav: Result<(), String> =
            Err("Navigation timeout of 30000 ms exceeded The page is kept as pageId p1".to_owned());
        log.call_ended("open", Duration::from_secs(25), &cdp, limit);
        log.call_ended("evaluate", Duration::from_secs(2), &page_said, limit);
        log.call_ended("open", Duration::from_secs(30), &nav, limit);
        let reattach: Result<(), String> =
            Err("The page detached. The page is still detached: re-attaching failed \
             (Page.enable timed out. Chrome had not answered the tab after 25 s.). Retry, or close the page."
                .to_owned());
        log.call_ended("snapshot", Duration::from_secs(75), &reattach, limit);
        // A page's script that throws phantab's words with its own inside them leaves no line.
        for thrown in [
            "Error: api.shop.example timed out.",
            "The phantab bridge did not answer your order 4471 in 5 s.",
            "Navigation timeout of the checkout ms exceeded",
        ] {
            log.call_ended("evaluate", Duration::from_secs(5), &Err::<(), _>(thrown.to_owned()), limit);
        }
        assert_eq!(
            lines(dir.path()),
            [
                "call open failed on a timeout after 15 s: The phantab bridge did not answer createWindow in 15 s.",
                "call open ran 95 s, past the client's 90 s limit, and ended",
                "call snapshot ran 17280 s, past the client's 90 s limit, and failed",
                "call open failed on a timeout after 25 s: Page.enable timed out.",
                "call open failed on a timeout after 30 s: Navigation timeout of 30000 ms exceeded",
                "call snapshot failed on a timeout after 75 s: Page.enable timed out.",
            ]
        );
    }

    /// Every call's time is kept, and of the call nothing but its method and whether it failed.
    #[test]
    fn every_call_s_time_is_noted_and_nothing_a_page_said() {
        let dir = tempfile::tempdir().unwrap();
        let log = EventLog::in_dir(dir.path());
        let limit = Duration::from_secs(90);
        log.call_ended("snapshot", Duration::from_millis(412), &Ok::<_, String>(()), limit);
        let said = Err::<(), _>("#pay: covered by <div> at https://shop.example/order/4471".to_owned());
        log.call_ended("act", Duration::from_millis(10_150), &said, limit);
        assert_eq!(lines_of(dir.path(), TIMING_FILE), ["snapshot 412 ms ok", "act 10150 ms failed"]);
        assert!(!dir.path().join(FILE).exists());
    }

    #[test]
    fn a_full_log_is_moved_aside_and_a_line_never_breaks() {
        let dir = tempfile::tempdir().unwrap();
        let log = EventLog::in_dir(dir.path());
        std::fs::write(dir.path().join(FILE), vec![b'x'; usize::try_from(MAX_BYTES).unwrap()]).unwrap();
        log.note("link down: a\nb");
        assert_eq!(lines(dir.path()), ["link down: a b"]);
        let old = std::fs::metadata(dir.path().join("phantab.log.1")).unwrap();
        assert_eq!(old.len(), MAX_BYTES);
    }
}
