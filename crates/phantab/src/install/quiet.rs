//! Quiet debugging at install: the question, `--quiet-debugging on|off`, the markers the service reads,
//! and the edits through phantab-window: Chrome's Windows sign-in (Run key) entry, the shortcuts that
//! start it and the links it opens, or phantab's macOS `LaunchAgent` (THREAT-MODEL SR-49).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use phantab_window::{Browser, QuietRequest, QuietState, ShortcutDir};

use super::{CONFIG, QUIET_MARKER, QUIET_OFF_MARKER};

/// What install asks once, at a terminal, when the owner has not answered yet. Enter is yes. On macOS a yes
/// also installs the `LaunchAgent` that opens Chrome at each login, so the question says so.
pub(crate) const QUESTION: &str = if cfg!(target_os = "macos") { QUESTION_MAC } else { QUESTION_WINDOWS };
const QUESTION_WINDOWS: &str = "Hide Chrome's debugging bar? Then every extension that uses Chrome's debugger attaches silently, not only phantab's bridge, and Chrome keeps hidden pages, your background tabs included, at normal priority, so agents stay fast on a busy computer. [Y/n] ";
const QUESTION_MAC: &str = "Hide Chrome's debugging bar? Then every extension that uses Chrome's debugger attaches silently, not only phantab's bridge, Chrome keeps hidden pages, your background tabs included, at normal priority, so agents stay fast on a busy computer, and Chrome opens at each login (phantab's LaunchAgent starts it with the flags). [Y/n] ";
/// What to do about a shortcut phantab left with the flags.
const TAKE_IT_OFF: &str = "to take the flags off, remove --silent-debugger-extension-api and \
                           --disable-renderer-backgrounding from its Target \
                           (right-click it > Properties > Shortcut)";

/// Where the edits go. All `None` is the real places; tests name scratch ones (`--run-key`,
/// `--shortcut-dir`, `--launch-agents-dir`, which the usage text leaves out).
#[derive(Debug, Default, Clone)]
pub(crate) struct Places {
    pub run_key: Option<String>,
    pub shortcut_dirs: Option<Vec<ShortcutDir>>,
    pub launch_agents_dir: Option<PathBuf>,
}

/// The owner's answer so far: `Some(true)` on, `Some(false)` said no, `None` never asked.
pub(crate) fn answered(runtime: &Path) -> Option<bool> {
    if runtime.join(QUIET_MARKER).is_file() {
        Some(true)
    } else if runtime.join(QUIET_OFF_MARKER).is_file() {
        Some(false)
    } else {
        None
    }
}

/// Asks [`QUESTION`] until the answer is yes or no; Enter is yes, the end of input no.
pub(crate) fn ask(terminal: &mut dyn BufRead, out: &mut dyn Write) -> Result<bool> {
    loop {
        write!(out, "{QUESTION}")?;
        out.flush()?;
        let mut line = String::new();
        if terminal.read_line(&mut line)? == 0 {
            writeln!(out)?;
            return Ok(false);
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => writeln!(out, "Answer y or n.")?,
        }
    }
}

/// Turns quiet debugging on or off: the answer's marker, then the edits, then what they found.
pub(crate) fn set(runtime: &Path, on: bool, places: &Places, out: &mut dyn Write) -> Result<()> {
    let browser = browser_of(runtime)?;
    let (keep, drop) = if on { (QUIET_MARKER, QUIET_OFF_MARKER) } else { (QUIET_OFF_MARKER, QUIET_MARKER) };
    remove(runtime, drop)?;
    let marker = runtime.join(keep);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&marker)
        .with_context(|| format!("Could not write {}", marker.display()))?;
    let state = apply(on, browser, places)?;
    report(on, &state, out)
}

/// Uninstall's first off, when quiet debugging is on: what it found, and the Chrome it was for.
pub(crate) fn uninstall_off(runtime: &Path, places: &Places) -> Result<Option<(QuietState, Browser)>> {
    if answered(runtime) != Some(true) {
        return Ok(None);
    }
    let browser = browser_of(runtime)?;
    let state = apply(false, browser.clone(), places).context(
        "Quiet debugging could not be turned off, so nothing was uninstalled; run phantab uninstall again",
    )?;
    Ok(Some((state, browser)))
}

/// What an on or off found: the sign-in entry and the shortcuts phantab changed, then each shortcut it
/// could not or would not change, with what that means (on) or what to do (off).
pub(crate) fn report(on: bool, state: &QuietState, out: &mut dyn Write) -> Result<()> {
    let mode = if on { "on" } else { "off" };
    if cfg!(windows) {
        report_windows(on, state, out)?;
    } else {
        let agent = if on {
            "phantab's LaunchAgent starts Chrome with the flags at each login. Turn off Chrome's own open at login \
             (System Settings > General > Login Items), or it may start first, without them"
        } else {
            "phantab's LaunchAgent is gone"
        };
        writeln!(out, "Quiet debugging {mode}: {agent}. Browser not restarted.")?;
    }
    match (on, state.running) {
        (true, Some(true)) if state.running_priority == Some(false) => writeln!(
            out,
            "The Chrome running now hides the bar but started without the flag that keeps agent pages fast on a \
             busy computer. Its next start picks that up; to have it now, run phantab chrome restart-quiet: \
             Chrome closes, saving every window and tab, and reopens them with it."
        )?,
        (true, Some(false)) => writeln!(
            out,
            "The Chrome running now started without the flags, so the bar shows until it restarts. To restart it \
             now, run phantab chrome restart-quiet: Chrome closes, saving every window and tab, and reopens them \
             with the flags."
        )?,
        (true, Some(true)) => writeln!(out, "The Chrome running now already has the flags.")?,
        (false, Some(true)) => writeln!(out, "The Chrome running now keeps the flags until it restarts.")?,
        (_, None) | (false, Some(false)) => {}
    }
    Ok(())
}

fn report_windows(on: bool, state: &QuietState, out: &mut dyn Write) -> Result<()> {
    let count = |n: usize| if n == 1 { "1 shortcut".to_owned() } else { format!("{n} shortcuts") };
    let has_entry = state.run_value.is_some();
    if on {
        let entry = if has_entry { "Chrome's sign-in entry and " } else { "" };
        writeln!(
            out,
            "Quiet debugging on: {entry}{} start Chrome with the flags ({} changed now). Browser not restarted.",
            count(state.shortcuts),
            state.changed
        )?;
        if state.link_types > 0 {
            writeln!(out, "Links and files that open in Chrome start it with the flags too.")?;
        }
    } else {
        let entry = if has_entry { "Chrome's sign-in entry no longer carries the flags, and " } else { "" };
        writeln!(
            out,
            "Quiet debugging off: {entry}phantab took the flags off {}. Browser not restarted.",
            count(state.changed)
        )?;
    }
    if !has_entry {
        writeln!(out, "Chrome has no sign-in entry in the Run key yet, so none was changed.")?;
    }
    for path in &state.unwritable {
        if path.starts_with("HKCU") {
            let left = if on {
                "Chrome started by a link or file of that type still shows the bar"
            } else {
                "it still has the flags phantab gave it"
            };
            writeln!(out, "Could not change how links open at {path}: {left}.")?;
        } else if on {
            writeln!(
                out,
                "Could not change the shortcut {path} (read-only, or it needs administrator rights): Chrome \
                 started from it still shows the bar."
            )?;
        } else {
            writeln!(
                out,
                "Could not change the shortcut {path} (read-only, or it needs administrator rights), so it still \
                 carries the flags: {TAKE_IT_OFF}."
            )?;
        }
    }
    let left = [
        (
            &state.shared_shortcuts,
            "every account on this PC starts Chrome from it, and phantab never changes another account's Chrome",
        ),
        (&state.synced_shortcuts, "it is on a OneDrive Desktop, so a change would sync to your other PCs"),
    ];
    for (paths, why) in left {
        for path in paths {
            if on {
                writeln!(
                    out,
                    "Left the shortcut {path} alone: {why}. Chrome started from it shows the bar."
                )?;
            } else {
                writeln!(
                    out,
                    "Left the shortcut {path} alone, so it still carries the flags ({why}): {TAKE_IT_OFF}."
                )?;
            }
        }
    }
    Ok(())
}

/// The runtime's browser: `chromeExecutable` on `userDataDir` (Chrome's own default when it names none).
pub(crate) fn browser_of(runtime: &Path) -> Result<Browser> {
    let path = runtime.join(CONFIG);
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!("Quiet debugging needs an installed runtime: {} is missing", path.display())
    })?;
    let config: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .with_context(|| format!("Could not read {}", path.display()))?;
    let field = |name: &str| config.get(name).and_then(serde_json::Value::as_str).map(str::to_owned);
    let chrome_path =
        field("chromeExecutable").with_context(|| format!("{} names no chromeExecutable", path.display()))?;
    let user_data_dir = field("userDataDir").map(PathBuf::from).or_else(super::discover::user_data_dir);
    Ok(Browser {
        chrome_path,
        default_dir: user_data_dir.as_deref().is_none_or(super::discover::is_default_user_data_dir),
        user_data_dir: user_data_dir.map(|d| d.display().to_string()).unwrap_or_default(),
    })
}

/// Removes both answers: uninstall forgets the question, so a later install asks it again.
pub(crate) fn remove_markers(runtime: &Path) -> Result<()> {
    remove(runtime, QUIET_MARKER)?;
    remove(runtime, QUIET_OFF_MARKER)
}

fn remove(runtime: &Path, name: &str) -> Result<()> {
    let marker = runtime.join(name);
    match std::fs::remove_file(&marker) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("Could not remove {}", marker.display()))
        }
        _ => Ok(()),
    }
}

/// Runs the async `quiet` on a runtime of its own, on its own thread, so it works from any caller,
/// including one already inside a tokio runtime.
pub(crate) fn apply(on: bool, browser: Browser, places: &Places) -> Result<QuietState> {
    let request = QuietRequest {
        run_key: places.run_key.clone(),
        shortcut_dirs: places.shortcut_dirs.clone(),
        launch_agents_dir: places.launch_agents_dir.clone(),
        ..QuietRequest::new(on, browser)
    };
    std::thread::scope(|scope| {
        scope
            .spawn(|| -> Result<QuietState> {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                Ok(runtime.block_on(phantab_window::platform().quiet(&request))?)
            })
            .join()
            .map_err(|_| anyhow!("the quiet-debugging change stopped unexpectedly"))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(typed: &str) -> (bool, String) {
        let mut out = Vec::new();
        let yes = ask(&mut typed.as_bytes(), &mut out).unwrap();
        (yes, String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_question_defaults_to_yes_and_asks_again_on_anything_else() {
        assert!(asked("\n").0, "Enter is yes");
        assert!(asked("Y\r\n").0);
        assert!(asked(" yes \n").0);
        assert!(!asked("n\n").0);
        assert!(!asked("No\n").0);
        assert!(!asked("").0, "the end of input is no");
        let (yes, said) = asked("maybe\nn\n");
        assert!(!yes);
        assert_eq!(said.matches(QUESTION).count(), 2, "{said}");
        assert!(said.contains("Answer y or n."));
        for question in [QUESTION_WINDOWS, QUESTION_MAC] {
            assert!(question.contains("every extension that uses Chrome's debugger attaches silently"));
            assert!(question.contains("your background tabs included, at normal priority"));
            assert!(question.starts_with("Hide Chrome's debugging bar?") && question.ends_with("[Y/n] "));
        }
        assert!(QUESTION_MAC.contains("Chrome opens at each login"), "a yes also opens Chrome at login");
        assert!(!QUESTION_WINDOWS.contains("login"));
    }

    fn reported(on: bool, state: &QuietState) -> String {
        let mut out = Vec::new();
        report_windows(on, state, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_windows_report_counts_what_changed_and_says_what_was_left() {
        let state = QuietState {
            run_value: Some(true),
            shortcuts: 3,
            changed: 1,
            link_types: 2,
            unwritable: vec!["C:/ro.lnk".into(), r"HKCU\Software\Classes\ChromePDF".into()],
            shared_shortcuts: vec!["C:/Users/Public/Desktop/Chrome.lnk".into()],
            synced_shortcuts: vec!["C:/o/Desktop/Chrome.lnk".into()],
            ..QuietState::default()
        };
        let on = reported(true, &state);
        assert!(
            on.contains("Chrome's sign-in entry and 3 shortcuts start Chrome with the flags (1 changed now)"),
            "{on}"
        );
        assert!(on.contains("Links and files that open in Chrome start it with the flags too."), "{on}");
        assert!(on.contains("Public/Desktop/Chrome.lnk alone: every account on this PC"), "{on}");
        assert!(on.contains("never changes another account's Chrome"), "{on}");
        assert!(on.contains("C:/o/Desktop/Chrome.lnk alone: it is on a OneDrive Desktop"), "{on}");
        assert!(on.contains("C:/ro.lnk (read-only"), "{on}");
        assert!(on.contains(r"open at HKCU\Software\Classes\ChromePDF: Chrome started by a link"), "{on}");
        assert!(!on.contains(TAKE_IT_OFF), "{on}");
        let off = reported(false, &QuietState { run_value: None, ..state });
        assert!(off.contains("Quiet debugging off: phantab took the flags off 1 shortcut."), "{off}");
        assert!(off.contains("Chrome has no sign-in entry in the Run key yet"), "{off}");
        assert!(!off.contains("Links and files"), "{off}");
        assert_eq!(off.matches(TAKE_IT_OFF).count(), 3, "each shortcut still flagged says what to do: {off}");
    }

    /// The running Chrome is told apart by both flags: one started before the second flag came hides the
    /// bar, and only its next start keeps agent pages fast.
    #[test]
    fn the_report_says_what_the_running_chrome_lacks() {
        let said = |on: bool, running: Option<bool>, running_priority: Option<bool>| {
            let mut out = Vec::new();
            report(on, &QuietState { running, running_priority, ..QuietState::default() }, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        let (slow, bar) = ("started without the flag that keeps agent pages fast", "so the bar shows until");
        let without = said(true, Some(true), Some(false));
        assert!(without.contains(slow) && without.contains("phantab chrome restart-quiet"), "{without}");
        assert!(!without.contains("already has the flags"), "{without}");
        let with = said(true, Some(true), Some(true));
        assert!(with.contains("already has the flags") && !with.contains("restart-quiet"), "{with}");
        let neither = said(true, Some(false), Some(false));
        assert!(neither.contains(bar) && !neither.contains(slow), "{neither}");
        assert!(!said(true, None, None).contains("The Chrome running now"));
        assert!(said(false, Some(true), Some(false)).contains("keeps the flags until it restarts"));
    }

    #[test]
    fn the_answer_is_one_marker_or_the_other() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(answered(dir.path()), None);
        std::fs::write(dir.path().join(QUIET_OFF_MARKER), "").unwrap();
        assert_eq!(answered(dir.path()), Some(false));
        std::fs::write(dir.path().join(QUIET_MARKER), "").unwrap();
        assert_eq!(answered(dir.path()), Some(true));
        remove_markers(dir.path()).unwrap();
        assert_eq!(answered(dir.path()), None);
        remove_markers(dir.path()).unwrap();
    }

    #[test]
    fn the_browser_is_the_configs_chrome_on_its_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(browser_of(dir.path()).is_err(), "no runtime");
        let other = dir.path().join("Chrome Data");
        let config = serde_json::json!({ "chromeExecutable": "C:/c/chrome.exe", "userDataDir": other });
        std::fs::write(dir.path().join(CONFIG), config.to_string()).unwrap();
        let b = browser_of(dir.path()).unwrap();
        assert_eq!(
            b,
            Browser {
                chrome_path: "C:/c/chrome.exe".into(),
                user_data_dir: other.display().to_string(),
                default_dir: false
            }
        );
        std::fs::write(dir.path().join(CONFIG), "{}").unwrap();
        assert!(browser_of(dir.path()).is_err(), "no chromeExecutable");
    }
}
