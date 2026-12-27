//! Windows quiet debugging. Chrome reads [`crate::START_FLAGS`] only from the command line that starts its
//! browser process, so the flags go where Windows starts Chrome from: its sign-in (Run) entry,
//! the shortcuts that start it (Start menu, taskbar, Desktop), installed web apps' included, and this
//! user's open commands for the links and files Chrome opens. Only those are added or removed, and
//! only on entries and shortcuts whose target is the configured Chrome. All users' shortcuts and those on a
//! `OneDrive` Desktop are only reported: another account's Chrome starts from the first, and a change to the
//! second syncs to the owner's other PCs. The running browser is found by
//! its image path and user-data dir; `quit_browser` asks that one process to close the way a system restart
//! does, so Chrome saves the whole session first.
//!
//! The Restart Manager (`rstrtmgr.dll`) and COM (`ole32.dll`) are loaded at first use from System32 by full
//! search flag rather than imported, so the binary's import table, loaded before `main` and before
//! `restrict_dll_search` (THREAT-MODEL SR-58), stays as it was. The registry goes through windows-registry,
//! the windows-rs safe wrapper.
#![allow(unsafe_code)]

use std::collections::HashSet;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_FAIL_NOACTION_REBOOT, ERROR_FILE_NOT_FOUND, FILETIME, HMODULE, STILL_ACTIVE, WAIT_OBJECT_0,
};
use windows::Win32::System::Com::{IPersistFile, STGM_READ};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessHandleCount, GetProcessTimes, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{GUID, HRESULT, Interface, PCSTR, PCWSTR, s, w};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Type, Value};

use crate::matching::{
    PRIORITY_FLAG, QUIET_FLAG, expand_env, hkcu_subkey, is_browser_process, on_user_data_dir,
    rewrite_run_value, rewrite_shortcut_args, running_state, windows_args,
};
use crate::win32::{Owned, chrome_pids, command_line, image_path};
use crate::{
    Browser, DEFAULT_RUN_KEY, QUIT_WAIT, QuietRequest, QuietState, Quit, Result, ShortcutDir, ShortcutKind,
    WindowError,
};

/// How deep the Start menu and Quick Launch trees are walked, and how many shortcuts at most are read in all:
/// far more than a real Start menu holds, so a folder loop or a huge tree cannot keep a connect busy.
const MAX_DEPTH: usize = 6;
const MAX_SHORTCUTS: usize = 5000;
/// The longest target path and argument string read from a shortcut, in UTF-16 units. One that fills it may
/// have been cut short, so it is left alone.
const LONGEST: usize = 32_768;
/// The types Chrome registers for what it opens: web links and pages, and PDFs. A Chrome installed for one
/// user adds a suffix (`ChromeHTML.ABC…`).
const LINK_TYPES: [&str; 2] = ["ChromeHTML", "ChromePDF"];
const CLASSES: &str = r"Software\Classes";
/// The value beside an open command that phantab copied from the machine's: the command it wrote. While the
/// two are the same the command is phantab's to refresh or delete; once they differ, another program's.
const COPY_MARK: &str = "phantabCopy";

pub(crate) fn quiet(request: &QuietRequest) -> Result<QuietState> {
    let browser = &request.browser;
    if browser.chrome_path.is_empty() {
        return Err(WindowError::InvalidArgument("Quiet debugging needs the configured Chrome path".into()));
    }
    let run_key = request.run_key.as_deref().unwrap_or(DEFAULT_RUN_KEY);
    let run_value = run_entries(request.mode_on, &browser.chrome_path, run_key)?;
    let dirs = shortcut_dirs(request);
    let mut found =
        if dirs.is_empty() { Shortcuts::default() } else { shortcuts(&dirs, request.mode_on, browser)? };
    let link_types = link_types(request, &mut found.unwritable)?;
    let running = browsers(browser)?;
    let has = |flag| running_state(running.iter().map(|(_, _, line)| line.as_str()), flag);
    Ok(QuietState {
        run_value,
        running: has(QUIET_FLAG),
        running_priority: has(PRIORITY_FLAG),
        shortcuts: found.in_mode,
        changed: found.changed,
        unwritable: found.unwritable,
        shared_shortcuts: found.shared,
        synced_shortcuts: found.synced,
        link_types,
        launch_agent: None,
    })
}

// ---- Run entry --------------------------------------------------------------------------------------------

/// Rewrites each Run entry that starts `chrome_path`; `None` when there is none.
fn run_entries(mode_on: bool, chrome_path: &str, run_key: &str) -> Result<Option<bool>> {
    let subkey = hkcu_subkey(run_key)?;
    let registry = |context: &'static str| {
        move |e: windows::core::Error| WindowError::Os { context, message: e.message() }
    };
    let mut run_value = None;
    match CURRENT_USER.options().read().write().open(subkey) {
        Ok(key) => {
            // Collected first so the writes below do not shift the enumeration.
            let values: Vec<_> = key.values().map_err(registry("read the Run key"))?.collect();
            for (name, value) in values {
                let ty = value.ty();
                if !matches!(ty, Type::String | Type::ExpandString) {
                    continue;
                }
                let Ok(text) = String::try_from(value) else { continue };
                let Some(new) = rewrite_run_value(&text, chrome_path, mode_on) else { continue };
                if new != text {
                    // Kept as the type it was: an expandable entry stays expandable.
                    let written = if ty == Type::ExpandString {
                        key.set_expand_string(&name, &new)
                    } else {
                        key.set_string(&name, &new)
                    };
                    written.map_err(registry("write the Run key"))?;
                }
                run_value = Some(mode_on);
            }
        }
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {}
        Err(e) => return Err(registry("open the Run key")(e)),
    }
    Ok(run_value)
}

// ---- links and files Chrome opens --------------------------------------------------------------------------

/// [`rewrite_link_types`] on the real registry.
fn link_types(request: &QuietRequest, unwritable: &mut Vec<String>) -> Result<usize> {
    if !real_link_types(request, cfg!(feature = "test-seams")) {
        return Ok(0);
    }
    let user = CURRENT_USER.create(CLASSES).map_err(link_error("open this user's link types"))?;
    let machine = LOCAL_MACHINE.open(CLASSES).ok();
    rewrite_link_types(request.mode_on, &request.browser, &user, machine.as_ref(), unwritable)
}

/// Never in a test build, nor for a request on a scratch Run key: those must not touch how this user's
/// links open.
fn real_link_types(request: &QuietRequest, test_build: bool) -> bool {
    !test_build && request.run_key.is_none()
}

fn link_error(context: &'static str) -> impl Fn(windows::core::Error) -> WindowError {
    move |e| WindowError::Os { context, message: e.message() }
}

/// Puts this user's open command of each of Chrome's [`LINK_TYPES`] in the asked mode, and says how many
/// carry the flags now. A link or a page opened from another program while Chrome is closed starts Chrome by
/// that command, so without the flags it brings the bar back until Chrome's next start. One that cannot be
/// written is named in `unwritable`, like a shortcut.
fn rewrite_link_types(
    on: bool,
    browser: &Browser,
    user: &Key,
    machine: Option<&Key>,
    unwritable: &mut Vec<String>,
) -> Result<usize> {
    let is_link_type = |name: &String| {
        LINK_TYPES.iter().any(|ty| name.get(..ty.len()).is_some_and(|head| head.eq_ignore_ascii_case(ty)))
    };
    // Collected first so the writes below do not shift the enumeration.
    let mut names: Vec<String> =
        user.keys().map_err(link_error("read this user's link types"))?.filter(is_link_type).collect();
    for ty in LINK_TYPES {
        if !names.iter().any(|name| name.eq_ignore_ascii_case(ty)) {
            names.push(ty.to_owned());
        }
    }
    let mut flagged = 0;
    for name in names {
        match rewrite_link_type(on, browser, user, machine, &name) {
            Ok(has_flags) => flagged += usize::from(has_flags),
            Err(_) => unwritable.push(format!(r"HKCU\{CLASSES}\{name}")),
        }
    }
    Ok(flagged)
}

/// One link type; whether it carries the flags now.
///
/// Chrome installed for all users has the command only under `machine`, which is every account's: it is read,
/// never written. This user gets a copy with the flags under `user`, which Windows prefers. Being preferred,
/// a copy that outlived a change to `machine`'s would break links, so each pass makes it anew from there, and
/// deletes it when there is no longer one to copy or the flags are off. A command that is not phantab's copy
/// (a Chrome installed for this user) only gains or loses the flags.
fn rewrite_link_type(
    on: bool,
    browser: &Browser,
    user: &Key,
    machine: Option<&Key>,
    name: &str,
) -> windows::core::Result<bool> {
    let path = format!(r"{name}\shell\open\command");
    // As for shortcuts: another user-data dir is another browser.
    let with_flags = |(ty, text): &(Type, String)| {
        on_user_data_dir(text, &browser.user_data_dir, browser.default_dir, true)
            .then(|| rewrite_run_value(text, &browser.chrome_path, true))
            .flatten()
            .map(|text| (*ty, text))
    };
    // Both through one handle, the command first. A pass of another process makes a copy anew as a new key,
    // mark first: this handle then fails instead of pairing one copy's command with the next one's mark, which
    // would look like another program's command.
    let (own, mark) = match found(user.open(&path))? {
        Some(key) => (command_of(&key)?, found(key.get_string(COPY_MARK))?),
        None => (None, None),
    };
    match own {
        Some(own) if mark.as_ref() != Some(&own.1) => {
            if mark.is_some() {
                user.options().read().write().open(&path)?.remove_value(COPY_MARK)?;
            }
            let new = if on {
                with_flags(&own)
            } else {
                rewrite_run_value(&own.1, &browser.chrome_path, false).map(|text| (own.0, text))
            };
            let Some(new) = new else { return Ok(false) };
            if new != own {
                set_command(&user.create(&path)?, &new)?;
            }
            Ok(on)
        }
        own => {
            let shared = machine.and_then(|key| open_command(key, &path));
            let new = if on { shared.as_ref().and_then(with_flags) } else { None };
            if new.is_some() && new == own {
                return Ok(true);
            }
            if own.is_some() || mark.is_some() {
                remove_copy(user, name, &path)?;
            }
            let Some(new) = new else { return Ok(false) };
            let key = user.create(&path)?;
            // The mark first: a pass cut short here leaves a mark with no command, which is still phantab's.
            key.set_string(COPY_MARK, &new.1)?;
            set_command(&key, &new)?;
            Ok(true)
        }
    }
}

/// Writes a key's default value as the type it was, as in [`run_entries`].
fn set_command(key: &Key, (ty, text): &(Type, String)) -> windows::core::Result<()> {
    if *ty == Type::ExpandString { key.set_expand_string("", text) } else { key.set_string("", text) }
}

/// The default value of `path` under `classes`, when it is text that can be read.
fn open_command(classes: &Key, path: &str) -> Option<(Type, String)> {
    command_of(&classes.open(path).ok()?).ok()?
}

/// A key's default value, when it has one that is text.
fn command_of(key: &Key) -> windows::core::Result<Option<(Type, String)>> {
    let Some(value): Option<Value> = found(key.get_value(""))? else { return Ok(None) };
    let ty = value.ty();
    let text =
        matches!(ty, Type::String | Type::ExpandString).then(|| String::try_from(value).ok()).flatten();
    Ok(text.map(|text| (ty, text)))
}

/// `None` for a key or value that is not there; any other failure stays one.
fn found<T>(read: windows::core::Result<T>) -> windows::core::Result<Option<T>> {
    match read {
        Ok(read) => Ok(Some(read)),
        Err(e) if e.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(None),
        Err(e) => Err(e),
    }
}

/// Deletes phantab's command and mark at `path`, then each key from there up to the type itself that holds
/// nothing else.
fn remove_copy(user: &Key, name: &str, path: &str) -> windows::core::Result<()> {
    let key = user.options().read().write().open(path)?;
    let ours = |value: &str| value.is_empty() || value == COPY_MARK;
    if key.keys()?.next().is_some() || key.values()?.any(|(value, _)| !ours(&value)) {
        for value in ["", COPY_MARK] {
            if key.get_value(value).is_ok() {
                key.remove_value(value)?;
            }
        }
        return Ok(());
    }
    drop(key);
    // With its values, so no moment leaves the key without them.
    user.remove_tree(path)?;
    let mut path = path;
    while let Some((parent, _)) = path.rsplit_once('\\').filter(|(parent, _)| parent.len() >= name.len()) {
        let key = user.open(parent)?;
        if key.keys()?.next().is_some() || key.values()?.next().is_some() {
            break;
        }
        drop(key);
        user.remove_tree(parent)?;
        path = parent;
    }
    Ok(())
}

// ---- the running browser ----------------------------------------------------------------------------------

/// The browser processes (no `--type=`) whose image is the configured Chrome and that run on its user-data
/// dir, each with a handle that can wait for its exit, and its command line. Processes this user cannot
/// open are skipped: they are not this user's browser.
fn browsers(browser: &Browser) -> Result<Vec<(u32, Owned, String)>> {
    let want = normalize(&browser.chrome_path);
    Ok(chrome_pids()?
        .into_iter()
        .filter_map(|pid| {
            // SAFETY: plain by-value call; the returned handle is owned by `Owned`. Limited information is
            // enough for the image path and the command line, and synchronize for the wait on its exit.
            let process =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, pid) }
                    .ok()
                    .map(Owned)?;
            if normalize(&image_path(&process)?) != want {
                return None;
            }
            let line = command_line(&process)?;
            let ours = is_browser_process(&line)
                && on_user_data_dir(&line, &browser.user_data_dir, browser.default_dir, true);
            ours.then_some((pid, process, line))
        })
        .collect())
}

/// The pids of [`browsers`], less any that has exited and Windows has not signalled yet.
pub(crate) fn browser_pids(browser: &Browser) -> Result<Vec<u32>> {
    Ok(browsers(browser)?.into_iter().filter(|(_, p, _)| !has_ended(p)).map(|(pid, _, _)| pid).collect())
}

/// A Windows path for comparing: case and the separator's direction do not matter.
fn normalize(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

/// Asks the one browser on the configured user-data dir to close as at a system restart, and waits for it
/// to exit: the ask and the wait share one [`QUIT_WAIT`] deadline.
pub(crate) fn quit_browser(browser: &Browser) -> Result<Option<Quit>> {
    if browser.chrome_path.is_empty() {
        return Err(WindowError::InvalidArgument("Quitting Chrome needs the configured Chrome path".into()));
    }
    let deadline = Instant::now() + QUIT_WAIT;
    let mut found = browsers(browser)?;
    let (pid, process, line) = match found.len() {
        0 => return Ok(None),
        1 => found.remove(0),
        n => {
            return Err(WindowError::Os {
                context: "quit the browser",
                message: format!("{n} browser processes run on that user-data dir"),
            });
        }
    };
    let rm = restart_manager()?;
    let created = created(&process)?;
    // RmShutdown returns only once the process is gone or the Restart Manager gives up, which can take longer
    // than the wait. So it runs on a thread of its own, and this waits on the process, to the one deadline;
    // a shutdown that surely asked nothing ends the wait at once.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("phantab-quit".into())
        .spawn(move || {
            let _ = tx.send(rm.shut_down(pid, created));
        })
        .map_err(|e| WindowError::Os { context: "start the quit thread", message: e.to_string() })?;
    let mut quit =
        Quit { pid, args: windows_args(&line).into_iter().skip(1).collect(), still_running: false };
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let slice = u32::try_from(left.min(Duration::from_millis(250)).as_millis()).unwrap_or(250);
        // SAFETY: `process` is a handle this module opened with synchronize access and still owns.
        if unsafe { WaitForSingleObject(process.0, slice) } == WAIT_OBJECT_0 || has_ended(&process) {
            return Ok(Some(quit));
        }
        if let Ok(Err(e)) = rx.try_recv() {
            return Err(e);
        }
        if left.is_zero() {
            break;
        }
    }
    quit.still_running = true;
    Ok(Some(quit))
}

/// The process has ended even if Windows does not signal it yet: it has an exit code and holds no handle, so
/// no file, lock or window of its own. Windows can take more than a minute after that to free the memory of
/// a Chrome that ran for days, and signals the process only then.
fn has_ended(process: &Owned) -> bool {
    let mut code = 0u32;
    // SAFETY: a process handle held open for the call, with query access, and a writable u32.
    let read = unsafe { GetExitCodeProcess(process.0, &raw mut code) }.is_ok();
    if !read || i32::try_from(code) == Ok(STILL_ACTIVE.0) {
        return false;
    }
    let mut handles = 0u32;
    // SAFETY: as above.
    let counted = unsafe { GetProcessHandleCount(process.0, &raw mut handles) }.is_ok();
    counted && handles == 0
}

/// Whether Chrome may have been asked to close although `RmShutdown` answered `code`. That answer is the
/// latest error it met, not what it did: 351 (could not be shut down) also comes for a Chrome that is only
/// slow and closes a moment later. Just one code says that nothing was shut down.
fn may_have_asked(code: u32) -> bool {
    code != ERROR_FAIL_NOACTION_REBOOT.0
}

/// When the process was created: with the pid, the Restart Manager's name for exactly this process, so a
/// pid reused since it was read is never the one shut down.
fn created(process: &Owned) -> Result<FILETIME> {
    let (mut created, mut exited, mut kernel, mut user) =
        (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: four valid, writable FILETIMEs and a process handle held open for the call.
    unsafe { GetProcessTimes(process.0, &raw mut created, &raw mut exited, &raw mut kernel, &raw mut user) }
        .map_err(|e| WindowError::Os { context: "read when Chrome started", message: e.message() })?;
    Ok(created)
}

// ---- System32 DLLs loaded at first use ---------------------------------------------------------------------

/// Loads a System32 DLL and keeps it loaded for the life of the process: the functions found in it are kept
/// in statics, so it is never freed.
pub(crate) fn system_dll(name: PCWSTR) -> Option<HMODULE> {
    // SAFETY: a NUL-terminated literal name, no file handle, and a flag that limits the search to System32.
    unsafe { LoadLibraryExW(name, None, LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()
}

/// The export `name` of `dll` as the function pointer type `T`.
///
/// # Safety
/// `T` must be an `unsafe extern "system" fn` type with the export's prototype, and `dll` must stay loaded
/// while the pointer is used (`system_dll` never frees one).
pub(crate) unsafe fn export<T: Copy>(dll: HMODULE, name: PCSTR) -> Option<T> {
    const { assert!(size_of::<T>() == size_of::<unsafe extern "system" fn() -> isize>()) };
    // SAFETY: `dll` is a loaded module's handle and `name` a NUL-terminated literal.
    let found = unsafe { GetProcAddress(dll, name) }?;
    // SAFETY: the caller promises `T` is this export's function pointer type; both are one pointer wide
    // (checked above).
    Some(unsafe { std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, T>(&found) })
}

/// `RM_UNIQUE_PROCESS` (restartmanager.h).
#[repr(C)]
struct RmUniqueProcess {
    pid: u32,
    created: FILETIME,
}

type RmStartSession = unsafe extern "system" fn(session: *mut u32, flags: u32, key: *mut u16) -> u32;
type RmRegisterResources = unsafe extern "system" fn(
    session: u32,
    files: u32,
    file_names: *const PCWSTR,
    processes: u32,
    process_list: *const RmUniqueProcess,
    services: u32,
    service_names: *const PCWSTR,
) -> u32;
type RmShutdown = unsafe extern "system" fn(session: u32, flags: u32, progress: *const c_void) -> u32;
type RmEndSession = unsafe extern "system" fn(session: u32) -> u32;

/// `CCH_RM_SESSION_KEY + 1`: the session key the Restart Manager writes, with its NUL.
const RM_SESSION_KEY_LEN: usize = 33;

struct RestartManager {
    start: RmStartSession,
    register: RmRegisterResources,
    shutdown: RmShutdown,
    end: RmEndSession,
}

fn restart_manager() -> Result<&'static RestartManager> {
    static RM: OnceLock<Option<RestartManager>> = OnceLock::new();
    RM.get_or_init(|| {
        let dll = system_dll(w!("rstrtmgr.dll"))?;
        // SAFETY: each type is that export's prototype in restartmanager.h, in the system ABI, and
        // `system_dll` keeps the DLL loaded.
        unsafe {
            Some(RestartManager {
                start: export(dll, s!("RmStartSession"))?,
                register: export(dll, s!("RmRegisterResources"))?,
                shutdown: export(dll, s!("RmShutdown"))?,
                end: export(dll, s!("RmEndSession"))?,
            })
        }
    })
    .as_ref()
    .ok_or_else(|| WindowError::Os {
        context: "load the Restart Manager",
        message: "rstrtmgr.dll or one of its calls is missing".into(),
    })
}

impl RestartManager {
    /// Shuts `pid` (created at `created`) down as Windows does for a restart: it is told the session ends
    /// and closes itself, with no force, so Chrome saves its session as it goes. An error means it was
    /// not asked; `Ok` says no more than that it may have been ([`may_have_asked`]).
    fn shut_down(&self, pid: u32, created: FILETIME) -> Result<()> {
        let fail = |step: &str, code: u32| WindowError::Os {
            context: "quit the browser",
            message: format!("the Restart Manager's {step} failed with error {code}"),
        };
        let mut session = 0u32;
        let mut key = [0u16; RM_SESSION_KEY_LEN];
        // SAFETY: a writable session id and a key buffer of the size the call writes.
        let started = unsafe { (self.start)(&raw mut session, 0, key.as_mut_ptr()) };
        if started != 0 {
            return Err(fail("RmStartSession", started));
        }
        let process = RmUniqueProcess { pid, created };
        // SAFETY: one valid RM_UNIQUE_PROCESS and no files or services, in the session just started.
        let mut result = match unsafe {
            (self.register)(session, 0, std::ptr::null(), 1, &raw const process, 0, std::ptr::null())
        } {
            0 => Ok(()),
            code => Err(fail("RmRegisterResources", code)),
        };
        if result.is_ok() {
            // SAFETY: the session started above; flags 0 ask without forcing; no progress callback.
            let code = unsafe { (self.shutdown)(session, 0, std::ptr::null()) };
            if code != 0 && !may_have_asked(code) {
                result = Err(fail("RmShutdown", code));
            }
        }
        // SAFETY: ends the session started above, once.
        let _ = unsafe { (self.end)(session) };
        result
    }
}

// ---- shortcuts ---------------------------------------------------------------------------------------------

/// The folders to rewrite: the request's own, else the real ones in a real build. A test build never names
/// the real ones.
fn shortcut_dirs(request: &QuietRequest) -> Vec<ShortcutDir> {
    if let Some(dirs) = &request.shortcut_dirs {
        return dirs.clone();
    }
    if cfg!(feature = "test-seams") {
        return Vec::new();
    }
    real_shortcut_dirs(|name| std::env::var(name).ok(), registry_desktop())
}

/// Where Windows starts Chrome from by a shortcut: both Start menus, Quick Launch (its `User Pinned` folder
/// holds the taskbar's and Start's pinned items), and each Desktop. `var` reads the environment;
/// `registry_desktop` is the Desktop the shell uses (moved to `OneDrive`, say). All users' folders are
/// [`ShortcutKind::Shared`], and any folder under a `OneDrive` root is [`ShortcutKind::Synced`].
fn real_shortcut_dirs(
    var: impl Fn(&str) -> Option<String>,
    registry_desktop: Option<PathBuf>,
) -> Vec<ShortcutDir> {
    const ONE_DRIVES: [&str; 3] = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"];
    let base = |name: &str| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let roots: Vec<String> = ONE_DRIVES
        .iter()
        .filter_map(|name| base(name))
        .map(|root| normalize(&root.to_string_lossy()).trim_end_matches('\\').to_owned())
        .collect();
    let synced = |path: &Path| {
        let path = normalize(&path.to_string_lossy());
        roots.iter().any(|root| path == *root || path.starts_with(&format!("{root}\\")))
    };
    let mut dirs = Vec::new();
    let mut tree = |root: Option<PathBuf>, rel: &str, recurse: bool, kind: ShortcutKind| {
        if let Some(root) = root {
            let path = root.join(rel);
            let kind = if kind == ShortcutKind::Own && synced(&path) { ShortcutKind::Synced } else { kind };
            dirs.push(ShortcutDir { path, recurse, kind });
        }
    };
    tree(base("APPDATA"), r"Microsoft\Windows\Start Menu", true, ShortcutKind::Own);
    tree(base("ProgramData"), r"Microsoft\Windows\Start Menu", true, ShortcutKind::Shared);
    tree(base("APPDATA"), r"Microsoft\Internet Explorer\Quick Launch", true, ShortcutKind::Own);
    tree(base("USERPROFILE"), "Desktop", false, ShortcutKind::Own);
    tree(registry_desktop, "", false, ShortcutKind::Own);
    for one_drive in ONE_DRIVES {
        tree(base(one_drive), "Desktop", false, ShortcutKind::Synced);
    }
    tree(base("PUBLIC"), "Desktop", false, ShortcutKind::Shared);
    dirs
}

/// The shell's Desktop folder from `User Shell Folders` (a `REG_EXPAND_SZ`, expanded here).
fn registry_desktop() -> Option<PathBuf> {
    let key =
        CURRENT_USER.open(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders").ok()?;
    let text = String::try_from(key.get_value("Desktop").ok()?).ok()?;
    let path = expand_env(&text, |name| std::env::var(name).ok());
    (!path.contains('%')).then(|| PathBuf::from(path))
}

/// Every `.lnk` file in `dirs` (into subfolders for a `recurse` one), once each (with the kind of the first
/// folder it was found in), never through a link or a junction, at most [`MAX_SHORTCUTS`].
fn shortcut_files(dirs: &[ShortcutDir]) -> Vec<(PathBuf, ShortcutKind)> {
    fn walk(
        dir: &Path,
        depth: usize,
        kind: ShortcutKind,
        seen: &mut HashSet<String>,
        out: &mut Vec<(PathBuf, ShortcutKind)>,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            if out.len() >= MAX_SHORTCUTS {
                return;
            }
            // Not followed: a directory entry's type is the link's own, and a junction reads as one.
            let Ok(ty) = entry.file_type() else { continue };
            let path = entry.path();
            if ty.is_symlink() {
                continue;
            }
            if ty.is_dir() {
                if depth > 0 {
                    walk(&path, depth - 1, kind, seen, out);
                }
            } else if ty.is_file()
                && path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                && seen.insert(normalize(&path.to_string_lossy()))
            {
                out.push((path, kind));
            }
        }
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in dirs {
        walk(&dir.path, if dir.recurse { MAX_DEPTH } else { 0 }, dir.kind, &mut seen, &mut out);
    }
    out
}

/// What happened to one shortcut.
#[derive(Debug, PartialEq, Eq)]
enum Edit {
    /// It does not start the configured Chrome (or could not be read): left alone.
    Other,
    /// It starts the browser and was in the asked mode already.
    Done,
    /// It starts the browser and was rewritten into the asked mode.
    Changed,
    /// It starts the browser but saving it failed (no write access, say): left as it was.
    Unwritable,
    /// It starts the browser and is not in the asked mode, but it was not to be written: left as it was.
    Left,
}

/// What [`shortcuts`] found.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shortcuts {
    /// This user's own shortcuts that start the browser, now in the asked mode.
    in_mode: usize,
    /// How many of those were rewritten.
    changed: usize,
    unwritable: Vec<String>,
    /// All users' and `OneDrive` ones not in the asked mode, by path: reported, never written.
    shared: Vec<String>,
    synced: Vec<String>,
}

/// Rewrites every one of this user's own shortcuts in `dirs` that starts the browser, and reports the shared
/// and synced ones that are not in the asked mode, on a thread of its own with its own COM apartment.
fn shortcuts(dirs: &[ShortcutDir], on: bool, browser: &Browser) -> Result<Shortcuts> {
    let files = shortcut_files(dirs);
    if files.is_empty() {
        return Ok(Shortcuts::default());
    }
    let browser = browser.clone();
    let thread = std::thread::Builder::new()
        .name("phantab-shortcuts".into())
        .spawn(move || {
            in_apartment(|com| {
                let mut found = Shortcuts::default();
                for (file, kind) in &files {
                    let own = *kind == ShortcutKind::Own;
                    let name = || file.display().to_string();
                    match edit_shortcut(com, file, on, &browser, own)? {
                        Edit::Other => {}
                        Edit::Done => found.in_mode += usize::from(own),
                        Edit::Changed => {
                            found.in_mode += 1;
                            found.changed += 1;
                        }
                        Edit::Unwritable => found.unwritable.push(name()),
                        Edit::Left if *kind == ShortcutKind::Shared => found.shared.push(name()),
                        Edit::Left => found.synced.push(name()),
                    }
                }
                Ok(found)
            })
        })
        .map_err(|e| WindowError::Os { context: "start the shortcut thread", message: e.to_string() })?;
    thread.join().map_err(|_| WindowError::Os {
        context: "rewrite the shortcuts",
        message: "the shortcut thread panicked".into(),
    })?
}

type CoInitializeEx = unsafe extern "system" fn(reserved: *const c_void, flags: u32) -> HRESULT;
type CoUninitialize = unsafe extern "system" fn();
type CoCreateInstance = unsafe extern "system" fn(
    class: *const GUID,
    outer: *mut c_void,
    context: u32,
    interface: *const GUID,
    object: *mut *mut c_void,
) -> HRESULT;

/// objbase.h and combaseapi.h.
const COINIT_APARTMENTTHREADED: u32 = 0x2;
const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
const CLSCTX_INPROC_SERVER: u32 = 0x1;

struct Com {
    init: CoInitializeEx,
    uninit: CoUninitialize,
    create: CoCreateInstance,
}

fn com() -> Result<&'static Com> {
    static COM: OnceLock<Option<Com>> = OnceLock::new();
    COM.get_or_init(|| {
        let dll = system_dll(w!("ole32.dll"))?;
        // SAFETY: each type is that export's prototype in combaseapi.h, in the system ABI, and `system_dll`
        // keeps the DLL loaded.
        unsafe {
            Some(Com {
                init: export(dll, s!("CoInitializeEx"))?,
                uninit: export(dll, s!("CoUninitialize"))?,
                create: export(dll, s!("CoCreateInstance"))?,
            })
        }
    })
    .as_ref()
    .ok_or_else(|| WindowError::Os {
        context: "load COM",
        message: "ole32.dll or one of its calls is missing".into(),
    })
}

/// Held for each apartment's whole life, so this module's apartments never overlap. The process's last
/// apartment ending takes COM down for the whole process, and an apartment another thread starts meanwhile is
/// refused `WinRT` classes (`CO_E_SERVER_STOPPING`): the shell's sync-root lookup inside `SetPath` then throws
/// past a frame that cannot unwind, and Windows ends the process with 0xc0000409.
static APARTMENT: Mutex<()> = Mutex::new(());

/// Runs `work` in a single-threaded COM apartment on this thread, which must be one of this module's own:
/// the apartment ends when `work` returns, after every interface it made was dropped. One apartment at a time
/// in the process (see `APARTMENT`); `work` must not start another.
fn in_apartment<T>(work: impl FnOnce(&Com) -> Result<T>) -> Result<T> {
    let com = com()?;
    let _turn = APARTMENT.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: a null reserved pointer and valid flags; a success is paired with the CoUninitialize below on
    // this same thread.
    let hr = unsafe { (com.init)(std::ptr::null(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    if hr.is_err() {
        return Err(WindowError::Os {
            context: "start COM",
            message: windows::core::Error::from(hr).message(),
        });
    }
    let result = work(com);
    // SAFETY: matches the successful CoInitializeEx above, on the same thread; `work` has returned, so every
    // interface it made is dropped.
    unsafe { (com.uninit)() };
    result
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> Option<String> {
    let len = buf.iter().position(|&c| c == 0)?;
    // Filled to the end: it may have been cut short.
    (len + 1 < buf.len()).then(|| String::from_utf16_lossy(&buf[..len]))
}

/// Whether a shortcut to `target` starts `chrome_path`: that program, or the `chrome_proxy.exe` beside it,
/// which the shortcuts of installed web apps name and which hands its arguments on to that Chrome.
fn starts_chrome(target: &str, chrome_path: &str) -> bool {
    let (target, chrome) = (normalize(target), normalize(chrome_path));
    target == chrome
        || chrome.rsplit_once('\\').is_some_and(|(dir, _)| target == format!("{dir}\\chrome_proxy.exe"))
}

/// Reads one shortcut and, when it starts the browser, puts it in the asked mode (only when `write`; else
/// it reports [`Edit::Left`]). Turning on touches only shortcuts on the configured user-data dir (another
/// dir is another browser); turning off takes the flag from every shortcut that starts the configured
/// Chrome, so nothing phantab added is left behind.
fn edit_shortcut(com: &Com, path: &Path, on: bool, browser: &Browser, write: bool) -> Result<Edit> {
    let mut raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: valid GUIDs that outlive the call, no outer object, and a writable out pointer.
    let hr = unsafe {
        (com.create)(&ShellLink, std::ptr::null_mut(), CLSCTX_INPROC_SERVER, &IShellLinkW::IID, &raw mut raw)
    };
    if hr.is_err() || raw.is_null() {
        return Err(WindowError::Os {
            context: "read the shortcuts",
            message: windows::core::Error::from(hr).message(),
        });
    }
    // SAFETY: CoCreateInstance succeeded for IShellLinkW's IID, so `raw` is an IShellLinkW reference that
    // this now owns (released on drop).
    let link = unsafe { IShellLinkW::from_raw(raw) };
    let file: IPersistFile =
        link.cast().map_err(|e| WindowError::Os { context: "read the shortcuts", message: e.message() })?;
    let name = wide(&path.to_string_lossy());
    // SAFETY: a NUL-terminated path that outlives the call.
    if unsafe { file.Load(PCWSTR(name.as_ptr()), STGM_READ) }.is_err() {
        return Ok(Edit::Other);
    }
    let mut buf = vec![0u16; LONGEST];
    // SAFETY: a writable buffer of its own length; no find data is asked for; flags 0 give the full path.
    if unsafe { link.GetPath(&mut buf, std::ptr::null_mut(), 0) }.is_err() {
        return Ok(Edit::Other);
    }
    let Some(target) = from_wide(&buf) else { return Ok(Edit::Other) };
    if target.is_empty() || !starts_chrome(&target, &browser.chrome_path) {
        return Ok(Edit::Other);
    }
    buf.fill(0);
    // SAFETY: as above.
    if unsafe { link.GetArguments(&mut buf) }.is_err() {
        return Ok(Edit::Other);
    }
    let Some(args) = from_wide(&buf) else { return Ok(Edit::Other) };
    let command_line = format!("\"{target}\" {args}");
    if on && !on_user_data_dir(&command_line, &browser.user_data_dir, browser.default_dir, true) {
        return Ok(Edit::Other);
    }
    let new = rewrite_shortcut_args(&args, on);
    if new == args {
        return Ok(Edit::Done);
    }
    if !write {
        return Ok(Edit::Left);
    }
    let new = wide(&new);
    // SAFETY: a NUL-terminated string that outlives the call. Save with no name writes back the file loaded.
    let saved =
        unsafe { link.SetArguments(PCWSTR(new.as_ptr())).and_then(|()| file.Save(PCWSTR::null(), true)) };
    Ok(if saved.is_ok() { Edit::Changed } else { Edit::Unwritable })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("phantab-quiet-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 351 came for a Chrome that closed a moment later; only 350 says that nothing was shut down.
    #[test]
    fn a_shutdown_that_failed_may_still_have_asked() {
        assert!(may_have_asked(351) && may_have_asked(29));
        assert!(!may_have_asked(350));
    }

    #[test]
    fn a_process_has_ended_once_it_exited_and_not_before() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "set /p x="])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // SAFETY: plain by-value call; the returned handle is owned by `Owned`. The rights `browsers` asks for.
        let process = Owned(
            unsafe {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, child.id())
            }
            .unwrap(),
        );
        assert!(!has_ended(&process), "it waits for a line");
        drop(child.stdin.take());
        child.wait().unwrap();
        assert!(has_ended(&process));
    }

    /// A shortcut at `path` to `target` with `args`, made through the same COM calls.
    fn make_shortcut(path: &Path, target: &str, args: &str) {
        in_apartment(|com| {
            shortcut_in(com, path, target, args);
            Ok(())
        })
        .unwrap();
    }

    /// `make_shortcut` in an apartment this thread already runs.
    fn shortcut_in(com: &Com, path: &Path, target: &str, args: &str) {
        let mut raw: *mut c_void = std::ptr::null_mut();
        // SAFETY: as in `edit_shortcut`.
        let hr = unsafe {
            (com.create)(
                &ShellLink,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IShellLinkW::IID,
                &raw mut raw,
            )
        };
        assert!(hr.is_ok() && !raw.is_null());
        // SAFETY: as in `edit_shortcut`.
        let link = unsafe { IShellLinkW::from_raw(raw) };
        let file: IPersistFile = link.cast().unwrap();
        let (target, args, name) = (wide(target), wide(args), wide(&path.to_string_lossy()));
        // SAFETY: NUL-terminated strings that outlive the calls.
        unsafe {
            link.SetPath(PCWSTR(target.as_ptr())).unwrap();
            link.SetArguments(PCWSTR(args.as_ptr())).unwrap();
            file.Save(PCWSTR(name.as_ptr()), true).unwrap();
        }
    }

    fn arguments(path: &Path) -> String {
        in_apartment(|com| {
            let mut raw: *mut c_void = std::ptr::null_mut();
            // SAFETY: as in `edit_shortcut`.
            let _ = unsafe {
                (com.create)(
                    &ShellLink,
                    std::ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IShellLinkW::IID,
                    &raw mut raw,
                )
            };
            // SAFETY: as in `edit_shortcut`.
            let link = unsafe { IShellLinkW::from_raw(raw) };
            let file: IPersistFile = link.cast().unwrap();
            let name = wide(&path.to_string_lossy());
            let mut buf = vec![0u16; LONGEST];
            // SAFETY: as in `edit_shortcut`.
            unsafe {
                file.Load(PCWSTR(name.as_ptr()), STGM_READ).unwrap();
                link.GetArguments(&mut buf).unwrap();
            }
            Ok(from_wide(&buf).unwrap())
        })
        .unwrap()
    }

    /// The scratch "Chrome": any existing exe will do, as a shortcut's target must exist to keep its path.
    fn fake_chrome() -> String {
        let root = std::env::var("SystemRoot").unwrap();
        format!(r"{root}\System32\cmd.exe")
    }

    #[test]
    fn shortcuts_to_the_browser_round_trip_and_others_are_left_alone() {
        let dir = scratch("lnk");
        let nested = dir.join(r"Programs\Google");
        std::fs::create_dir_all(&nested).unwrap();
        let chrome = fake_chrome();
        let other = format!(r"{}\System32\notepad.exe", std::env::var("SystemRoot").unwrap());
        let plain = nested.join("Chrome.lnk");
        let profile = dir.join("Chrome profile.lnk");
        let elsewhere = dir.join("Chrome scratch.lnk");
        let notepad = dir.join("Notepad.lnk");
        make_shortcut(&plain, &chrome, "");
        make_shortcut(&profile, &chrome, r#"--profile-directory="Profile 1""#);
        make_shortcut(&elsewhere, &chrome, r#"--user-data-dir="C:\scratch" --no-first-run"#);
        make_shortcut(&notepad, &other, "--silent-debugger-extension-api-not");
        let before: Vec<String> =
            [&plain, &profile, &elsewhere, &notepad].iter().map(|p| arguments(p)).collect();

        let browser = Browser {
            chrome_path: chrome.to_uppercase().replace('\\', "/"),
            default_dir: true,
            ..Browser::default()
        };
        let flags = crate::START_FLAGS.join(" ");
        let tree = vec![ShortcutDir::own(dir.clone(), true)];
        let found = shortcuts(&tree, true, &browser).unwrap();
        assert_eq!((found.in_mode, found.changed), (2, 2), "the default-dir ones start this browser");
        assert!(found.unwritable.is_empty() && found.shared.is_empty() && found.synced.is_empty());
        assert_eq!(arguments(&plain), flags);
        assert_eq!(arguments(&profile), format!(r#"{flags} --profile-directory="Profile 1""#));
        assert_eq!(arguments(&elsewhere), before[2], "another user-data dir is another browser");
        assert_eq!(arguments(&notepad), before[3]);
        let again = shortcuts(&tree, true, &browser).unwrap();
        assert_eq!((again.in_mode, again.changed), (2, 0), "again changes nothing");
        assert_eq!(arguments(&plain), flags);

        let top_only = vec![ShortcutDir::own(dir.clone(), false)];
        let off = shortcuts(&top_only, false, &browser).unwrap();
        assert_eq!((off.in_mode, off.changed), (2, 1), "off: every one that starts Chrome, here");
        assert_eq!(arguments(&plain), flags, "not into subfolders");
        shortcuts(&tree, false, &browser).unwrap();
        let after: Vec<String> =
            [&plain, &profile, &elsewhere, &notepad].iter().map(|p| arguments(p)).collect();
        assert_eq!(after, before, "a clean round trip");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_read_only_shortcut_is_reported_and_left_as_it_was() {
        let dir = scratch("ro");
        let chrome = fake_chrome();
        let path = dir.join("Chrome.lnk");
        make_shortcut(&path, &chrome, "--no-first-run");
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms.clone()).unwrap();
        let browser = Browser { chrome_path: chrome, default_dir: true, ..Browser::default() };
        let found = shortcuts(&[ShortcutDir::own(dir.clone(), false)], true, &browser).unwrap();
        assert_eq!((found.in_mode, found.changed), (0, 0));
        assert_eq!(found.unwritable, [path.display().to_string()]);
        assert_eq!(arguments(&path), "--no-first-run");
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&path, perms).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_web_apps_shortcut_starts_the_chrome_beside_it() {
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        assert!(starts_chrome("c:/program files/google/chrome/application/CHROME.EXE", chrome));
        assert!(starts_chrome(r"C:\Program Files\Google\Chrome\Application\chrome_proxy.exe", chrome));
        assert!(!starts_chrome(r"C:\Program Files\Google\Chrome Beta\Application\chrome_proxy.exe", chrome));
        assert!(!starts_chrome(r"C:\Program Files\Google\Chrome\Application\chrome_pwa.exe", chrome));
    }

    /// Two scratch keys that stand for this user's and the machine's `Software\Classes`, gone when dropped.
    struct Classes(String);

    impl Classes {
        fn new(name: &str) -> (Self, Key, Key) {
            let root = format!(r"Software\phantab-test-links-{name}-{}", std::process::id());
            let key = |half: &str| CURRENT_USER.create(format!(r"{root}\{half}")).unwrap();
            let (user, machine) = (key("user"), key("machine"));
            (Self(root), user, machine)
        }
    }

    impl Drop for Classes {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.0);
        }
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const HTML: &str = r"ChromeHTML\shell\open\command";
    const PDF: &str = r"ChromePDF\shell\open\command";

    fn chrome() -> Browser {
        Browser { chrome_path: CHROME.into(), default_dir: true, ..Browser::default() }
    }

    fn command_with(flags: &str) -> String {
        format!("\"{CHROME}\"{flags} --single-argument %1")
    }

    fn put(classes: &Key, path: &str, command: &str) {
        classes.create(path).unwrap().set_string("", command).unwrap();
    }

    fn read(classes: &Key, path: &str) -> Option<String> {
        open_command(classes, path).map(|(_, text)| text)
    }

    /// One pass that can write everything.
    fn pass(on: bool, browser: &Browser, user: &Key, machine: &Key) -> usize {
        let mut unwritable = Vec::new();
        let flagged = rewrite_link_types(on, browser, user, Some(machine), &mut unwritable).unwrap();
        assert!(unwritable.is_empty(), "{unwritable:?}");
        flagged
    }

    fn flags() -> String {
        format!(" {}", crate::START_FLAGS.join(" "))
    }

    /// The debugging bar came back when a link clicked in another program started a closed Chrome.
    #[test]
    fn links_open_chrome_with_the_flags_for_this_user_only_and_off_leaves_nothing() {
        let (_gone, user, machine) = Classes::new("shared");
        let plain = command_with("");
        put(&machine, HTML, &plain);
        machine.create(PDF).unwrap().set_expand_string("", &plain).unwrap();
        put(&user, r"OtherHTML\shell\open\command", &plain);
        for _ in 0..2 {
            assert_eq!(pass(true, &chrome(), &user, &machine), 2);
            assert_eq!(read(&user, HTML), Some(command_with(&flags())), "the flags before --single-argument");
            assert_eq!(open_command(&user, PDF), Some((Type::ExpandString, command_with(&flags()))));
        }
        assert_eq!(read(&machine, HTML), Some(plain.clone()), "every account's is never written");

        // What someone else keeps under the same type stays, and only then does the type.
        user.create("ChromePDF").unwrap().set_string("mine", "kept").unwrap();
        for _ in 0..2 {
            assert_eq!(pass(false, &chrome(), &user, &machine), 0);
            assert_eq!(user.keys().unwrap().collect::<Vec<_>>(), ["ChromePDF", "OtherHTML"]);
            assert_eq!(user.open("ChromePDF").unwrap().keys().unwrap().count(), 0);
        }
        assert_eq!(user.open("ChromePDF").unwrap().get_string("mine").unwrap(), "kept");
        assert_eq!(read(&user, r"OtherHTML\shell\open\command"), Some(plain));
    }

    /// Windows prefers the copy, so one that named a Chrome no longer there would break every link.
    #[test]
    fn a_copied_link_command_follows_the_machines() {
        let (_gone, user, machine) = Classes::new("follow");
        put(&machine, HTML, &command_with(""));
        put(&machine, PDF, &command_with(""));
        pass(true, &chrome(), &user, &machine);
        put(&machine, HTML, &format!("\"{CHROME}\" --new-argument %1"));
        machine.remove_tree("ChromePDF").unwrap();
        assert_eq!(pass(true, &chrome(), &user, &machine), 1);
        assert_eq!(read(&user, HTML), Some(format!("\"{CHROME}\"{} --new-argument %1", flags())));
        assert_eq!(user.keys().unwrap().collect::<Vec<_>>(), ["ChromeHTML"], "none left to copy");

        // Chrome installed again elsewhere, before and after phantab is told so.
        let moved = r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe";
        put(&machine, HTML, &format!("\"{moved}\" --single-argument %1"));
        assert_eq!(pass(true, &chrome(), &user, &machine), 0);
        assert_eq!(user.keys().unwrap().count(), 0, "the machine's own command opens links again");
        let told = Browser { chrome_path: moved.into(), ..chrome() };
        assert_eq!(pass(true, &told, &user, &machine), 1);
        assert_eq!(read(&user, HTML), Some(format!("\"{moved}\"{} --single-argument %1", flags())));

        // Off deletes the copy with Chrome gone, and whatever Chrome phantab is on.
        machine.remove_tree("ChromeHTML").unwrap();
        pass(false, &chrome(), &user, &machine);
        assert_eq!(user.keys().unwrap().count(), 0);
    }

    /// A command read just before another process's pass made the copy anew must not be paired with the new
    /// mark: it would pass for another program's, and never be refreshed or deleted again.
    #[test]
    fn a_link_key_deleted_while_it_is_read_is_an_error() {
        let (_gone, user, _machine) = Classes::new("race");
        put(&user, HTML, &command_with(""));
        let key = user.open(HTML).unwrap();
        assert!(
            found(key.get_string(COPY_MARK)).unwrap().is_none(),
            "a mark that is not there is not an error"
        );
        user.remove_tree(HTML).unwrap();
        user.create(HTML).unwrap().set_string(COPY_MARK, "new").unwrap();
        assert!(found(key.get_string(COPY_MARK)).is_err());
        assert!(command_of(&key).is_err());
    }

    #[test]
    fn a_link_pass_cut_short_is_finished_by_the_next() {
        let (_gone, user, machine) = Classes::new("cut");
        put(&machine, HTML, &command_with(""));
        for on in [true, false] {
            user.create(HTML).unwrap().set_string(COPY_MARK, command_with(&flags())).unwrap();
            assert_eq!(pass(on, &chrome(), &user, &machine), usize::from(on));
            assert_eq!(read(&user, HTML), on.then(|| command_with(&flags())));
        }
        assert_eq!(user.keys().unwrap().count(), 0);
    }

    /// A Chrome installed for this user has its command here already, under a suffixed type.
    #[test]
    fn a_link_command_of_this_users_own_is_kept_but_for_the_flags() {
        let (_gone, user, machine) = Classes::new("own");
        let suffixed = r"ChromeHTML.ABC123\shell\open\command";
        let other = r#""C:\Other\app.exe" "%1""#;
        put(&user, suffixed, &command_with(""));
        put(&user, PDF, other);
        put(&machine, PDF, &command_with(""));
        put(&machine, HTML, &command_with(""));
        assert_eq!(pass(true, &chrome(), &user, &machine), 2);
        assert_eq!(read(&user, suffixed), Some(command_with(&flags())));
        assert_eq!(read(&user, PDF).unwrap(), other, "another program's choice");
        // Another program took over the type phantab had copied: it is not phantab's to delete any more.
        put(&user, HTML, other);
        assert_eq!(pass(true, &chrome(), &user, &machine), 1);
        assert!(user.open(HTML).unwrap().get_string(COPY_MARK).is_err());
        pass(false, &chrome(), &user, &machine);
        assert_eq!(read(&user, HTML).unwrap(), other);
        assert_eq!(read(&user, suffixed), Some(command_with("")), "its own command stays");
    }

    #[test]
    fn links_are_left_alone_when_phantab_uses_another_user_data_dir() {
        let (_gone, user, machine) = Classes::new("dir");
        put(&machine, HTML, &command_with(""));
        let elsewhere = Browser { user_data_dir: r"C:\scratch".into(), default_dir: false, ..chrome() };
        assert_eq!(pass(true, &elsewhere, &user, &machine), 0);
        assert_eq!(user.keys().unwrap().count(), 0);
        pass(true, &chrome(), &user, &machine);
        pass(false, &elsewhere, &user, &machine);
        assert_eq!(user.keys().unwrap().count(), 0, "off deletes the copy whatever the dir is now");
    }

    /// One link type that cannot be written is reported, as a shortcut is, and does not stop the rest.
    #[test]
    fn a_link_type_that_cannot_be_written_is_reported() {
        let (_gone, user, machine) = Classes::new("locked");
        put(&machine, HTML, &command_with(""));
        put(&machine, PDF, &command_with(""));
        // Windows refuses a lasting key under one that ends with the session.
        user.options().read().write().create().volatile().open("ChromeHTML").unwrap();
        let mut unwritable = Vec::new();
        let flagged = rewrite_link_types(true, &chrome(), &user, Some(&machine), &mut unwritable).unwrap();
        assert_eq!((flagged, unwritable), (1, vec![r"HKCU\Software\Classes\ChromeHTML".to_owned()]));
        assert_eq!(read(&user, PDF), Some(command_with(&flags())));
    }

    #[test]
    fn a_test_build_and_a_scratch_run_key_change_no_real_link_type() {
        let real = QuietRequest::new(true, chrome());
        let scratch = QuietRequest { run_key: Some(r"HKCU\Software\scratch".into()), ..real.clone() };
        assert!(real_link_types(&real, false));
        assert!(!real_link_types(&real, true) && !real_link_types(&scratch, false));
    }

    /// All users' shortcuts and `OneDrive` ones are another account's Chrome or the owner's other PCs: they
    /// are named, never written, on or off.
    #[test]
    fn shared_and_synced_shortcuts_are_reported_and_never_written() {
        let dir = scratch("kinds");
        let (shared_dir, synced_dir) = (dir.join("Public"), dir.join("OneDrive"));
        std::fs::create_dir_all(&shared_dir).unwrap();
        std::fs::create_dir_all(&synced_dir).unwrap();
        let chrome = fake_chrome();
        let (shared, synced) = (shared_dir.join("Chrome.lnk"), synced_dir.join("Chrome.lnk"));
        make_shortcut(&shared, &chrome, "--no-first-run");
        make_shortcut(&synced, &chrome, "");
        let browser = Browser { chrome_path: chrome, default_dir: true, ..Browser::default() };
        let dirs = vec![
            ShortcutDir { path: shared_dir, recurse: false, kind: ShortcutKind::Shared },
            ShortcutDir { path: synced_dir, recurse: false, kind: ShortcutKind::Synced },
        ];
        let found = shortcuts(&dirs, true, &browser).unwrap();
        assert_eq!(
            found,
            Shortcuts {
                shared: vec![shared.display().to_string()],
                synced: vec![synced.display().to_string()],
                ..Shortcuts::default()
            }
        );
        assert_eq!((arguments(&shared), arguments(&synced)), ("--no-first-run".to_owned(), String::new()));
        assert_eq!(shortcuts(&dirs, false, &browser).unwrap(), Shortcuts::default(), "off: nothing to say");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_walk_takes_lnk_files_once_and_no_deeper_than_asked() {
        let dir = scratch("walk");
        let deep = (0..=MAX_DEPTH + 1).fold(dir.clone(), |p, i| p.join(format!("d{i}")));
        std::fs::create_dir_all(&deep).unwrap();
        for p in
            [dir.join("a.LNK"), dir.join("b.txt"), dir.join("d0").join("c.lnk"), deep.join("too-deep.lnk")]
        {
            std::fs::write(p, b"").unwrap();
        }
        let both = [
            ShortcutDir::own(dir.clone(), true),
            ShortcutDir { path: dir.clone(), recurse: false, kind: ShortcutKind::Shared },
        ];
        let files = shortcut_files(&both);
        assert!(files.iter().all(|(_, kind)| *kind == ShortcutKind::Own), "the first folder's kind");
        let mut names: Vec<String> =
            files.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["a.LNK", "c.lnk"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_real_folders_are_the_start_menus_quick_launch_and_the_desktops() {
        use ShortcutKind::{Own, Shared, Synced};
        let env = |name: &str| match name {
            "APPDATA" => Some(r"C:\Users\a\AppData\Roaming".to_owned()),
            "ProgramData" => Some(r"C:\ProgramData".to_owned()),
            "USERPROFILE" => Some(r"C:\Users\a".to_owned()),
            "OneDrive" => Some(r"C:\Users\a\OneDrive".to_owned()),
            "OneDriveConsumer" => Some(String::new()),
            "PUBLIC" => Some(r"C:\Users\Public".to_owned()),
            _ => None,
        };
        let shown = |registry: &str| -> Vec<(String, bool, ShortcutKind)> {
            real_shortcut_dirs(env, Some(PathBuf::from(registry)))
                .iter()
                .map(|d| (d.path.display().to_string(), d.recurse, d.kind))
                .collect()
        };
        assert_eq!(
            shown(r"D:\Desk"),
            [
                (r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu".to_owned(), true, Own),
                (r"C:\ProgramData\Microsoft\Windows\Start Menu".to_owned(), true, Shared),
                (
                    r"C:\Users\a\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch".to_owned(),
                    true,
                    Own
                ),
                (r"C:\Users\a\Desktop".to_owned(), false, Own),
                (r"D:\Desk\".to_owned(), false, Own),
                (r"C:\Users\a\OneDrive\Desktop".to_owned(), false, Synced),
                (r"C:\Users\Public\Desktop".to_owned(), false, Shared),
            ]
        );
        // The shell's Desktop moved into OneDrive syncs too; a folder only named like it does not.
        assert_eq!(shown(r"c:\users\a\onedrive\Desktop")[4].2, Synced);
        assert_eq!(shown(r"C:\Users\a\OneDriveX\Desktop")[4].2, Own);
    }

    #[test]
    fn a_test_build_rewrites_no_real_shortcut() {
        assert_eq!(shortcut_dirs(&QuietRequest::default()), Vec::<ShortcutDir>::new());
        let mine = vec![ShortcutDir::own(r"C:\scratch", false)];
        assert_eq!(
            shortcut_dirs(&QuietRequest { shortcut_dirs: Some(mine.clone()), ..QuietRequest::default() }),
            mine
        );
    }

    #[test]
    fn quitting_a_browser_that_does_not_run_is_nothing_to_do() {
        let browser = Browser {
            chrome_path: r"C:\nonexistent\phantab-test\chrome.exe".into(),
            user_data_dir: r"C:\nonexistent\phantab-test\data".into(),
            default_dir: false,
        };
        assert_eq!(quit_browser(&browser).unwrap(), None);
        assert!(restart_manager().is_ok(), "rstrtmgr.dll loads from System32");
    }

    /// Tells the other process `apartments_on_several_threads_at_once_end_no_process` starts to run, and in
    /// which scratch folder.
    const APARTMENTS_ENV: &str = "PHANTAB_TEST_APARTMENTS_AT_ONCE";

    /// Shortcuts made on several threads at once, each in an apartment of its own, as two shortcut passes of
    /// the service (or these tests, in parallel) do. A thread whose apartment starts while another's, the
    /// process's last, is ending is refused `WinRT` classes (`CO_E_SERVER_STOPPING`), and the shell's sync-root
    /// lookup inside `SetPath` then throws past a frame that cannot unwind: Windows ended the whole test
    /// process with 0xc0000409 (`STATUS_STACK_BUFFER_OVERRUN`). Run in another process, which only that ends.
    #[test]
    fn apartments_on_several_threads_at_once_end_no_process() {
        // A process meets the race in its first rounds or, now and then, not at all: three of them.
        for _ in 0..3 {
            let dir = scratch("apartments");
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "quiet_win32::tests::apartments_child", "--test-threads=1"])
                .env(APARTMENTS_ENV, &dir)
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            // A thread of the child that fails leaves the other waiting at a barrier: bounded, so that fails too.
            let deadline = Instant::now() + Duration::from_secs(120);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_dir_all(&dir);
                    panic!("the process making shortcuts on several threads did not end within 120 s");
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            let _ = std::fs::remove_dir_all(&dir);
            assert!(status.success(), "the process making shortcuts on several threads ended with {status}");
        }
    }

    /// The other process of `apartments_on_several_threads_at_once_end_no_process`; does nothing in a normal
    /// run.
    #[test]
    fn apartments_child() {
        const ROUNDS: usize = 100;
        let Some(dir) = std::env::var_os(APARTMENTS_ENV).map(PathBuf::from) else { return };
        let chrome = fake_chrome();
        // Each round one thread's apartment, the process's only one, ends as the other's starts to make a shortcut;
        // the second barrier has the first wait for that shortcut, so taking turns never holds both up.
        let (turn, back) = (
            std::sync::Arc::new(std::sync::Barrier::new(2)),
            std::sync::Arc::new(std::sync::Barrier::new(2)),
        );
        // A busy machine, as under a parallel test run: threads put off midway make the race's window wide.
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let busy: Vec<_> = (0..std::thread::available_parallelism().map_or(4, usize::from))
            .map(|_| {
                let done = done.clone();
                std::thread::spawn(move || {
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        std::hint::spin_loop();
                    }
                })
            })
            .collect();
        let ending = {
            let (turn, back, dir, chrome) = (turn.clone(), back.clone(), dir.clone(), chrome.clone());
            std::thread::spawn(move || {
                for i in 0..ROUNDS {
                    in_apartment(|com| {
                        shortcut_in(com, &dir.join(format!("ending-{i}.lnk")), &chrome, "");
                        turn.wait();
                        Ok(())
                    })
                    .unwrap();
                    back.wait();
                }
            })
        };
        for i in 0..ROUNDS {
            turn.wait();
            make_shortcut(&dir.join(format!("{i}.lnk")), &chrome, "");
            back.wait();
        }
        ending.join().unwrap();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        for thread in busy {
            thread.join().unwrap();
        }
    }
}
