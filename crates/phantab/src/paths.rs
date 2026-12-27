//! Names and locations every subcommand agrees on. Kept in one module so the service, the host, the
//! CLI and the installer can never disagree about where the runtime lives.

use std::path::{Component, Path, PathBuf};

/// Native messaging host name registered with Chrome.
pub const HOST_NAME: &str = "dev.phantab.bridge";
/// Environment variable that overrides the runtime directory.
pub const RUNTIME_ENV: &str = "PHANTAB_RUNTIME";
/// Client id environment variable (the MCP server sets it for the CLI and child calls).
pub const CLIENT_ENV: &str = "PHANTAB_CLIENT";

/// The runtime directory: `PHANTAB_RUNTIME`; else the runtime this binary is installed in (see
/// [`installed_runtime`]); else the per-user platform default.
#[must_use]
pub fn runtime_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(RUNTIME_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::current_exe().ok().as_deref().and_then(installed_runtime) {
        return dir;
    }
    default_runtime_dir()
}

/// The runtime that `exe` is installed in: `<runtime>/bin/<exe>` with the installer's `<runtime>/config.json`
/// beside `bin`. Chrome starts the native host without our environment (from Explorer, Finder or the Dock), so
/// the installed binary finds its runtime from its own location.
/// Both conditions are required so a binary that merely sits in some `bin` (`~/.cargo/bin`, `/usr/local/bin`)
/// never adopts that folder's parent as a runtime.
#[must_use]
pub fn installed_runtime(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    let runtime = bin.parent()?;
    runtime.join("config.json").is_file().then(|| runtime.to_path_buf())
}

#[cfg(windows)]
fn default_runtime_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| home().join("AppData").join("Local"), PathBuf::from)
        .join("phantab")
}

#[cfg(target_os = "macos")]
fn default_runtime_dir() -> PathBuf {
    home().join("Library").join("Application Support").join("phantab")
}

#[cfg(not(any(windows, target_os = "macos")))]
fn default_runtime_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map_or_else(|| home().join(".local").join("state"), PathBuf::from)
        .join("phantab")
}

#[must_use]
pub fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
}

#[must_use]
pub fn config_path() -> PathBuf {
    runtime_dir().join("config.json")
}

#[must_use]
pub fn endpoint_path() -> PathBuf {
    runtime_dir().join("endpoint.json")
}

/// The service's `/health` name.
pub const SERVICE_NAME: &str = "phantab";
/// The service protocol in `/health` and `endpoint.json`. A client refuses a service speaking another,
/// so a stale service is never mistaken for the new one.
pub const SERVICE_PROTOCOL: u64 = 1;
/// The oldest service protocol a client still talks to. A change a client of the protocol before can
/// still use raises [`SERVICE_PROTOCOL`] alone, so an update's clients and services of either version
/// work together; a change that breaks the old one raises this too (CONTRIBUTING.md).
pub const MIN_SERVICE_PROTOCOL: u64 = 1;
/// The bridge protocol this service speaks.
pub const BRIDGE_PROTOCOL: u64 = 1;
/// The oldest bridge protocol an extension's hello may name, as [`MIN_SERVICE_PROTOCOL`] is for clients.
pub const MIN_BRIDGE_PROTOCOL: u64 = 1;

/// Whether a service's `protocol` (from its endpoint, compared as JSON) is one this client talks to.
#[must_use]
pub fn service_protocol_ok(protocol: &serde_json::Value) -> bool {
    protocol.as_u64().is_some_and(|p| (MIN_SERVICE_PROTOCOL..=SERVICE_PROTOCOL).contains(&p))
}
/// The protocol between an agent chat's `phantab mcp` front and the back it starts from the installed
/// binary (ARCHITECTURE § Processes and threads, `mcp_front`). The front lives as long as its chat and never updates, so a back
/// of a later build serves every front protocol from [`MIN_FRONT_PROTOCOL`] up, as a client does a
/// service's. `phantab update --health` reads them to say which chats switch to an install by themselves.
pub const FRONT_PROTOCOL: u64 = 1;
/// The oldest front protocol a back still serves. Raised only when a back can no longer serve an older
/// front: every chat on such a front then needs its client restarted once (CONTRIBUTING.md).
pub const MIN_FRONT_PROTOCOL: u64 = 1;

/// Whether a front's `protocol` (compared as JSON) is one this build's back serves.
#[must_use]
pub fn front_protocol_ok(protocol: &serde_json::Value) -> bool {
    protocol.as_u64().is_some_and(|p| (MIN_FRONT_PROTOCOL..=FRONT_PROTOCOL).contains(&p))
}
/// Set by a front on each back it starts: the front's [`FRONT_PROTOCOL`]. A `phantab mcp --back`
/// without one it serves refuses to start, so the front keeps the back it has.
pub const FRONT_ENV: &str = "PHANTAB_MCP_FRONT";
/// Set by a front on each back it starts: the front's own build, which the back's heartbeat names.
pub const FRONT_VERSION_ENV: &str = "PHANTAB_MCP_FRONT_VERSION";

/// The installed binary in `runtime`, the one a front starts each back from.
#[must_use]
pub fn installed_binary(runtime: &Path) -> PathBuf {
    runtime.join("bin").join(format!("phantab{}", std::env::consts::EXE_SUFFIX))
}

/// This build's version, the crate's. A test build (`test-seams`, which a release build cannot turn on)
/// takes the text of `phantab-test-version` beside its binary instead when there is one, read once at
/// the first call, so `tests/switch.rs` runs one binary as two builds.
#[must_use]
pub fn build_version() -> &'static str {
    #[cfg(feature = "test-seams")]
    {
        static TEST: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        let test = TEST.get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let text = std::fs::read_to_string(exe.parent()?.join("phantab-test-version")).ok()?;
            Some(text.trim().to_owned()).filter(|v| !v.is_empty())
        });
        if let Some(v) = test {
            return v;
        }
    }
    env!("CARGO_PKG_VERSION")
}
/// The HTTP `Upgrade` token the native host uses to join `/bridge`. Pages cannot send a custom one.
pub const BRIDGE_UPGRADE: &str = "phantab-bridge";

/// The service's single-instance lock: an OS file lock held while the service lives, so a crash
/// never leaves a stale one (THREAT-MODEL SR-12). The file also records the pid, for operators.
#[must_use]
pub fn lock_path() -> PathBuf {
    runtime_dir().join("service.lock")
}

/// The unpacked extension folder the installer copies, named in the not-connected error.
#[must_use]
pub fn extension_dir() -> PathBuf {
    runtime_dir().join("extension")
}

/// The copy of the extension for one of `otherProfiles` (`dir`, a [`valid_profile_dir`] name): the
/// installed extension plus a `profile.json` naming `dir`, which the bridge's hello carries (SR-76). It is
/// `extension-profiles/<dir>/extension`, so its SR-74 record sits beside it in a folder of its own.
#[must_use]
pub fn profile_extension_dir(dir: &str) -> PathBuf {
    profile_extension_dir_in(&runtime_dir(), dir)
}

/// [`profile_extension_dir`] in the runtime `runtime`.
#[must_use]
pub fn profile_extension_dir_in(runtime: &Path, dir: &str) -> PathBuf {
    runtime.join("extension-profiles").join(dir).join("extension")
}

/// Whether `dir` can name one of the profiles besides the usual one: `Default`, or `Profile <n>` (Chrome
/// names each profile made in its own menu so), and nothing that could be a path, a flag or a second
/// argument once it reaches a folder name or `--profile-directory=`. The usual profile may have another
/// name ([`usual_profile_dir`]).
#[must_use]
pub fn valid_profile_dir(dir: &str) -> bool {
    dir == "Default"
        || dir
            .strip_prefix("Profile ")
            .is_some_and(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `dir` can name the folder of the usual profile: one plain folder name. Chrome started with
/// `--profile-directory=Work` makes a profile in a folder `Work`, so `Default` and `Profile <n>` are not the
/// only ones. Never Chrome's own Guest and System profiles.
#[must_use]
pub fn usual_profile_dir(dir: &str) -> bool {
    let mut parts = Path::new(dir).components();
    matches!((parts.next(), parts.next()), (Some(Component::Normal(name)), None) if name == dir)
        && !dir.contains(char::is_control)
        && !chromes_own_profile(dir)
}

/// Whether `dir` is Chrome's own Guest or System profile, which takes no extension.
#[must_use]
pub fn chromes_own_profile(dir: &str) -> bool {
    ["Guest Profile", "System Profile"].iter().any(|own| own.eq_ignore_ascii_case(dir))
}

/// Present while the owner has quiet debugging on.
#[must_use]
pub fn quiet_marker_path() -> PathBuf {
    runtime_dir().join("quiet-debugging.on")
}

/// Sign-in send counts and stops. No secret in it.
#[must_use]
pub fn sign_in_guard_path() -> PathBuf {
    runtime_dir().join("sign-in-guard.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client talks to every service protocol from the oldest still served to its own, and to no other.
    #[test]
    fn a_client_takes_the_served_range_of_service_protocols() {
        for p in MIN_SERVICE_PROTOCOL..=SERVICE_PROTOCOL {
            assert!(service_protocol_ok(&serde_json::json!(p)), "{p}");
        }
        assert!(!service_protocol_ok(&serde_json::json!(MIN_SERVICE_PROTOCOL - 1)));
        assert!(!service_protocol_ok(&serde_json::json!(SERVICE_PROTOCOL + 1)));
        assert!(!service_protocol_ok(&serde_json::json!(SERVICE_PROTOCOL.to_string())));
        assert!(!service_protocol_ok(&serde_json::Value::Null));
    }

    /// The usual profile's folder may have any plain name, and never one that is a path or Chrome's own.
    #[test]
    fn the_usual_profile_is_one_plain_folder() {
        for dir in ["Default", "Profile 1", "Claude Work", "Zoë", "a.b", "-x"] {
            assert!(usual_profile_dir(dir), "{dir}");
        }
        for dir in [
            "",
            ".",
            "..",
            "../Default",
            "Default/",
            "./Default",
            "/Default",
            "a/b",
            "a\nb",
            "a\0",
            "Guest Profile",
            "system profile",
        ] {
            assert!(!usual_profile_dir(dir), "{dir:?}");
        }
        // Only Windows reads these as paths; on a Mac they are letters of a folder's name.
        for dir in ["..\\Default", "Default\\", "a\\b", "C:", "C:Default"] {
            assert_eq!(usual_profile_dir(dir), !cfg!(windows), "{dir:?}");
        }
    }

    /// A back serves every front protocol from the oldest still served to its own, and no other.
    #[test]
    fn a_back_takes_the_served_range_of_front_protocols() {
        for p in MIN_FRONT_PROTOCOL..=FRONT_PROTOCOL {
            assert!(front_protocol_ok(&serde_json::json!(p)), "{p}");
        }
        assert!(!front_protocol_ok(&serde_json::json!(MIN_FRONT_PROTOCOL - 1)));
        assert!(!front_protocol_ok(&serde_json::json!(FRONT_PROTOCOL + 1)));
        assert!(!front_protocol_ok(&serde_json::json!(FRONT_PROTOCOL.to_string())));
        assert!(!front_protocol_ok(&serde_json::Value::Null));
    }
}
