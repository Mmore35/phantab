//! Where Google Chrome usually is, for an install that names no `--chrome` or `--user-data-dir`. Only reads:
//! it never opens a profile, only lists the folders that hold a `Preferences` file.

use std::path::{Path, PathBuf};

/// The installed Google Chrome executable, if one is in a standard place.
pub(crate) fn chrome() -> Option<PathBuf> {
    candidates().into_iter().find(|p| p.is_file())
}

#[cfg(windows)]
fn candidates() -> Vec<PathBuf> {
    let tail = Path::new("Google").join("Chrome").join("Application").join("chrome.exe");
    ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(|var| std::env::var_os(var).filter(|v| !v.is_empty()))
        .map(|base| PathBuf::from(base).join(&tail))
        .collect()
}

#[cfg(not(windows))]
fn candidates() -> Vec<PathBuf> {
    let app = Path::new("Google Chrome.app").join("Contents").join("MacOS").join("Google Chrome");
    vec![Path::new("/Applications").join(&app), crate::paths::home().join("Applications").join(&app)]
}

/// Chrome's own user-data dir, when it exists.
pub(crate) fn user_data_dir() -> Option<PathBuf> {
    let dir = if cfg!(windows) {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty())?)
            .join("Google")
            .join("Chrome")
            .join("User Data")
    } else {
        crate::paths::home().join("Library").join("Application Support").join("Google").join("Chrome")
    };
    dir.is_dir().then_some(dir)
}

/// Whether `dir` is Chrome's own user-data dir ([`user_data_dir`]), as Chrome compares it (case aside on
/// Windows). A Chrome started with no `--user-data-dir` runs on that one.
pub(crate) fn is_default_user_data_dir(dir: &Path) -> bool {
    user_data_dir().is_some_and(|d| {
        if cfg!(windows) {
            d.as_os_str().to_string_lossy().to_lowercase() == dir.as_os_str().to_string_lossy().to_lowercase()
        } else {
            d == dir
        }
    })
}

/// The profile folders in `user_data_dir` (those with a `Preferences` file), sorted.
pub(crate) fn profiles(user_data_dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(user_data_dir) else { return Vec::new() };
    let mut found: Vec<String> = entries
        .flatten()
        .filter(|e| e.path().join("Preferences").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    found.sort();
    found
}

/// `profile` as `user_data_dir` spells it. The file system may take another spelling (letter case; on a Mac
/// composed accents; on Windows a dot at the end), but the bridge's check compares the names exactly.
pub(crate) fn on_disk(user_data_dir: &Path, profile: &str) -> Option<String> {
    let found = profiles(user_data_dir);
    if found.iter().any(|f| f == profile) {
        return Some(profile.to_owned());
    }
    let typed = user_data_dir.join(profile);
    found.into_iter().find(|f| same_folder(&user_data_dir.join(f), &typed))
}

#[cfg(windows)]
fn same_folder(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

#[cfg(not(windows))]
fn same_folder(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!((a.metadata(), b.metadata()), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_gets_the_spelling_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["Default", "Work Stuff"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            std::fs::write(dir.path().join(name).join("Preferences"), "{}").unwrap();
        }
        let on_disk = |name: &str| on_disk(dir.path(), name);
        assert_eq!(on_disk("Work Stuff").as_deref(), Some("Work Stuff"));
        assert_eq!(on_disk("Profile 1"), None);
        // Another case names the same folder only where the file system says so (Windows, and most Macs).
        let folds = dir.path().join("default").is_dir();
        assert_eq!(on_disk("default").as_deref(), folds.then_some("Default"));
        assert_eq!(on_disk("work stuff").as_deref(), folds.then_some("Work Stuff"));
        if cfg!(windows) {
            assert!(folds);
            assert_eq!(on_disk("Default.").as_deref(), Some("Default"));
        }
    }

    #[test]
    fn profiles_are_folders_with_preferences() {
        let dir = tempfile::tempdir().unwrap();
        for (name, prefs) in [("Profile 1", true), ("Default", true), ("Crashpad", false)] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            if prefs {
                std::fs::write(dir.path().join(name).join("Preferences"), "{}").unwrap();
            }
        }
        std::fs::write(dir.path().join("Local State"), "{}").unwrap();
        assert_eq!(profiles(dir.path()), ["Default", "Profile 1"]);
        assert_eq!(profiles(&dir.path().join("missing")), Vec::<String>::new());
    }
}
