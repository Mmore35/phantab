//! Chrome Web Store distribution, which a first install uses. The unpacked and store hosts never share an origin
//! or an upgrade route, including while an old service is still running (SR-15, SR-19).
use crate::{
    bridge::{self, ProfileCheck},
    extension_files, paths,
};
use serde_json::Value;
use std::path::Path;

const ID: &str = include_str!("../../../extension/store-id.txt").trim_ascii();
const PACKAGE: &str = include_str!("../../../onboarding/store-package.json");
const PUBLIC: &str = include_str!("../../../onboarding/store-public.txt");

/// The reviewed Store package ships independently of the desktop app.
pub(crate) static PINNED_VERSION: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
    let package: Value = serde_json::from_str(PACKAGE).ok()?;
    package["manifest"]["version"].as_str().map(str::to_owned)
});

/// The Store page a person adds the bridge from.
pub(crate) fn page() -> String {
    format!("https://chromewebstore.google.com/detail/{}", id(true))
}

pub(crate) fn id(store: bool) -> &'static str {
    if store { ID } else { crate::install::EXTENSION_ID }
}

pub(crate) fn route(store: bool) -> &'static str {
    if store { "/bridge-store" } else { "/bridge" }
}

fn failed(reason: &str) -> ProfileCheck {
    ProfileCheck::Failed { final_: true, error: format!("Chrome Web Store bridge: {reason}") }
}

pub(crate) fn check(root: &Path, folder: &str) -> ProfileCheck {
    match verify(root, folder, PACKAGE) {
        Ok(result) => result,
        Err(_) => failed(
            "could not verify the profile and extension files. Check Chrome and reinstall the matching store version.",
        ),
    }
}

fn verify(root: &Path, folder: &str, pinned: &str) -> std::io::Result<ProfileCheck> {
    if !paths::valid_profile_dir(folder) {
        return Ok(failed("select a standard Chrome profile."));
    }
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name != folder && entry.path().is_dir() && bridge::lists_extension(root, &name, ID) {
            return Ok(failed("remove the store bridge from the other Chrome profile before connecting."));
        }
    }
    let entries = bridge::settings(root, folder, ID);
    if entries.is_empty() {
        return Ok(ProfileCheck::Failed {
            final_: false,
            error: "Chrome has not recorded the store bridge in this profile yet. Check again after installation.".into(),
        });
    }
    let package: Value = serde_json::from_str(pinned)?;
    let Some(version) = package["manifest"]["version"].as_str() else {
        return Ok(failed("unknown release."));
    };
    let Some(version_dir) = installation(&entries, version) else {
        return Ok(failed(
            "the selected profile needs the matching store version. Update Phantab and check the extension.",
        ));
    };
    let files = extension_files::store_files(root, &[folder, "Extensions", ID, version_dir])?;
    if !matches_package(&files, &package) {
        return Ok(failed("the installed files differ from the reviewed package. Check for updates."));
    }
    Ok(ProfileCheck::Ok)
}

// Chrome uses an internal installation (location 1) with a relative ID/version_revision path.
// Never join a path from Preferences until both components match the pinned release.
fn installation<'a>(entries: &'a [Value], version: &str) -> Option<&'a str> {
    let path = entries.first()?.get("path")?.as_str()?;
    let (id, dir) = path.split_once(['/', '\\'])?;
    let suffix = dir.strip_prefix(version)?.strip_prefix('_')?;
    if id != ID || suffix.is_empty() || !suffix.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    entries
        .iter()
        .all(|e| {
            e["location"] == 1
                && e["from_webstore"] == true
                && e["path"] == path
                && e.get("disable_reasons").is_none_or(|r| r == 0 || r.as_array().is_some_and(Vec::is_empty))
                && e.get("state").is_none_or(|state| state == 1)
        })
        .then_some(dir)
}

fn matches_package(files: &extension_files::Files, package: &Value) -> bool {
    let Some(raw) = files.contents.get("manifest.json") else {
        return false;
    };
    let Ok(mut manifest) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let Some(map) = manifest.as_object_mut() else {
        return false;
    };
    let key = PUBLIC.lines().filter(|s| !s.starts_with("-----")).collect::<String>();
    if bridge::extension_id(&key).as_deref() != Some(ID)
        || map.remove("key") != Some(Value::String(key))
        || map.remove("update_url").is_some_and(|v| v != "https://clients2.google.com/service/update2/crx")
        || manifest != package["manifest"]
    {
        return false;
    }
    let Some(expected) = package["files"].as_object() else {
        return false;
    };
    // Chrome re-encodes the icons and writes its own verification metadata. No other extra
    // files or substitutions are accepted, including an installer-written profile.json.
    expected.iter().all(|(name, hash)| {
        files.sha256.get(name).is_some_and(|actual| {
            hash.as_str() == Some(actual)
                || (name.starts_with("icons/")
                    && Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
                    && files.contents.get(name).is_some_and(|b| b.starts_with(b"\x89PNG\r\n\x1a\n")))
        })
    }) && files.sha256.keys().all(|name| {
        expected.contains_key(name)
            || matches!(
                name.as_str(),
                "manifest.json" | "_metadata/verified_contents.json" | "_metadata/computed_hashes.json"
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn store_identity_and_origin_are_distinct() {
        assert_ne!(route(true), route(false));
        assert_ne!(id(true), id(false));
        assert_eq!(id(false), bridge::EXTENSION_ID.as_str());
        let key = PUBLIC.lines().filter(|line| !line.starts_with("-----")).collect::<String>();
        assert_eq!(bridge::extension_id(&key).as_deref(), Some(id(true)));
    }

    #[test]
    fn rejects_unpacked_lookalikes_and_conflicting_preferences() {
        let path = format!("{ID}/0.6.11_0");
        let valid = json!({"path":path,"location":1,"from_webstore":true});
        for invalid in [
            json!({"location":4}),
            json!({"from_webstore":false}),
            json!({"disable_reasons":[1]}),
            json!({"path":format!("{ID}/0.6.11_0/../bad")}),
            json!({"path":format!("{ID}/0.6.12_0")}),
            json!({"path":format!("/tmp/{ID}/0.6.11_0")}),
            json!({"path":"wrong/0.6.11_0"}),
        ] {
            let mut other = valid.clone();
            other.as_object_mut().unwrap().extend(invalid.as_object().unwrap().clone());
            assert!(installation(&[valid.clone(), other], "0.6.11").is_none());
        }
    }

    #[test]
    fn store_requires_one_profile_and_the_pinned_files() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let profile = root.join("Default");
        let mut pin: Value = serde_json::from_str(PACKAGE).unwrap();
        let version = pin["manifest"]["version"].as_str().unwrap();
        let path = format!("{ID}/{version}_0");
        let dir = profile.join("Extensions").join(ID).join(format!("{version}_0"));
        fs::create_dir_all(&dir).unwrap();
        let mut manifest = pin["manifest"].clone();
        manifest["key"] = json!(PUBLIC.lines().filter(|line| !line.starts_with("-----")).collect::<String>());
        manifest["update_url"] = json!("https://clients2.google.com/service/update2/crx");
        fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
        fs::write(dir.join("background.js"), "test worker").unwrap();
        let prefs = json!({"extensions":{"settings":{(ID):{"location":1,"from_webstore":true,"path":path}}}});
        fs::write(profile.join("Secure Preferences"), prefs.to_string()).unwrap();
        assert_ne!(check(root, "Default"), ProfileCheck::Ok);
        let mut hashes = extension_files::hashes(&dir).unwrap();
        hashes.remove("manifest.json");
        pin["files"] = json!(hashes);
        let result = || verify(root, "Default", &pin.to_string()).unwrap();
        assert_eq!(result(), ProfileCheck::Ok);
        let mut windows = prefs.clone();
        windows["extensions"]["settings"][ID]["path"] = json!(path.replace('/', "\\"));
        fs::write(profile.join("Secure Preferences"), windows.to_string()).unwrap();
        assert_eq!(result(), ProfileCheck::Ok);
        let other = root.join("Profile 1");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("Preferences"), prefs.to_string()).unwrap();
        assert_ne!(result(), ProfileCheck::Ok);
        fs::remove_file(other.join("Preferences")).unwrap();
        fs::write(dir.join("profile.json"), "{}").unwrap();
        assert_ne!(result(), ProfileCheck::Ok);
        fs::remove_file(dir.join("profile.json")).unwrap();
        assert_eq!(result(), ProfileCheck::Ok);
        fs::write(dir.join("background.js"), "replacement").unwrap();
        assert_ne!(result(), ProfileCheck::Ok);
    }
}
