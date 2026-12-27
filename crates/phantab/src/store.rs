//! Chrome Web Store distribution, which a first install uses. The unpacked and store hosts never share an origin
//! or an upgrade route, including while an old service is still running (SR-15, SR-19).
use crate::{
    bridge::{self, ProfileCheck},
    extension_files, paths,
    store_signature::{signed_files, tree_hash},
    update::release::version as version_numbers,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const ID: &str = include_str!("../../../extension/store-id.txt").trim_ascii();
const PACKAGE: &str = include_str!("../../../onboarding/store-package.json");
/// Google's signature over the package, which Chrome keeps beside the files.
const SIGNATURES: &str = "_metadata/verified_contents.json";
const PUBLIC: &str = include_str!("../../../onboarding/store-public.txt");

/// The reviewed Store package ships independently of the desktop app. Its version is the oldest accepted.
static PINNED_VERSION: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
    let package: Value = serde_json::from_str(PACKAGE).ok()?;
    package["manifest"]["version"].as_str().map(str::to_owned)
});

/// The version the bridge's code must be of: the one its `manifest` names when that is newer than the pinned
/// one, as Chrome updates it by itself, else the pinned one. [`check`] looks at the files themselves.
pub(crate) fn expected_version(manifest: Option<&str>) -> Option<&str> {
    let pinned = PINNED_VERSION.as_deref()?;
    Some(manifest.filter(|m| version_numbers(m) > version_numbers(pinned)).unwrap_or(pinned))
}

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

/// A folder's or profile's name for a message, as a person sees it.
fn quoted(name: &str) -> String {
    format!("\"{}\"", name.chars().filter(|c| !c.is_control()).take(100).collect::<String>())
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
    // Any folder name install takes: Chrome's own `Default` and `Profile <n>` are not the only ones.
    if !paths::usual_profile_dir(folder) {
        return Ok(failed(
            "agents cannot use the configured profile. Choose another with phantab install --profile, then run phantab shutdown so the service reads it; never close Chrome.",
        ));
    }
    let (mut found, mut others) = (false, Vec::new());
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == folder {
            found = true;
        } else if entry.path().is_dir() && bridge::lists_extension(root, &name, ID) {
            others.push(name.into_owned());
        }
    }
    if !found {
        // Also a folder that is there under another spelling, which install corrects.
        return Ok(failed(&format!(
            "Chrome has no profile folder spelled {}. Run phantab install again (add --profile and another folder if that profile is gone), then phantab shutdown so the service reads it; never close Chrome.",
            quoted(folder)
        )));
    }
    let entries = bridge::settings(root, folder, ID);
    if !others.is_empty() {
        others.sort();
        let names = bridge::profile_names(root);
        let label = |folder: &str| match names.iter().find(|(f, _)| f == folder) {
            Some((_, name)) if name != folder => format!("{} (named {})", quoted(folder), quoted(name)),
            _ => quoted(folder),
        };
        let usual = label(folder);
        let others = others.iter().map(|other| label(other)).collect::<Vec<_>>().join(", ");
        return Ok(failed(&if entries.is_empty() {
            format!(
                "it is installed in Chrome profile folder {others}, but agents use {usual}. Remove it from {others}, at chrome://extensions, and add it in {usual}."
            )
        } else {
            format!(
                "it is also installed in Chrome profile folder {others}. Remove it there, at chrome://extensions, and keep it in {usual} only."
            )
        }));
    }
    if entries.is_empty() {
        return Ok(ProfileCheck::Failed {
            final_: false,
            error: "Chrome has not recorded the store bridge in this profile yet. Check again after installation.".into(),
        });
    }
    let package: Value = serde_json::from_str(pinned)?;
    let Some(pinned) = package["manifest"]["version"].as_str() else {
        return Ok(failed("unknown release."));
    };
    let Some((version_dir, version)) = installation(&entries, pinned) else {
        return Ok(failed(
            "its extension in the selected profile is turned off, or older than this phantab accepts. Check it in Chrome.",
        ));
    };
    let files = extension_files::store_files(root, &[folder, "Extensions", ID, version_dir])?;
    if !matches_package(&files, &package, version) {
        return Ok(failed(
            "the installed files differ from the reviewed package, or phantab is too old for them. Update Phantab.",
        ));
    }
    Ok(ProfileCheck::Ok)
}

// Chrome uses an internal installation (location 1) with a relative ID/version_revision path. Answers its
// folder and version. Never join a path from Preferences until both components match: the ID, and a
// version of digits and dots that is the pinned one or newer.
fn installation<'a>(entries: &'a [Value], pinned: &str) -> Option<(&'a str, &'a str)> {
    let path = entries.first()?.get("path")?.as_str()?;
    let (id, dir) = path.split_once(['/', '\\'])?;
    let (version, suffix) = dir.split_once('_')?;
    if id != ID || suffix.is_empty() || !suffix.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if version_numbers(version)? < version_numbers(pinned)? {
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
        .then_some((dir, version))
}

/// Whether `files` are the reviewed `package`, or a newer `version` of it that Google signed. A newer one has
/// the reviewed manifest but for its version, so a new permission needs a phantab that knows it.
fn matches_package(files: &extension_files::Files, package: &Value, version: &str) -> bool {
    let Some(raw) = files.contents.get("manifest.json") else {
        return false;
    };
    let Ok(mut manifest) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let Some(map) = manifest.as_object_mut() else {
        return false;
    };
    let mut reviewed = package["manifest"].clone();
    let pinned = reviewed["version"] == version;
    reviewed["version"] = version.into();
    let key = PUBLIC.lines().filter(|s| !s.starts_with("-----")).collect::<String>();
    if bridge::extension_id(&key).as_deref() != Some(ID)
        || map.remove("key") != Some(Value::String(key))
        || map.remove("update_url").is_some_and(|v| v != "https://clients2.google.com/service/update2/crx")
        || manifest != reviewed
    {
        return false;
    }
    // Each file but the manifest, which Chrome rewrites, with the hash it must have.
    let expected: Option<BTreeMap<String, String>> = if pinned {
        serde_json::from_value(package["files"].clone()).ok()
    } else {
        files.contents.get(SIGNATURES).and_then(|raw| signed_files(raw, ID, version)).map(|mut signed| {
            signed.remove("manifest.json");
            signed
        })
    };
    let Some(expected) = expected.filter(|e| e.contains_key("background.js")) else {
        return false;
    };
    let hash = |name: &str| {
        if pinned { files.sha256.get(name).cloned() } else { files.contents.get(name).map(|b| tree_hash(b)) }
    };
    // Chrome re-encodes the icons and writes its own verification metadata. No other extra
    // files or substitutions are accepted, including an installer-written profile.json.
    expected.iter().all(|(name, expected)| {
        hash(name).is_some_and(|actual| {
            actual == *expected
                || (name.starts_with("icons/")
                    && Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
                    && files.contents.get(name).is_some_and(|b| b.starts_with(b"\x89PNG\r\n\x1a\n")))
        })
    }) && files.sha256.keys().all(|name| {
        expected.contains_key(name)
            || matches!(name.as_str(), "manifest.json" | SIGNATURES | "_metadata/computed_hashes.json")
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
            json!({"path":format!("{ID}/0.6.10_0")}),
            json!({"path":format!("/tmp/{ID}/0.6.11_0")}),
            json!({"path":"wrong/0.6.11_0"}),
        ] {
            let mut other = valid.clone();
            other.as_object_mut().unwrap().extend(invalid.as_object().unwrap().clone());
            assert!(installation(&[valid.clone(), other], "0.6.11").is_none());
        }
        let at = |dir: &str| json!({"path":format!("{ID}\\{dir}"),"location":1,"from_webstore":true});
        for (dir, version) in [("0.6.11_0", "0.6.11"), ("0.6.12_0", "0.6.12"), ("0.10.0_12", "0.10.0")] {
            assert_eq!(installation(&[at(dir)], "0.6.11"), Some((dir, version)));
        }
        for dir in [
            "0.6.10_0",
            "0.6.9_0",
            "0.6_0",
            "0.6.12",
            "0.6.12_",
            "0.6.12_0_0",
            "0.6.12.1_0",
            "..\\0.6.12_0",
            "0.6.+12_0",
            "0.6.12_0\\..",
            "_0",
            "0.6._0",
        ] {
            assert_eq!(installation(&[at(dir)], "0.6.11"), None, "{dir}");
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
        let ProfileCheck::Failed { final_: true, error } = result() else { panic!("a second profile") };
        assert!(error.contains(r#"in Chrome profile folder "Profile 1". Remove it there"#), "{error}");
        fs::write(root.join("Local State"), r#"{"profile":{"info_cache":{"Profile 1":{"name":"Home"}}}}"#)
            .unwrap();
        let ProfileCheck::Failed { final_: true, error } = result() else { panic!("a second profile") };
        assert!(
            error.contains(r#""Profile 1" (named "Home")"#) && error.contains(r#"in "Default" only"#),
            "{error}"
        );
        // What Chrome leaves once the owner removed it there, as the error asks. A record with anything in
        // it still counts, also without its folder.
        let record = |record: Value| {
            let prefs = json!({"extensions":{"settings":{(ID):record}}});
            fs::write(other.join("Preferences"), prefs.to_string()).unwrap();
        };
        record(json!({}));
        assert_eq!(result(), ProfileCheck::Ok);
        record(json!({"location":1}));
        assert!(matches!(result(), ProfileCheck::Failed { final_: true, .. }));
        fs::remove_file(other.join("Preferences")).unwrap();
        fs::write(dir.join("profile.json"), "{}").unwrap();
        assert_ne!(result(), ProfileCheck::Ok);
        fs::remove_file(dir.join("profile.json")).unwrap();
        assert_eq!(result(), ProfileCheck::Ok);
        fs::write(dir.join("background.js"), "replacement").unwrap();
        assert_ne!(result(), ProfileCheck::Ok);
    }

    /// Chrome started with `--profile-directory=Work Stuff` makes a profile in that folder, and install binds it.
    #[test]
    fn the_usual_profile_may_have_a_folder_name_of_its_own() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut pin: Value = serde_json::from_str(PACKAGE).unwrap();
        let version = pin["manifest"]["version"].as_str().unwrap().to_owned();
        let install = |folder: &str| {
            let dir = root.join(folder).join("Extensions").join(ID).join(format!("{version}_0"));
            fs::create_dir_all(&dir).unwrap();
            let mut manifest = pin["manifest"].clone();
            manifest["key"] = json!(PUBLIC.lines().filter(|l| !l.starts_with("-----")).collect::<String>());
            fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
            fs::write(dir.join("background.js"), "test worker").unwrap();
            let entry = json!({"location":1,"from_webstore":true,"path":format!("{ID}/{version}_0")});
            let prefs = json!({"extensions":{"settings":{(ID):entry}}});
            fs::write(root.join(folder).join("Preferences"), prefs.to_string()).unwrap();
            dir
        };
        let mut hashes = extension_files::hashes(&install("Work Stuff")).unwrap();
        hashes.remove("manifest.json");
        pin["files"] = json!(hashes);
        let result = |folder: &str| verify(root, folder, &pin.to_string()).unwrap();
        assert_eq!(result("Work Stuff"), ProfileCheck::Ok);
        for folder in ["", ".", "../Work Stuff", "Work Stuff/", "Guest Profile", "System Profile"] {
            assert_ne!(result(folder), ProfileCheck::Ok, "{folder:?}");
        }
        let error = |folder: &str| match result(folder) {
            ProfileCheck::Failed { final_: true, error } => error,
            other => panic!("{folder}: {other:?}"),
        };
        // Another spelling of the folder is refused, never answered with advice to remove the right copy.
        let spelled = error("work stuff");
        assert!(spelled.contains(r#"no profile folder spelled "work stuff""#), "{spelled}");
        assert!(!spelled.contains("Remove") && spelled.contains("then phantab shutdown"), "{spelled}");
        // The bridge in the wrong profile only.
        fs::create_dir(root.join("Zoe\u{308} \u{2764}\u{fe0f}")).unwrap();
        let wrong = error("Zoe\u{308} \u{2764}\u{fe0f}");
        assert!(
            wrong.contains("installed in Chrome profile folder \"Work Stuff\", but agents use \"Zoe\u{308} \u{2764}\u{fe0f}\"."),
            "{wrong}"
        );
        assert!(wrong.contains("Remove it from \"Work Stuff\""), "{wrong}");
    }

    /// The real 0.6.11 package is the newer version of a pin of 0.6.10.
    #[test]
    fn a_newer_version_needs_googles_signature_and_the_reviewed_manifest() {
        let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/store-0.6.11");
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let set = |dir: &Path, field: &str, value: Value| {
            let path = dir.join("manifest.json");
            let mut manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            manifest[field] = value;
            fs::write(path, manifest.to_string()).unwrap();
        };
        let install = |version: &str| {
            let dir = root.join("Default/Extensions").join(ID).join(format!("{version}_0"));
            let _ = fs::remove_dir_all(&dir);
            for (name, bytes) in extension_files::read(&real).unwrap().contents {
                let path = dir.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
            // As Chrome does when it installs a package.
            set(&dir, "key", json!(PUBLIC.lines().filter(|l| !l.starts_with("-----")).collect::<String>()));
            let entry = json!({"location":1,"from_webstore":true,"path":format!("{ID}/{version}_0")});
            let prefs = json!({"extensions":{"settings":{(ID):entry}}});
            fs::write(root.join("Default/Preferences"), prefs.to_string()).unwrap();
            dir
        };
        let mut pin: Value = serde_json::from_str(PACKAGE).unwrap();
        pin["manifest"]["version"] = json!("0.6.10");
        pin["files"] = json!({ "background.js": "of the older version" });
        let result = || verify(root, "Default", &pin.to_string()).unwrap();

        let dir = install("0.6.11");
        assert_eq!(result(), ProfileCheck::Ok);
        fs::write(dir.join("icons/icon-16.png"), b"\x89PNG\r\n\x1a\nas Chrome encodes it").unwrap();
        fs::write(dir.join("_metadata/computed_hashes.json"), "{}").unwrap();
        assert_eq!(result(), ProfileCheck::Ok, "what Chrome changes");

        let refused = |what: &str, change: &dyn Fn(&Path)| {
            let dir = install("0.6.11");
            change(&dir);
            assert_ne!(result(), ProfileCheck::Ok, "{what}");
        };
        refused("a changed file", &|d| fs::write(d.join("reload.js"), "replacement").unwrap());
        refused("a missing file", &|d| fs::remove_file(d.join("look-for.js")).unwrap());
        refused("an extra file", &|d| fs::write(d.join("extra.js"), "").unwrap());
        refused("an icon that is no picture", &|d| fs::write(d.join("icons/icon-16.png"), "x").unwrap());
        refused("no signature", &|d| fs::remove_file(d.join(SIGNATURES)).unwrap());
        refused("another permission", &|d| set(d, "permissions", json!(["debugger", "cookies"])));
        refused("another worker", &|d| set(d, "background", json!({"service_worker":"look-for.js"})));
        refused("a manifest of another version", &|d| set(d, "version", json!("0.6.12")));
        let dir = install("0.6.12");
        set(&dir, "version", json!("0.6.12"));
        assert_ne!(result(), ProfileCheck::Ok, "signed files under a version Google did not sign");
    }

    #[test]
    fn the_expected_code_is_the_installed_version_when_it_is_newer() {
        let pinned = PINNED_VERSION.as_deref().unwrap();
        for older in [None, Some("0.6.10"), Some(pinned), Some("9.9"), Some("new")] {
            assert_eq!(expected_version(older), Some(pinned));
        }
        assert_eq!(expected_version(Some("9.0.0")), Some("9.0.0"));
    }
}
