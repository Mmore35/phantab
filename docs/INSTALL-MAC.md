# phantab on a Mac (Apple silicon, no admin)

For a Mac where you can't build from source. Everything runs as you: no admin, no sudo, nothing outside
your home folder. (Windows: `docs/INSTALL-WINDOWS.md`.)

## Guided setup in Finder

When the release includes `Phantab-Setup-macos-arm64.zip`, check its SHA-256 as below using that
filename. Unzip it and open **Phantab Setup** on an Apple silicon Mac running macOS 12 or newer.
This build has no Developer ID or notarization. If macOS blocks it, check your device policy first.
Select a profile, install, then choose **Open Chrome Web Store** and click **Add to Chrome** and **Add
extension** in that profile. If you ticked **I use several Chrome profiles**, use **Copy Chrome address**
and **Copy folder** to load the extension by hand instead. Choose **Check connection**, restart your agent and use **First task**.
Reopening Setup keeps your profile. The app bundles the same installer as the manual ZIP.
Use the manual ZIP below for removal or advanced options.

## 1. Get the zip
`phantab-macos-arm64-bundle.zip`, from the release's page on GitHub (`Mmore35/phantab` → Releases).
The page lists a `sha256:` value beside each file. Check you have the file that was released, in
Terminal in the folder you saved it to. It should print that value:
`shasum -a 256 phantab-macos-arm64-bundle.zip`
Take the value to compare from the release page, or from the person who released it, in a message of
its own. A `.sha256` file that travelled with the zip only shows the copy is whole
(`docs/INSTALL-WINDOWS.md` § 1).
Double-click the zip to unpack it (Downloads is fine).

## 2. Install
In Terminal, in the unpacked `phantab-macos-arm64` folder:
```
bash install.sh --check-only     # optional: checks the files and that macOS lets phantab run
bash install.sh
```
It checks every file's hash, clears the downloaded-file mark so macOS lets the unsigned phantab run,
lists your Chrome profiles and binds the one you used last (on a re-run, the one it is already bound to;
`--profile "Profile 1"` picks another). `bash install.sh --dev-tools` also turns on the developer tools
(`docs/INSTALL-WINDOWS.md` § 4). Then:
1. In that Chrome profile: open the Chrome Web Store link the script prints → **Add to Chrome** →
   **Add extension**.
2. Quit and reopen Claude Code. Ask it to *open example.com with phantab and read the title*.

The Store extension works in that one profile. For several profiles, install with
`bash install.sh --bridge-source unpacked`, and in step 1 use `chrome://extensions` → **Developer mode** on →
**Load unpacked** → in the picker press Cmd+Shift+G and paste
`~/Library/Application Support/phantab/extension`. An install that is already there keeps its extension
unless you add `--bridge-source`; do that while no agent page is open, then remove the other extension. If you removed phantab earlier and install it anew, first remove an old
unpacked copy at `chrome://extensions`: phantab accepts one of the two, not both.

If it says phantab does not run: a window saying the developer cannot be verified means
**System Settings → Privacy & Security → Open Anyway**, then run it again. A device policy
that forbids unsigned programs blocks it until phantab is allowed by its SHA-256 (in `SHA256SUMS.txt`).

**Update:** `~/Library/Application\ Support/phantab/bin/phantab update` does it for you, pages kept
(`docs/INSTALL-WINDOWS.md` § 5 says what it checks and prints; it needs `gh` 2.68 or later, signed in;
`cron` or `launchd` can run it on a schedule, with `PATH` set in the job to include `/opt/homebrew/bin`,
which neither has, or it finds no `gh`; the `updates` folder § 5 names is
`~/Library/Application Support/phantab/updates` here). An install from before `phantab update` existed is
updated by hand once, as below. By hand: quit Claude Code, unpack the new bundle, run `bash install.sh`
again (it keeps your profile), then click the reload button of an unpacked extension. A phantab service still running
the old build is stopped, so it starts again as the new one; if it still has pages, the install says so:
run `phantab shutdown` once they are drained. Until then the agent's `browser_status` shows
`serviceStale`. To see which build runs: `phantab --version` names the installed one, `phantab status`
the service's `version`, and the extension's details page in `chrome://extensions` its own. **Undo:**
remove the extension in Chrome, quit Claude Code, then `bash install.sh --uninstall --remove-files`. Each
new agent window shows for about a second before it minimizes (`docs/MAC.md`). Saved logins through
Bitwarden are a separate, later step (`docs/BITWARDEN.md`). Bitwarden's Chrome extension can stay as it is:
when its menu opens in an agent's page, Chrome disconnects Phantab, which connects again by itself in about
half a second. To avoid that pause, turn off **Show autofill suggestions on form fields** in the extension's
autofill settings; you then lose that menu on your own pages too.
