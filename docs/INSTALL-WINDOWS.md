# Installing phantab on Windows (no admin)

For a Windows PC where you install from the release bundle instead of building from source.
Everything below runs as you: no admin, nothing outside your user folder and HKCU.
`docs/SECURITY-AUDIT-2026-11.md` says what a security audit found, what stays open, and which
settings it recommends.

## Guided setup for Windows x64

Open Chrome once and have Claude Code or Codex ready. Download **Phantab-Setup.exe** from the
[latest release](https://github.com/Mmore35/phantab/releases/latest). If it is missing, use the ZIP
instructions below. Setup is unsigned. Check the download against the release page as in section 1,
using the filename Phantab-Setup.exe. If your organization blocks it, ask your administrator.

1. Open Setup and choose your usual Chrome profile. Agents can act as you on signed-in sites.
   Setup registers the native host for your Windows user, configures Claude Code and adds Codex
   if its config already exists. The embedded installer checks the files before installing them.
   Tick **I use several Chrome profiles** only if agents should work in more than one: you then load
   the extension by hand in each.
2. Click **Open the Chrome Web Store**, then **Add to Chrome** and **Add extension** in that profile. With
   several profiles, Setup shows the folder to load at `chrome://extensions` instead. Choose **Check connection** to run the local
   `doctor` check. Setup reports a disconnected, stale or unverified bridge and checks the standard
   Claude Code and Codex entries. Custom entries may work even if Setup cannot recognize them.
   If installation verification fails, use the verified ZIP in section 3 to reinstall, then choose **Check again**.
3. Restart your agent, send the sample request and check for both a Phantab tool call and the
   title **Example Domain**. Click **It worked** for example tasks. Setup cannot see your chat.

Keep Setup to reopen Control Center (0.6.11 opens the Chrome step directly). **Refresh** checks the
bound Chrome profile, service version, active page count and standard agent registrations. Registrations
do not prove a client is running. Guardrails and developer tools show saved settings. **Update Phantab**
runs the verified updater after confirmation and needs a signed-in GitHub CLI. See section 5 for details
and section 3 for removal. Reopening Setup preserves the existing Chrome binding.

### Optional Bitwarden setup

On a standard Claude Code installation without providers, download the official standalone
[Bitwarden CLI](https://bitwarden.com/help/cli/). In **Password managers**, choose **bw.exe** and
confirm its path. This refreshes Claude Code registration. Choose **Connect Bitwarden**, check the
path again and complete sign-in yourself in the separate console. Keep credentials out of agent chats.
Restart the service when idle and check the status again. Trusted agents can request matching logins.
For custom configurations, changed executables or additional providers, follow the [provider guide](VAULTS.md).

Bitwarden's Chrome extension can stay as it is. When its menu opens in an agent's page, Chrome disconnects
Phantab, which connects again by itself in about half a second. To avoid that pause, turn off **Show autofill
suggestions on form fields** in the extension's autofill settings; you then lose that menu on your own pages too.

## 1. Get the zip
You need `phantab-windows-x64-bundle.zip` (about 7 MB) and its hash. Both are on each release's page
on GitHub (`Mmore35/phantab` → Releases): the page lists a `sha256:` value beside each file. Write
that value down from the page itself. If the PC cannot reach GitHub, download on another computer
(a Mac: `docs/INSTALL-MAC.md`), then move the zip over, by a cloud drive or a USB stick. Not by
email: mail filters drop a zip that holds an `.exe`.

Check it is the file that was released (PowerShell, in the folder you saved it to). This should print
the `sha256:` value from the release page:
`(Get-FileHash .\phantab-windows-x64-bundle.zip).Hash.ToLower()`
Take the value to compare from the release page, or from the person who released it, in a message of
its own. A `.sha256` file that travelled with the zip, and the `SHA256SUMS.txt` inside it, only show
the copy is whole: whoever could change the zip on the way could change them too. Everything the
install checks after this rests on this one comparison. If the zip came from someone else or a shared
drive, do the comparison yourself.
Then right-click → **Extract All**, anywhere in your user folder (Downloads is fine).

## 2. Check first (optional)
`powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -CheckOnly`, run in the extracted
`phantab-windows-x64` folder, checks every file's hash and that Windows lets an unsigned program run
from there and from `%LOCALAPPDATA%` the way Chrome starts phantab, installs nothing, and on a refusal
says what blocked the run and prints the SHA-256 hashes an allow rule needs (`-SkipCheck` on the install
skips the test program; it cannot help when Windows refuses `phantab.exe` itself, and the check then
says so).

## 3. Install: three steps
1. Open PowerShell in the extracted `phantab-windows-x64` folder (type `powershell` in Explorer's
   address bar) and run `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1`. It lists
   your Chrome profiles and binds the one you used last (on a re-run, the one it is already bound to).
   If that's the wrong one, add `-ChromeProfile "Profile 1"`. Add `-DevTools` to turn on the developer
   tools (§ 4).
2. In that Chrome profile: open the Chrome Web Store link the script prints → **Add to Chrome** →
   **Add extension**.
3. Quit and reopen Claude Code. Ask it to *open example.com with phantab and read the title*.

The Store extension works in that one profile. For several profiles, add `-BridgeSource unpacked` in step 1,
and in step 2 use `chrome://extensions` → **Developer mode** on → **Load unpacked** → pick
`%LOCALAPPDATA%\phantab\extension` (paste it into the folder box). An install that is already there keeps
its extension unless you add `-BridgeSource`; do that while no agent page is open, then remove the other
extension. If you removed phantab earlier and install it anew, first
remove an old unpacked copy at `chrome://extensions`: phantab accepts one of the two, not both.

**No-script install**, when PowerShell refuses scripts (`running scripts is disabled` or `is not
digitally signed`). This path skips the script's check of every file, so the zip's hash in step 1 is
the only check: do not skip it. Run in the folder (the `Set-Content` line only if
`%USERPROFILE%\.claude.json` doesn't exist yet). The profile is a folder name in
`%LOCALAPPDATA%\Google\Chrome\User Data`: `Default`, `Profile 1`, …
```
'{}' | Set-Content -Encoding Ascii "$env:USERPROFILE\.claude.json"
.\phantab.exe install --claude-config "$env:USERPROFILE\.claude.json" --profile "Default"
```
Add `--dev-tools` to that line for the developer tools.

**Update:** `phantab update` does it for you, pages kept (§ 5). By hand: quit Claude Code, unzip the new
bundle, run step 1 again (it keeps your profile), then click the reload button of an unpacked extension
(Chrome updates the Store one itself). A phantab
service still running the old build is stopped, so it starts again as the new one; if it still has pages,
the install says so: run `phantab shutdown` once they are drained. Until then the agent's
`browser_status` shows `serviceStale`. To see which build runs: `phantab --version` names the installed
one, `phantab status` the service's `version`, and the extension's details page in `chrome://extensions`
its own. **Undo:** first remove the extension in Chrome and quit Claude Code, then
`.\install.ps1 -Uninstall -RemoveFiles`. If it stops partway, run the same line again.
Saved logins through Bitwarden are a separate, later step (`docs/BITWARDEN.md`).

## 4. Developer tools (`-DevTools`)
`install.ps1 -DevTools` (on a Mac `bash install.sh --dev-tools`; without the script
`phantab install --dev-tools`) writes one setting to `%LOCALAPPDATA%\phantab\config.json` and keeps
every other one there:

```json
{ "profileDirectory": "Default", "devTools": true }
```

**`devTools`** turns on the developer tools: `browser_evaluate` (a script in the page),
`browser_console`, `browser_network`, `browser_emulate` (CPU, network, location, user agent and more
for one page) and `browser_trace` (a performance trace and its numbers). `docs/GUARDRAILS.md`
§ Developer tools says what each can reach.

A later install without `-DevTools`, an update for instance, keeps it. To turn it off, set it to
`false` in `config.json`. The phantab service reads it when it starts and keeps running after Claude
Code closes, so after a change restart only the phantab service, once its pages are drained (never
close Chrome), then quit and reopen Claude Code. Install says so when it turns the setting on.

**Check it:** the agent's tool list has the five developer tools after the others. After an update,
reload an unpacked extension at `chrome://extensions`, or it does not relay the developer tools.

**Chrome DevTools MCP beside it.** Phantab leaves out some of what Chrome DevTools MCP has: insight
analysis of a trace, Lighthouse audits, a screencast and logpoints (`docs/COMING-FROM-DEVTOOLS-MCP.md`
has the whole list and what replaces the rest). For those, keep Chrome DevTools MCP as a second MCP
entry. It starts and drives its own Chrome, with its own profile and none of your sign-ins, so the two
do not share pages.

## 5. Updating (`phantab update`)
`phantab update` installs the latest release when it is newer than yours, without closing a page. It
needs the [GitHub CLI](https://cli.github.com/) (`gh`) 2.68 or later, signed in once with
`gh auth login`. An install from before `phantab update` existed is updated by hand once (§ 3). Run it
from the installed copy:

```
& "$env:LOCALAPPDATA\phantab\bin\phantab.exe" update
```

Before it installs anything it checks the bundle three ways: against GitHub's own digest of the file,
against the `.sha256` beside it, and with `gh attestation verify`, which proves the zip was built on a
GitHub-hosted runner by this repository's `release.yml`, as that file was at the release's tag (so you
trust whoever can push a tag there: `docs/THREAT-MODEL.md` R24). It then checks
every file against `SHA256SUMS.txt`, and installs with the bundle's own `phantab install` and the same
settings as your last install (the profile, the client configs, `-DevTools`). The running phantab
service then hands its pages over to the new build (`docs/ARCHITECTURE.md` § Handover): each agent keeps
its page, its tabs and its hidden windows. An unpacked extension picks up its new files by itself once it holds
no page; until then, or if it does not, click its reload button at `chrome://extensions`.

It prints one line of JSON, `state` first:

| `state` | Meaning | Exit |
|---|---|---|
| `current` | Nothing newer; `installed` and `latest` say which. | 0 |
| `updated` | `from` → `to` installed, and the service moved onto it (or none was running). | 0 |
| `pending` | Installed, but the running service refused to hand over for now (`reason`: a sign-in, a trace, a call running…). Run it again later; the next run completes it. | 0 |
| `skipped` | Nothing done: the latest release failed here three times, so it is left alone until a newer one is published; or another update is running. | 0 |
| `error` | Nothing changed, or what changed was put back (`reason` says which), except when `reason` says putting it back failed too: see below. | 1 |

A failed install puts your previous version back at once, with the same settings. If the PC stops
partway (a crash, a power cut), the next run puts it back first. Only one update runs at a time.
`phantab update --health` waits up to 30 s for the running service to be the installed build, then up
to 150 s more for every connected bridge while the service reloads it, and prints one JSON object:
`state`, `reason`, each Chrome profile's `bridgeUpdate` under `bridges`, and every running piece under
`pieces`, each with its own `state`. A reloaded bridge counts only once its new worker connects and
names the installed build.

- `pieces.service`: `{state, version, pid, started}`, `current` on the installed build, `stale` on
  another (with no version when it cannot be talked to), `notRunning` when none runs, `notAnswering`
  when it stopped answering during the check.
- `pieces.bridges`: each Chrome profile's `bridgeUpdate`, as under `bridges`.
- `pieces.mcp`: each agent's phantab process (one per open agent chat) that has checked in with the
  service in the last 75 s: `{state, version, pid, started, client}`, `current` or `stale`, with
  `client` the agent app and its version when the process said them (since 0.6.17). A process from
  before 0.6.15 says no version and is `stale`. A stale one keeps working and changes no `state`; its
  `moves` says how it gets to the new build: `switching` (it switches by itself), `restart` (restart
  that chat's agent once), or `unknown` (the running service is too old to say). A chat opened under
  0.6.17 or later usually switches within about a minute and then counts as `current`. A failed
  switch leaves the chat working on its old build with `moves` set to `restart`. The service's
  `status` gives the reason under `mcp[].switch`. A back that hears of a failure retries ten minutes
  later. If it keeps reporting the same pending switch for about six minutes without a result, the
  service reports `timeout` and health also recommends a restart. `reason` counts the connections
  and names each by agent app and pid. Just after
  the service starts, the check waits up to 35 s for the processes it already knows of to check in
  (an agent chat closed in the ten minutes before an update is among them, so the check can take the
  full 35 s then).

| `state` | Meaning | Exit |
|---|---|---|
| `current` | The service and connected unpacked bridges run the installed build. A connected Chrome Web Store bridge runs the Store version phantab knows or a newer one, which can differ from the service version. The check allows 30 s after the service starts for bridges to connect. A profile with no Chrome open is checked when it next connects (`deferred`). | 0 |
| `notRunning` | No service runs. Its next start is the installed build, but nothing running proves it yet. | 0 |
| `pending` | A reload the service makes by itself has not happened yet: an agent page is open in that profile, the reload is under way, or its Chrome closed first. Run it again later. | 0 |
| `error` | The service runs another build or a bridge needs help to run its expected version. The Store worker may run older code than its installed version. For an unpacked bridge, the reload page did not open, the bridge did not reload or came back on old code, Developer mode is off or cannot be read, or its files are of another version. `reason` names the profile and says what to do. | 1 |

- **What counts toward the three failures.** The release's checks and its install: a file that is not
  what GitHub, the `.sha256` or `SHA256SUMS.txt` say, a zip holding more than its folder, or an install
  that fails (whatever the cause, a full disk included) or installs another version than its tag. A failure of `gh` itself, of the attestation
  check (an older `gh`, no network), or of reading your install changes nothing and is not counted; the
  next run tries again. To try a skipped release again, delete
  `%LOCALAPPDATA%\phantab\updates\failures.json`.
- **A changed install.** If the installed `phantab.exe` or extension is not what the last install wrote
  (`phantab doctor` names it), the update refuses before it changes anything: there would be no clean
  copy to put back. Reinstall by hand (§ 3), then update.
- **When putting it back fails too.** Rare: the new install and the old one both failed, for something
  outside them (a client config that cannot be written, Chrome moved). The install may be half done, and
  every later run stops at the same error until you run `phantab install` from a release bundle by hand
  and then delete `%LOCALAPPDATA%\phantab\updates\transaction.json`.

It follows `Mmore35/phantab`. A fork can name its own in `%LOCALAPPDATA%\phantab\config.json`,
`"updateRepository": "owner/name"`, spelled in the same upper and lower case as on GitHub; that
repository's releases must come from its own copy of `.github/workflows/release.yml`. Otherwise the
attestation check refuses every release.

**Waiting for a release to age.** A daily job can run this PowerShell script as the installed user
with a signed-in `gh`. The scheduler decides where to send warnings. Read stdout even on exit 1.

```powershell
$line = & "$env:LOCALAPPDATA\phantab\bin\phantab.exe" update --min-age 48h
$status = $LASTEXITCODE
$result = $line | ConvertFrom-Json
if ($result.code -eq 'execution_blocked' -and $result.firstOccurrence) {
    Write-Warning $result.reason
}
$line
exit $status
```

Use a positive whole number of hours. At exactly 48 hours a release qualifies. With a six-hour-old
latest and a 50-hour-old previous version, the previous version wins if it is an upgrade. Phantab
uses GitHub's clock and the latest of publication, platform zip upload and checksum upload. Replacing
either file restarts the wait. This delays security fixes too. Omit the option to follow GitHub's
latest release immediately. Run `--health` separately.

The age-filtered command adds a stable `code`. On selection, `latest` is the highest stable tag and
`selected` the chosen upgrade. It never tries an older version after a failure.

| Code | State and exit | What to do |
|---|---|---|
| `up_to_date`, `installed` | current or updated, 0 | No further install needed. |
| `waiting_for_age` | skipped, 0 | Check again at or after `nextEligibleAt` (UTC). |
| `waiting_for_idle`, `handover_deferred` | pending, 0 | A browser activity or another handover issue remains. Retry later, even when no newer release qualifies. |
| `update_in_progress`, `quarantined` | skipped, 0 | Another run holds the lock or the release failed three times. |
| `execution_blocked` | error, 1 | Alert only on `firstOccurrence: true`. The existing install is kept or restored. |
| `recovery_required`, `check_failed` | error, 1 | Read `reason`. Resolve a failed rollback before updating again. |

When the OS refuses to launch the verified installer, age-filtered runs remember its zip digest
per repository and platform in `updates/blocked.json`. They report the same block without downloading
or launching it again. This does not count toward the three failures. A different digest gets a
fresh attempt. After resolving the restriction, run `phantab update --min-age 48h --retry-blocked`.
This retries once with all age and verification checks intact. The updater cannot detect policy
changes automatically. It never bypasses OS policy. A blocked or quarantined build still lets
the service finish a previous handover to the installed version. When that handover completes or
is deferred, its result appears under `handover` alongside the original block or quarantine.

**On a schedule.** It does nothing while you are up to date, so any scheduler can run it, for instance
Task Scheduler, once a day, set up from PowerShell:

```powershell
$action = New-ScheduledTaskAction -Execute "$env:LOCALAPPDATA\phantab\bin\phantab.exe" -Argument update
$trigger = New-ScheduledTaskTrigger -Daily -At 9am
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
Register-ScheduledTask -TaskName "phantab update" -Action $action -Trigger $trigger -Settings $settings
```

(The same with `schtasks /TR` needs its inner quotes escaped one way in cmd.exe and another in
PowerShell; the cmdlets take the program and its argument apart, so nothing is quoted.
`-StartWhenAvailable` runs a day's update missed while the PC was off once it is on again.)

Task Scheduler keeps only the exit code; a console window shows while it runs. To keep the JSON, run
it from a script of yours that saves the output. `gh` must be signed in for the user the task runs as.
The manual update in § 3 still works, and is the way for a release that has no attestation (one
made by hand).
