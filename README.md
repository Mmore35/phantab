# phantab

![phantab: Your agent keeps working. You keep browsing. A mint ghost checks off a list in one browser window while a cursor plays a record in another.](docs/images/phantab-banner.png)

**A fast, lightweight MCP browser server for AI agents, using your own signed-in Chrome.**

phantab lets AI agents use **your own signed-in Chrome**, in windows you never see. An agent opens a
page in a hidden Chrome window of your usual profile, so your logins come with it. When a page needs
you (a check, a passkey, a decision), you take it over, then hand it back.

**Get started** · [Windows setup](docs/INSTALL-WINDOWS.md) · [Mac installation](docs/INSTALL-MAC.md)

In builds with Control Center, reopen Windows Setup to check the Chrome profile, configured agents,
permissions and updates or connect Bitwarden. Apple silicon builds with Phantab Setup include a
native profile picker and connection check. The download page offers the ZIP when Setup is unavailable.

A new installation uses the extension from the Chrome Web Store, which works in one Chrome profile. To
use several, or your own build, load it by hand instead ([Another Chrome profile](#another-chrome-profile)).
Existing installations keep the extension they have.

It is one small native program, `phantab`, written in Rust, plus a Chrome extension. Any MCP client can
use it: Claude Code, Codex, or anything else that speaks the Model Context Protocol over stdio. Agents
use it to browse, read pages, fill forms, click through web apps and pull data from sites that need a
login. It runs on Windows and macOS. It is free and open source under the Apache License 2.0.

## The idea: user-agent parity
> **Your agent gets the browser you have, and you keep the browser your agent has.**

An agent that works for you should reach what you can reach, the way you reach it: your signed-in
Chrome profiles, the logins in your password manager, your two-step codes. And whatever it is doing,
you can see it, take it over and carry on from where it is. It is parity of access, not of knowledge:
the password manager types the password, and the agent gets back a status word, never the password.

Most browser tools start an agent in a clean browser, signed in to nothing. We measured what that
means for three tasks that start at a sign-in page. Measured on 2026-11-16 with phantab at main
`a511285`, Playwright MCP 0.0.85, Chrome DevTools MCP 1.13.0 and Claude Sonnet 5.5, on a local account
site with a stand-in password manager, five runs of each task per row:

| Tool | What the agent was told about the login | Tasks finished | Time | API cost | Password in the model's context |
|---|---|---|---|---|---|
| phantab | "My login for it is saved in my password manager." | **15 of 15** | **21.2 s** | **$0.026** | **never** |
| Playwright MCP | the same sentence | 0 of 15 | 22.6 s, to stop | $0.036 | never |
| Chrome DevTools MCP | the same sentence | 0 of 15 | 27.6 s, to stop | $0.050 | never |
| Playwright MCP | the email and password, pasted in | 15 of 15 | 31.6 s | $0.070 | in every run |
| Chrome DevTools MCP | the email and password, pasted in | 15 of 15 | 27.4 s | $0.068 | in every run |

Three more results from the same test, at the same versions:
- **A new account.** Asked to make an account and save its password, all three tools got the account
  made, 5 runs of 5. Only phantab saved the password in the password manager (5 of 5), and the model
  was never sent it. With the other two the model made the password up itself, and the only copy off
  the site was in the chat.
- **A browser that is already signed in.** Both other tools can attach to a Chrome you signed in by
  hand, so we ran them that way too. They shopped and filled a cart in every run, as phantab did. When
  the shop asked for the password again before taking an order, or the session had run out, they
  finished 0 of 20 runs; phantab finished 10 of 10.
- **A look-alike page.** Sent to a copy of the sign-in page at another address, the agents holding a
  pasted password typed it in, in 10 of 10 runs. phantab sent nothing in 5 of 5: the login is saved
  under the real site's address, so there was nothing to fill.

`docs/PARITY.md` has the whole idea, the full results and what the test does not show. `bench/parity/`
has the test and the recorded runs, so you can run it yourself.

## What makes it different
- **It is fast.** In the benchmark below, agents finished the same six browser tasks in about half
  the time they took with Chrome DevTools MCP, at well under half the cost.
- **It is light.** A single native binary (the Windows bundle is about 7 MB), no Node, Python or
  PowerShell at runtime. The service runs on two worker threads and starts on the first call.
- **Your logins just work.** The agent works in your real Chrome profile, through the extension and
  `chrome.debugger`, and in any other profile where you load the bridge once. There is no copied
  profile, no exported cookies and no remote-debugging port to leave open.
- **It stays out of your way.** Agent pages open in hidden windows. You keep using Chrome; nothing
  steals focus. The mint ghost in Chrome's toolbar shows `PT` while agents work. Click it to take
  back every tab at once.
  Chrome's "started debugging this browser" bar can be turned off at install (below).
- **It is cheap to run.** Every byte a tool returns costs your agent tokens, so phantab returns little:
  `browser_snapshot` gives the page as plain lines, not JSON (a link's target as `href=`), and on a
  repeat only what changed: a moved control at its new x,y, the controls gone named or, past 5,
  counted; `browser_act` runs several actions and the check after them in one call; page ids are shortened and
  unchanged fields left out. phantab never turns on Chrome's audit event stream, and turns on its
  network and console streams, most of a heavy page's protocol traffic, only for a page whose agent
  asks for them with the developer tools (below).
- **It knows when to stop.** Human checks are never answered for you, nor passkeys outside your vault:
  phantab shows you the page and waits. Optional guardrails ask for your confirmation before payments,
  password changes and deletions.
- **Passwords stay out of the conversation.** `browser_sign_in` fills a saved login from Bitwarden or
  your own provider command, and the agent never sees the password. `browser_sign_up` makes a new
  account's password, saves it in Bitwarden and types it in, unseen too.
- **Two-factor codes without a phone.** `browser_save_authenticator` reads the QR code of a site's
  two-factor setup page and keeps its key in the site's Bitwarden login, without telling the agent.
  From then on `browser_sign_in` fills that site's codes.

## Benchmark
Measured on 2026-11-14 on a Windows PC: six agent tasks on local test pages (read an article, look up
orders, sign up, sign in, use a single-page app, shop through several pages), each run five times by
Claude Code (`claude -p`, Claude Sonnet 5.5), one run at a time, each in a fresh Chrome. That is 30
runs per tool, and every run succeeded with both tools. The figures add up each task's median.

| Tool | Time for the six tasks | API cost for the six tasks |
|---|---|---|
| phantab (the code released as 0.5.0) | 50.6 s | $0.24 |
| Chrome DevTools MCP | 98.5 s | $0.55 |

That is about 1.95 times faster and 2.29 times cheaper on this set. Most of the difference is fewer
agent turns and fewer tokens per turn: an agent reads a page in one call, and several actions and the
check after them in another. The harness that ran these tasks is not in this repository yet, and
results move with the model and the API's latency on the day, so take them as one measurement.

## How it compares
Several open-source tools give an AI agent a browser. They differ mainly in which browser the agent
gets and what runs on your machine. As of November 2026:

- **Chrome DevTools MCP** (Google) is a Node.js server. By default it starts its own Chrome with a
  separate profile; it can also attach to your running Chrome over remote debugging, which you turn on
  in Chrome and approve when the server connects. It has DevTools features phantab does not, such as
  performance insight analysis, Lighthouse audits and screencasts. phantab's own developer tools (a
  page's console, its requests, running a script in it, emulation and performance traces) are off
  unless you turn them on, and never show your cookies. `docs/COMING-FROM-DEVTOOLS-MCP.md` maps each
  of its tools to phantab's.
- **Playwright MCP** (Microsoft) is a Node.js server built on Playwright. It starts its own browser by
  default, and with its bridge extension it can use tabs in your browser. It supports Chromium, Firefox
  and WebKit.
- **Browser MCP** and similar extension-based servers drive your own browser through an extension and
  a Node.js server, in your visible tabs.

phantab's own choices: one native binary with no runtime to install, agent pages in **hidden**
windows of your profile so you keep working, no debugging port, compact tool output to keep agent
turns short, and a human takes over for checks and passkeys. If you need a clean throwaway browser,
cross-browser testing or Lighthouse audits, one of the tools above is the better fit.

## Requirements
- **Google Chrome 125 or later.** The extension comes from the Chrome Web Store, or is
  loaded unpacked (Developer mode).
- **Windows 10 version 1709 or later (x64)**, or **macOS on Apple silicon (arm64)**.
- **An MCP client.** The installer writes Claude Code's and Codex's configs; any other stdio MCP client
  can be pointed at the binary (below).
- To build from source: the Rust toolchain named in `rust-toolchain.toml` (rustup installs it on the
  first build), and Node.js 22 or later for the extension.

## Install from a release
On Windows x64, look for **Phantab-Setup.exe** in the [latest release](https://github.com/Mmore35/phantab/releases/latest).
It walks you through choosing a Chrome profile, adding the extension and trying your first task.
Windows and Mac Setup also list profiles created with a custom folder such as `--profile-directory=Work`.
[Windows setup](docs/INSTALL-WINDOWS.md) covers verification and what changes on your PC.

After adding the extension, right-click the toolbar ghost and choose **Options** to check the local
connection and copy a first task. Windows Setup also checks the selected profile and standard agent
settings. See [onboarding](onboarding/README.md) to build the download page and store draft locally.

### Manual install (Mac, Windows or a release without Setup)
Each release on GitHub has a ready bundle with the binary, the built extension and an install script.
No Rust or Node needed, no admin rights; everything stays in your user folder.

1. Download the bundle for your OS from the release page, and check its SHA-256 against the value the
   page lists beside the file.
2. Run the install script from the unpacked folder:
   - Windows (`phantab-windows-x64-bundle.zip`): `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1`
   - macOS (`phantab-macos-arm64-bundle.zip`): `bash install.sh`

   It checks every file, binds the Chrome profile you used last (`-ChromeProfile` / `--profile` picks
   another), and adds phantab to `~/.claude.json` and to Codex's `~/.codex/config.toml` when that exists.
3. In that Chrome profile, open the Chrome Web Store link the script prints, click **Add to Chrome** and
   then **Add extension**. With `-BridgeSource unpacked` / `--bridge-source unpacked` in step 2, open
   `chrome://extensions` instead, turn on **Developer mode**, click **Load unpacked** and pick the
   extension folder the script names (`%LOCALAPPDATA%\phantab\extension` on Windows,
   `~/Library/Application Support/phantab/extension` on macOS).
4. Restart your agent and ask it to *open example.com with phantab and read the title*.

Step-by-step guides, including what the install says when Windows or macOS blocks an unsigned
program: `docs/INSTALL-WINDOWS.md` (Windows) and `docs/INSTALL-MAC.md` (macOS).

**Updating.** `phantab update` installs the latest release when it is newer, and the running service
hands its pages over to it, so no agent loses its page. It needs the GitHub CLI (`gh`), signed in, and
installs a bundle only after checking GitHub's digest, the `.sha256` and the release workflow's build
attestation. It prints one line of JSON (`current`, `updated`, `pending`, `skipped` or `error`), so you
can run it by hand or from any scheduler: `docs/INSTALL-WINDOWS.md` § 5. An install from before
`phantab update` existed is updated by hand once. An agent chat opened under 0.6.17 or later usually
moves to each new build within about a minute and keeps its pages. If the switch fails or stalls,
`phantab update --health` tells you which agent to restart. A chat opened earlier keeps working on
its old build until its agent restarts once.

## Install from source
```
cargo build --release --locked
cd extension && npm ci --ignore-scripts && npm run build && cd ..
target/release/phantab install --extension-dir extension/dist \
  --claude-config ~/.claude.json --codex-config ~/.codex/config.toml
```
Pass only the configs you have; each must already exist (an empty `{}` is fine for `.claude.json`).
The first install binds a Chrome profile: `--profile "Default"` (the folder name inside Chrome's user
data folder), with `--user-data-dir` and `--chrome` when Chrome is not in its usual place. Install
copies the binary to `<runtime>/bin` and the extension to `<runtime>/extension`; load that folder
unpacked as in step 3 above (`--extension-dir` on a first install picks the unpacked bridge). On Windows with the GNU toolchain, run `. scripts/dev-env.sh` (Git Bash)
first (`CONTRIBUTING.md`).

If a later install changes the usual Chrome profile or its user data folder, it stops the idle browser
service so the next start uses the new profile. If the service stays busy, install says why. Run
`phantab shutdown` once its pages are finished. Leave Chrome open. If the service is still starting
or install loses contact before confirming the restart, run the install again to check the service.

Other install flags: `--all-profiles on|off`, `--add-profile` / `--remove-profile` (below),
`--runtime <dir>`, `--server-name <name>` (the MCP entry's name, default `phantab`),
`--sign-in-provider <json array>`, `--quiet-debugging on|off`, `--extension-dir <dir>` and
`--uninstall`. `phantab install --help` lists them all.

### Chrome's debugging bar
Chrome shows a "started debugging this browser" bar while the bridge drives a tab. Install at a
terminal asks once, **Hide Chrome's debugging bar?** (Enter is yes), and keeps your answer;
`--quiet-debugging on|off` answers it without asking. The trade-off: with the bar hidden, every
extension that uses Chrome's debugger attaches silently, not only phantab's bridge.

A yes also keeps agent pages fast while your computer is busy. Chrome runs hidden pages at the lowest
priority, so during a build or a game each step on one could take many seconds. The second switch keeps
them at normal priority. It covers all of that Chrome, so your own background tabs are no longer held
back either.

Quiet debugging adds Chrome's `--silent-debugger-extension-api` and `--disable-renderer-backgrounding`
switches to the places your Chrome is started from, and nothing else:
- **Windows**: Chrome's sign-in entry in your Run key, your own Chrome shortcuts in the Start menu,
  the taskbar's pinned items and your Desktop (web apps you installed from Chrome included), and the
  command Windows opens your links, web pages and PDFs in Chrome with, as an entry for your account only
  (each checked again at every bridge connect). Shortcuts
  shared by every account on the PC (the all-users Start menu, the Public Desktop) and those on a
  OneDrive Desktop, which syncs to your other PCs, are named but never changed: phantab never changes
  another account's Chrome or another PC's shortcuts. A Chrome started from one of those shows the bar.
  A shortcut phantab may not write is named too, and left as it was. `off` takes the switches away
  again and names each shortcut that still has them, with how to take them off.
- **macOS**: a LaunchAgent, `~/Library/LaunchAgents/dev.phantab.chrome.plist`, that opens Chrome with
  the switches at each login, so a yes also means Chrome opens at login. Turn Chrome's own "open at login"
  off, or Chrome opens without them. macOS gives no way to add a switch to the Dock or Finder: a Chrome you
  quit and start again from there has the bar until your next login, or until `phantab chrome
  restart-quiet`.

The switches only count when Chrome starts, so a Chrome already open keeps the bar and the slow hidden
pages. `phantab status` says so, and `phantab chrome restart-quiet`, run by you in a terminal, closes
that Chrome the way a system restart does (its tabs saved) and opens it again with the switches it had,
these two and your tabs. It asks first, acts only on the Chrome phantab is set up for, and refuses while
agent pages are open. A Chrome with many tabs can take a minute or two to close: phantab opens it again
once it has. phantab never restarts Chrome on its own.

## Connect your agent
The installer adds an entry named `phantab` to the client configs you name, so the tools appear as
`mcp__phantab__browser_open`, `mcp__phantab__browser_snapshot` and so on. Restart the client after the
first install; later ones reach an open chat by themselves.

For any other MCP client, add a stdio server whose command is the installed binary and whose only
argument is `mcp`:
- Windows: `%LOCALAPPDATA%\phantab\bin\phantab.exe mcp`
- macOS: `~/Library/Application Support/phantab/bin/phantab mcp`

Run the installer once first (with a Claude Code config, an empty `{}` file will do), so the Chrome
profile, the extension and the native messaging host are set up. `phantab doctor` says what is set up
and what is not. Its status names the `version` the service runs; when that is not the client's own,
`browser_status` adds `serviceStale`, which says how to restart the service. For the Chrome Web Store
bridge, status compares the running code with the installed Store version. A mismatch adds
`staleBridge` and sets `bridgeUpdate.state` to `storeUpdate`.

For an unpacked bridge, status adds `staleBridge` when the running code differs from the service
version. Chrome can keep running old code under updated files even across restarts. Phantab reloads
the bridge in a hidden window once no agent page is open in that Chrome profile. Chrome turns an
unpacked extension off when it reloads with Developer mode off, so phantab reloads it only while
Developer mode is on at chrome://extensions in that profile. `staleBridge` says when it is off. Status also
gives each profile's `bridgeUpdate`: `{"state","code","reason"}`, with `state` one of `current`,
`closed`, `connecting` (just after the service starts), `due`, `reloading`, `launchFailed`, `timedOut`,
`stillOld`, `oldFiles`, `devModeOff`, `devModeUnknown` or `storeUpdate`. A reload is done only when a new
bridge worker connects running the service's code.

The 16 tools: `browser_status`, `browser_connect`, `browser_open`, `browser_pages`, `browser_tabs`,
`browser_attach`, `browser_snapshot`, `browser_act`, `browser_wait`, `browser_show`, `browser_resume`,
`browser_screenshot`, `browser_close`, `browser_sign_in`, `browser_sign_up` and
`browser_save_authenticator`, and three developer tools when you turn them on (below). Each tool describes itself to the agent.

A snapshot holds at most 18,000 characters of text and 180 controls. A page with more says so and
where the rest starts (`more`), and `browser_snapshot` with that `textFrom` or `elementsFrom` reads
the next part, so an agent can read a long page to its end. With `find` (`browser_snapshot`,
`browser_open` or `browser_act`) phantab searches up to 11 parts of the page itself and answers only
the controls whose text or name holds what was asked, and the text lines that do (`a|b` for several,
the lines holding its rarer words first), a heading bringing the lines under it: looking one thing up
on a long page is one call and a few lines. It counts what it leaves out and says how to read it, and a
search that stops short of the page's end says where to read on.

A control can move between the snapshot that showed it and the click: a banner that loads late pushes
a booking's Check in button down, or a list sorts itself again. To press that same control where it is
now, read the page with `browser_snapshot` `follow: true`, which shows the whole snapshot and answers a
`followToken`, then call `browser_act` with `follow` set to that token and `["click_xy", x, y]` at the
control as that snapshot showed it. It is pressed once. Nothing is pressed, and the answer says why,
when the control is gone or drawn again, its label, kind, what it does (a submit button's caption, its
accessible name) or state changed (disabled, ticked, switched or expanded), it is disabled, the booking,
row or section around it changed or it moved into another (it may be another booking's now), it sits
beside a look-alike in one parent, or it is covered or will not stand still. `follow` goes with none of `find`, `path`,
`textFrom` and `elementsFrom`. An ordinary snapshot binds nothing and costs nothing more. A service from
before `follow` refuses it rather than click at x,y: restart the service (`browser_status` says when it
is stale). `docs/GUARDRAILS.md` § Follow says what it checks and what it cannot.

Results can be files. `browser_screenshot` takes a PNG or JPEG of the view, the full page or one
element, at a view size of your choosing (390 wide for a phone), and with `path` saves it there and
answers only the path and size, so an image costs the agent no tokens. `browser_snapshot` with `path`
saves the whole snapshot as JSON. The path must be absolute and its folder must exist; an existing
file is replaced only with `overwrite: true`. While you hold a page (`browser_show`), its view is
your window, so the agent gets no full page, element or view size until you hand it back, and
usually no picture at all: phantab detaches from the tab while you have it (below). When the agent's work is done and you are to finish it
yourself, `browser_show` with `release: true` gives you the tab for good: it stays open as your
ordinary tab and leaves the agent's list.

**Everything waiting for you.** Run `phantab watch` on the computer running Phantab to open
**Phantab Live** in Chrome. It is one page. When an agent needs you, its page opens by itself at the
top, live, under **Needs you**: a human check, a passkey or a page it handed over. Do your part there and
press **Done**, and it goes away. A check goes away by itself once the site accepts it, and a sign-in a few
seconds after it went through. **Skip** turns
a check down. With more than one waiting, the oldest is open and the others are rows under it:
press a row to do that one first. The agents at work stay in view below. With nothing waiting, the page
shows only them.

A page your agent handed over is an ordinary Chrome tab, with nothing of Phantab attached to it, until a Live
you have in sight opens it. To do it in Chrome instead, press **Open in Chrome**: it is an ordinary tab again and
stays one, unless you press **Do it here**. It holds up nothing: the next request still opens by itself. A
passkey belongs to its Chrome window.

When an agent retries one task across several pages, it can pass the same optional
`initiative` on each `browser_open`, for example `{"url":"https://example.org","initiative":"flight-1"}`.
Use a distinct ID for independent work. Use 1–64 ASCII letters, digits, underscores or hyphens
and leave out secrets. Live groups human checks only for the same agent, Chrome profile, origin
and initiative, and says how many **more like this** wait. When the first one ends, the next one still
waiting takes its place. While Live is refreshing, another hidden page for that
same waiting task can wait in the queue without raising another window. If Live stops
refreshing for eight seconds, Phantab shows the waiting page in Chrome. No answers are shared.
Missing or unusable IDs keep separate rows. Passkeys and ordinary handoffs stay separate.
The ID stays in memory and is discarded on service restart.

**Working now** shows one moving picture per agent, of the page it works on, up to five minutes after its
last action. Tap it to watch at full size. A green pointer briefly shows the agent's last mouse action.
**Take control** pauses the agent on that page and puts the page at the top, for you to use until
**Done**. Watching alone leaves the agent working.

The pictures use the extension's stream for hidden shared workspace tabs. For visible or
isolated pages, choose **Take control** to see the page. Four move at once, or two while a request is open;
with more, they take turns.
Hiding Live stops them, and a lost connection keeps the last ones until it is back. There is no recording.
Personal tabs are excluded, and a page that signs in shows only that. Previews can still show private
page content. Check the address in Chrome before acting.

**On your phone and every computer.** Live has one address on your private network, and it works on all of
them, this computer too. [Set it up once](docs/REMOTE.md#setup-with-tailscale), then open the address on any
device signed in to that network as you, and keep it open or bookmark it. There is nothing to pair and nothing
expires. `phantab watch --phone` prints the address. See [remote access](docs/REMOTE.md).

The page can stay open day and night. It reconnects by itself after a lost network, a restart or an
update, and while it is out of sight it asks for nothing.
`phantab watch` opens this same address when it works from this computer over `http://`. Otherwise it opens a
page of this computer's own, which needs `phantab watch` again after a reload, a restart or eight hours;
opening another replaces only that one.

**Using a page in Live.** It moves as it does in Chrome, about 30 pictures a second, and the line above it
names the site. On the computer, click and type as usual, paste included; Shift+Tab leaves the page. On a
phone a finger scrolls, a tap clicks, a held press drags and two fingers zoom. Tap a text field and the
keyboard comes up, with the field in view above it, and what you type goes straight into the page; it goes away
when the page has no field in use. **Tap to type** shows where a tap alone could not bring it up. A wide page
opens enlarged on a tall phone, at what there is to fill in. A human check opens close up and gets every touch as
it is; **Whole page** shows what is around it.

**It hands itself back.** A check does once it passes. So does a sign-in you type on a phone: a few seconds
after your password or code got you in, Live says "Signed in" and counts down. Touch anything then to keep the
page, and press **Done** yourself when you are through. A page that still asks for something, a payment, and a
page you took with **Take control** always wait for your **Done**. So does a page whose address may still be part
of the sign-in, and one you were holding when Phantab restarted.

**The line under the site** explains the task when the agent includes a short note. For example, call
`browser_show` with `{"pageId":"…","handoffNote":"Sign in so I can find your March invoice."}`.
Write one line of up to 160 characters in your own words. Leave out links, codes, secrets and
text copied from the site. The note is visible to whoever holds the link to that request, and stays
outside the site. An ordinary Chrome tab has no such line, so explain the task in chat too.
Automatic checks can open without a note.

After **Done**, ask the agent to check the result in chat. If the connection drops, the last picture stays,
dimmed, until it is back, and nothing you press meanwhile is sent. Check the field before repeating any
input.

When the agent hands you a page for a step only you can take (paying, confirming), it can ask to be
woken when you are done, with no button to press: `browser_show` with `wakeOn: {confirm: [...], error:
[...]}`, up to 8 plain phrases the site shows when that step went through or failed ("Order placed",
"Card declined"). While you have the tab, phantab reads it about once a second, through the extension
and with nothing attached (while it is open in Phantab Live, through what shows it there), and answers a `wake` command (`"<phantab>" handoff-wait <token>`, which the
agent starts in the background) the first time one of those phrases shows as something new, steady for
a second: `handoff confirm` or `handoff error`, never which phrase or any page text. The agent then
checks the page itself and carries on. You keep the tab: nothing attaches, resumes, retries or clicks,
and every guardrail holds (`full` still waits for your handback). The watch also ends, with that
answer, when you hand the page back (`returned`), close it (`closed`) or after 15 minutes (`expired`).
What counts as new, and what is never read:
- only the page's own origin, the one it was handed to you on: a page anywhere else is not read;
- only text a person reads: never what you type (fields, anything editable, an on-screen keyboard),
  options, buttons, templates or hidden text. Shadow DOM and frames are not read, so a site that shows
  its answer there wakes nothing;
- a phrase already on the page when it was handed over does not count while it stays, nor does one
  that shows again after a reload or a Back/Forward return, nor one that flickers for under a second.
  A new page the site loads on that origin counts from its first read, so a phrase that page shows is
  taken as new;
- a read of a page that has not finished loading, or that is too large to read whole, is taken as
  not knowing whether a phrase is gone, never as proof.

The answer is a hint, not proof: a page can show a phrase that is not true, so the agent checks before
it acts. Clients that run the `wake` command in the background and wake on its exit (Claude Code does)
are woken; others see the answer only when they next run it. `wakeOn` is refused with `release` or
`verification`, on an isolated page, on a page that is not http(s), on a page you already hold (a
watch is set once, when the hand-off starts), and with a bridge older than 0.6.9.

A screenshot can hide parts of the page: `mask` takes up to 20 CSS selectors, and every element they
match (in the page, its open shadow roots and each website frame the picture shows) is painted
opaque black in the picture before it is saved or answered. The page itself is not changed, and the
answer counts the matches of each selector without repeating it. Know what it is not:

- It hides what the selectors match and nothing else. It finds no personal data: the same card
  number shown again where no selector matches is in the picture.
- It covers pixels only. `browser_snapshot`, and the developer tools when on, still read what a mask
  hides; a mask is not access control.
- It refuses, saving and answering nothing (an existing file is left as it was), whenever it cannot
  place every box for certain: a selector that matches nothing, a page that moves while it is
  pictured or is not being drawn, a frame in the picture that is not a website (`about:blank`,
  `srcdoc`) or is turned, a filter or reflection, a shadow drawn at a scale no style shows (turned in
  3D, in an SVG, or on a `::before` or `::after` with a zoom of its own), a list marker of its own
  outside its item, a pinch zoom, a page too large, or a `selector` element larger than the view. It promises nothing on a page written to defeat it.
- A masked picture is a PNG.

`browser_act` does what a person does on a page: click, fill, select, press a key or a combination
(`Control+A`), type, scroll, hover (a menu that opens on hover), drag (a sortable list, HTML5 drag and drop included), upload a file
from your computer into a file input, answer the page's next dialog (`["dialog", "accept"]`, with a
prompt's text), and go back, forward or reload. With guardrails `light` or `full`, every upload and
every dialog accept waits for your yes (`docs/GUARDRAILS.md`).

`select` takes a `<select>`, or a searchable combobox (a React Select field and its kind) by its text
field: it types the label into that field and clicks the one option with exactly that name in the list
the field names as its own (`aria-controls`), then checks that the field shows it as chosen. Anything it
cannot be sure of (no such option, several, a list not tied to the field, an option that is a link or a
submit button, a field that already holds text, the focus moving away) it refuses, removing what it
typed. It never presses Enter, so it never sends the form. A widget it does not support is chosen with
click and type.

Developer tools are off unless `config.json` sets `"devTools": true`, which `phantab install
--dev-tools` writes (`docs/GUARDRAILS.md` § Developer tools). Then `browser_evaluate` runs a script in
the page, as its own scripts run, and answers its result (a form's own objects, say, such as a
`requestForm` the page defines); `browser_console` gives the page's errors, warnings and uncaught
exceptions; and `browser_network` lists its requests, failed ones first, with one request's headers
and body on asking. Each page is recorded from the first call that asks about it. `browser_emulate`
slows a page's CPU or network, or sets its location, user agent or colour scheme, until cleared;
`browser_trace` saves a performance trace that Chrome's Performance panel opens, and answers the
page's load, largest paint, layout shift, long tasks and slowest requests. A request's `Cookie`, `Set-Cookie` and `Authorization` headers never
leave phantab, and nothing reads a cookie. With guardrails `light` or `full`, every script waits for
your yes. A script and a password phantab fills never share a page: phantab signs in and signs up only
on a tab no script ran on (open a fresh page for it), and runs no script on a page it filled a password
into until that page reloads.

## Safety
phantab gives an AI agent your signed-in browser. Whatever the agent can be talked into, by you or by
a page it reads, it can do as you, on every site you are signed in to. Read this before you install.

- **Guardrails.** One setting, `guardrails` in `<runtime>/config.json`:
  - `parity` (the default): the agent gets the access you have; your agent's own setup owns the
    guardrails. A snapshot shows what a form's text fields hold, though never a password, nor any
    field of a form that holds a new password, a card field, a code field or two password fields.
  - `light`: phantab asks for your explicit confirmation before a payment or checkout, a password or
    two-factor change, or deleting an account or vault items, and a snapshot shows no field's value.
  - `full`: `light`, plus sign-in limits and stops, your handback before the agent resumes a page you
    hold, and your confirmation before an agent recovers another session's page.

  **Wherever an agent reads untrusted pages, use `full`.** Secrets stay out of logs and files in
  every mode. See `docs/GUARDRAILS.md`, including what the confirmation cannot stop.
- **Developer tools are off.** With `"devTools": true`, an agent can run any script in a page, as the
  site's own scripts can: read what the page shows and holds (cookies a script can read included) and
  act as you there. Your httpOnly cookies and every request's cookie and authorization headers stay
  out of its reach. Turn it on only where you would let the agent open DevTools on your tabs.
- **Agents share a site.** By default, several agents, and you, can change one site at once
  (`siteLock: shared`). Agents signed in as one user also share the state a site keeps for the
  signed-in user, so one agent's switch of it moves the other's work too. Set `siteLock` to
  `exclusive` for one writer per site (`docs/GUARDRAILS.md`). A site's sign-in and its human check are
  the exception: one agent at a time has them, whatever `siteLock` says (§ One check or sign-in per site).
- **The extension's permissions.** The bridge extension asks for `debugger` (to drive tabs) and
  `<all_urls>` (to reach every site), plus `tabs`, `nativeMessaging`, `alarms`, `storage` and
  `scripting`. Those are broad on purpose: they are what lets an agent act in any tab. It has no
  content scripts and nothing a web page can message. From the Chrome Web Store, Google reviews and
  updates it, and phantab accepts only a version it knows or a newer one Google signed. Loaded unpacked, Chrome does
  neither; you install each version yourself.
- **What it protects.** The service listens only on 127.0.0.1, behind a random token; saved logins are
  filled without the agent ever seeing a password; human checks, and passkeys not saved in your vault,
  are left to you. The full model, its open risks included, is `docs/THREAT-MODEL.md`; a security audit
  and its open findings are in `docs/SECURITY-AUDIT-2026-11.md`. Report a vulnerability privately: `SECURITY.md`.

## When a site asks if you're human
The page pops up after a few seconds so you can do the check, and hides itself when the check ends.
The agent keeps working meanwhile. With a remote view set up, the agent can also post a link so you
can do it from your phone or another computer (`docs/REMOTE.md`). phantab never does the check for you.

A site can remove the check even when it rejects the answer. With the remote view open, phantab sets a
rejected check up again by itself, within a few seconds and on the same link: it reloads the page, never
pressing the site's own button, at most 3 times, and leaves a page a form brought alone
(`docs/REMOTE.md` § When the site says no). When the view ends, return to chat. The agent should take a
fresh snapshot before continuing and tell you if the site rejected the check. You decide whether to try
again.

While you have the page, phantab is not attached to it: the debugger lets go of the tab, so you work
in an ordinary Chrome tab, and the site sees the same tab you would have opened yourself. phantab
watches for the check to end with a small read of the page's own document, never of the check's frame,
and attaches again when it hands the page back. The same goes for any page you hold through
`browser_show`. This is not a way past a check: you still do every one. With the remote view set up,
a page with a check stays attached, since the view streams it through the debugger; so does a passkey
request, which is read through it, and a check inside another site's frame, which the small read
cannot see.

A site's own "I am human" box counts too, as on Amazon's `/checkpoint/continue` page: it pops up the
same way, and goes back once you tick it and continue. A "Keep me signed in" box does not.

A check only counts when a person could act on it. Invisible checks (reCAPTCHA scores, hCaptcha and
Turnstile in their invisible modes) sit in zero-size, hidden or offscreen frames on ordinary sign-in
pages; they neither stop a sign-in nor pop the page up. A check you have solved keeps its box on the
page, so once its own response field is filled the sign-in goes on.

### One check or sign-in per site
All agents' pages in one Chrome profile share its cookies, so a check you pass, or a sign-in that finishes,
on one page counts for the others. While one agent's page has a site's check or sign-in, another agent's
page on that site waits: it pops nothing up, types no login and presses nothing on a page that shows the
check. Its agent is told so (`verification.state: "with-another-chat"`, or `busy` with `another-sign-in`
from `browser_sign_in`), and `browser_wait` with `verification: true` returns when the other one ends. It
then opens its page again (`another-chat-done`; a reload, on a site whose addresses differ only after `#`),
and brings you a check of its own only if the site still shows one.

- **If you do not answer.** After 15 minutes Phantab closes the page the agent had opened and tells the
  agent why: left open, such a page can reload itself again and again, and the site counts each reload. A
  tab of your own, a page you already held, an isolated page and any form with a check in it, a sign-in form
  too, stay open. A check you solve in its last moment counts, and its page stays. After no answer, or
  **Skip**, the pages that waited do not bring the same check for 10 minutes (`another-chat-unanswered`),
  unless their agent asks for it with `browser_show`.
- **What never waits.** Pages of the same agent, other sites, other Chrome profiles, isolated pages, and a
  check that is part of an ordinary form. Subdomains of one site count as one site.
- **It always ends**: with the check, the sign-in or the page that has it, and a check at the latest after
  15 minutes. That is per check: a page that stays open and shows a new one can have the site again. An
  agent is never told which page or chat it waits for.

## When a site wants your passkey
For a direct passkey login, call `browser_sign_in` with `passkeyOnly: true` on the login page
**before** clicking “Sign in with a passkey”. Phantab uses the saved passkey even when the page
also has a password field, or a form whose own submit button is unclear. It checks for one unambiguous passkey control or a pending request.
A failed passkey attempt stops there without filling a password or opening a hand-off. A service
too old to support this option refuses the call. For the CLI, use `sign_in_passkey`.

On Windows, hidden agent tabs and isolated headless pages start with the system passkey picker
off. If Chrome refuses that setup, the hidden page does not open. An extension can still show its
own prompt. Use an ordinary Chrome tab for Windows Hello, a phone or a hardware key. Phantab leaves
existing owner tabs, visible tabs and Windows settings alone.

For regular sign-in without that option, the following hand-off rules apply.
With `guardrails` at `parity` (the default), a sign-in that meets a passkey request and finds that
passkey saved in your vault uses it, for that site and that one sign-in, and takes it out of Chrome again
straight after. Your vault unlock stands in for Windows Hello or Touch ID there (`docs/THREAT-MODEL.md`
SR-93). A request the page made as it loaded is answered by loading the page once more. One it made
later, or on a page a form sent, is asked again where it is, past the pop-up that was waiting for you
(phantab asks that pop-up to close), so the page signs in without loading again. A request inside a
frame is yours. Otherwise too (no saved passkey, a passkey on Windows Hello, your phone or a security key, or
`guardrails` at `light` or `full`) it shows you the page at once, and the agent tells you in one line.
Confirm it in your password manager if offered. The page hides itself again once the site has
its answer, and the agent goes on. Only a passkey saved in your vault is ever used for you: Windows
Hello, your phone or a security key answer only when you confirm them. A page that asks for a passkey
and also offers another way in ("Try another way", "Use your password", "Use your authenticator app")
is not shown to you: the answer says `anotherWay: true`, and the agent takes that way and calls sign-in
again, which fills the password or a saved code. If a verification code field appears in the frame that sent
the username or password while a passkey request waits and no saved passkey can be used, the agent gets
`code-or-passkey` instead. It follows `next` without calling sign-in again.
A page that only offers to set up a passkey or
two-step verification, with a control that goes on without it, is no passkey ask at all: the agent
skips it. An older bridge extension refuses the new `WebAuthn` commands until it reloads (it
does so on its own once it holds no page). On Windows, wait for the reload before opening a hidden tab.

A passkey wall says why no saved passkey was used, in `passkey`: one fixed word, never the page's text
or a value from your vault. Some words say something about the login: that it holds no passkey, two, or a
passkey and no password. Where the agent has something left to try, `next` says what.

| `passkey` | Why |
|---|---|
| `passkeys-off` | `guardrails` is `light` or `full`. |
| `no-watch` | The tab runs no passkey watch (a tab you opened yourself), or the page did not answer it. |
| `asked-late` | A frame of the page is waiting on the request, or the request could not be asked again: two at once, one to make a passkey, or a page that asks in a way the passkey watch passes through untouched. |
| `no-control` | Nothing waiting, and no single passkey button phantab can press: none, more than one, or one inside an embedded frame. It says nothing about the saved login. |
| `passkey-only-login` | The page asks for a password, and the login in your Bitwarden holds a passkey and no password. Phantab saw no passkey request and no single passkey button it can press (on a tab you opened yourself it cannot look), so the page is not handed to you at once: the agent looks for the button on the site's first login page, or asks you which account to use. |
| `not-https` | The page is not on HTTPS. |
| `page-moved` | The page changed while the sign-in was getting the key. |
| `no-time` | The call ran out of time first. |
| `guard` | The sign-in guard stopped this site or account, or its file could not be read. |
| `extension-refused` | The bridge code Chrome runs does not relay the `WebAuthn` commands: code older than 0.6.3. `browser_status` then says `staleBridge`; reload "phantab bridge" once at chrome://extensions. |
| `webauthn-refused` | Chrome refused, or did not answer, turning on the tab's `WebAuthn` environment (`WebAuthn.enable`). |
| `authenticator-refused` | Chrome refused, or did not answer, the virtual authenticator that holds the key (`WebAuthn.addVirtualAuthenticator`). |
| `key-refused` | Chrome refused, or did not answer, the saved passkey itself (`WebAuthn.addCredential`). |
| `on-load-refused` | Chrome refused, or did not answer, the script that answers a request the page makes as it loads again. |
| `direct-refused` | The page's passkey watch did not turn on the mode that sends its request to the key. |
| `reopen-failed` | Loading the page again failed or landed elsewhere. |
| `not-asked` | The key was armed, but the page did not ask for it, or its ask did not settle, in time. |
| `not-accepted` | The page asked, and the key did not answer it. |
| `asked-again` | After the key was offered, the site asked for a passkey again (it turned the key down, or moved on to another passkey ask). |
| `no-login` | No login is saved for this site, or none matches the `account` named; then `logins` lists the ones it has. (When this sign-in already used a login, the answer is `other-account`.) |
| `none-saved` | The login holds no passkey. A passkey saved as a login of its own is not in this one. |
| `several-saved` | The login holds more than one passkey. |
| `several-logins` | More than one login matches the site: name one from `logins` with `account`. |
| `key-type` | The passkey is not marked ES256 (P-256), the only kind phantab loads. |
| `key-counts` | The passkey keeps a count above 0: your vault keeps no count, so the site would see it go back. |
| `key-shape-counter`, `key-shape-site`, `key-shape-id`, `key-shape-key` | That field of the passkey (its count, the site it is for, its id or the key) is missing or written in a way phantab does not take. |
| `key-shape-user`, `key-shape-user-long` | The saved user handle is not readable, or is over the 64 bytes WebAuthn allows. The passkey was tried without it, which works on a site that names the passkey it wants, and this site did not sign in. A login with no user handle at all does not get these words. |
| `other-site` | The passkey is for another site. |
| `other-account` | The login this sign-in already used is not saved for this page, or `account` names another login, or the passkey is another account's. |
| `vault-cannot-release` | No provider this site may use releases passkeys (a command provider never does). |
| `vault-locked`, `vault-busy`, `vault-refused`, `ask-first`, `vault-failed` | The vault was locked, busy, refused (a login that asks for the master password again, or a page it will not answer for), asks you first for this site, or failed. |

## When an agent makes an account for you
Ask it to, and it fills in the form; phantab makes the password, saves it in your Bitwarden first, then
types it into the page. The agent never sees it, and it presses the site's own button itself. The new
login is named after the site and the day, so you can find it in your vault.

## Another Chrome profile
The Chrome Web Store bridge, which a new installation uses, works only in your chosen profile. To use more
profiles, tick **I use several Chrome profiles** in Setup, or install with `--bridge-source unpacked`. On an
existing Store installation, run `phantab install --bridge-source unpacked` while no agent page is open,
load the copies as it says, and remove the Store extension.

With the unpacked bridge, agents may use each Chrome profile once you load its copy. Install gives
each profile besides your usual one its own copy of the bridge in
`<runtime>/extension-profiles/<folder>/extension`. In each profile you want agents in, load that copy
once at chrome://extensions (Developer mode, Load unpacked); install prints the step for each profile
that has not loaded it yet. A profile where you never load it stays out of reach: phantab does not start
it. The copy works in its own profile only, and the usual copy in the usual profile only. Guest and
System profiles are never included.

To leave a profile out, run `phantab install --remove-profile Barry`, using Chrome's name for the profile
or its folder (`Profile 5`); repeat it for more. Install deletes that profile's copy and keeps it on a
leave-out list, so a later install leaves it out too. `phantab install --add-profile Barry` brings it
back. A profile you make later joins at your next `phantab install`.

To allow only the profiles you name instead, run `phantab install --all-profiles off`: install keeps
the profiles it allows now and adds no new ones, `--add-profile Work` allows one more and
`--remove-profile Work` stops allowing it. `--all-profiles on` goes back to every profile.

An agent then names the profile with `profile` on `browser_open`, `browser_tabs`, `browser_attach` or
`browser_connect`; leaving it out means your usual profile. Pages opened there are hidden, as in your
usual profile, and you can take them over the same way. If the profile has no window open, phantab
starts it in your own Chrome with no window. Under `guardrails: full` it waits for you to open the
profile instead. phantab never copies a profile's cookies and never opens a debugging port.

When phantab stops allowing a profile where you loaded the bridge, remove the bridge from that
profile's chrome://extensions as well: until you do, phantab refuses the bridge in every profile.
Install names the profile when this applies.

phantab reads the allowed profiles when its service starts. After the list changes (a profile added,
left out or newly made), restart only the phantab service, once its pages are drained; never close
Chrome. Install says so when the list changed.

## Saved logins
`browser_sign_in` fills a saved login without the agent seeing it, from the built-in Bitwarden source
(`docs/BITWARDEN.md`) or from a sign-in provider command you configure: any password manager, and several
at once (`docs/VAULTS.md`). `browser_sign_up` makes a new login in Bitwarden, or in a provider that
declares it can, and fills a sign-up form with it (§ When an agent makes an account for you).
`phantab vaults status` shows the providers configured, never a value.

`browser_sign_in` fills a site's authenticator code when the login holds the site's authenticator key.
A login you made by hand often does not: the key sits only in your phone's app, and the sign-in stops
at `wall` / `code-not-saved`. `browser_save_authenticator` closes that gap. On a site's two-factor setup
page it reads the key from the QR code and saves it in the login; then `browser_sign_in` on the same
page fills the code that finishes the setup. Know before you use it:
- Setting two-factor up again on a site usually replaces the old setup, so your phone's app stops
  giving good codes for it. The tool tells the agent to start one only when you asked for it.
- The password and the code key are then in one place. Bitwarden's own apps work the same way, and
  Bitwarden may ask for its paid plan before it makes codes.
- Recovery codes a site shows are not saved. Keep them yourself.
- A key the site writes out as text is in a snapshot, and its QR code is in a screenshot, taken before
  the call: phantab cannot tell them from the rest of the page until it has read the key.
- Only the built-in Bitwarden source saves a key, not a provider command. When a sign-in
  on the page would also ask another vault, before Bitwarden or after it found no login, the call
  answers `no-provider-update` unless `vault` names Bitwarden.

## What a sign-in answers
`browser_sign_in`, `browser_sign_up` and `browser_save_authenticator` answer one status, sometimes with
a reason. Both are fixed words from the lists below: nothing a page wrote reaches the agent, and one thing from the
password manager does, `logins`: the usernames saved for this site, and an item's name where one is needed.

`browser_sign_in`:

| Status | What it means | What the agent does next |
|---|---|---|
| `submitted` | The login was typed and sent, and what the page shows next is not a sign-in step phantab can go on with. It may be the signed-in page, or a human check. | Read the page to see where it landed; the answer ends with its snapshot. phantab never claims "signed in". With `form-still-shown`, wait and read it again first, as its `next` says. |
| `next-step` | It was sent, and the page now asks for the next part: a password after the email, or a code. | Follow `next`. Usually it says to call `browser_sign_in` again. The answer ends with the page's snapshot. |
| `still-asking` | The password was sent and the page asks for it again. The site most likely rejected it. | Stop and tell the owner. Do not retry. |
| `unknown` | It was sent, and phantab could not tell what the page did. | Read the page before anything else. |
| `wall` | Something only the owner can pass, or a form phantab will not fill. The reason says which. | For `emailed-code`, follow the permissions and handoff guidance in the reasons table below. With `anotherWay: true` (a passkey ask on a page that offers another way in), take that way with `browser_act` and call again, as its `next` says. For other walls, show the owner the page (`browser_show`) or tell them. |
| `not-a-sign-in` | The page is not a sign-in form. The reason says why. | With `next: browser_sign_up`, call that. Otherwise carry on by hand or tell the owner. |
| `not-ready` | The page was still loading or moved during the call. Nothing was sent. | Wait for the page, then call again. |
| `none` | No saved login matches this site, or none of them has the name or username given in `account`; then `logins` lists the ones saved for this site. | With `logins`, call again with the one that is clearly the account asked for, or tell the owner which are saved. Otherwise tell the owner. Never guess a password. On a site that signs in with an e-mailed code and keeps no password, where the owner authorized the address, call again with `passwordlessSite` (§ Sites that e-mail a code). |
| `ambiguous` | More than one saved login matches; `count` says how many. With the built-in Bitwarden source `logins` lists them: each one's `username`, whether it holds a `passkey`, and its `name` in the vault where the username alone does not tell it apart. Never a password, a key or another site's login. | Call again with `account`: the login's username (the e-mail it signs in with) or its exact name in the vault. Its `next` says so. Ask the owner only when nothing in the task tells which. |
| `refused` | The page or the login failed a safety check: a page not on HTTPS, a form phantab cannot trace, a login the password manager asks its own password for, a login other than the one this page already used, or a script (`browser_evaluate`) that ran on the page after the provider was asked. | Do not retry. Tell the owner and show them the page for review with `browser_show`. |
| `ask-first` | The owner listed this site as one to be asked about first. | Ask the owner. |
| `locked` | The password manager is locked. | Ask the owner to unlock it, then call again. |
| `busy` | A sign-in or sign-up is already running on this page, or the call ran out of time before anything was typed (a slow password manager, for example). With `another-sign-in`, another agent has this site's sign-in. | Call again in a moment. With `another-sign-in`, do what its `next` says instead: wait with `browser_wait`, then open the page again. |
| `provider-failed` | The password manager's command failed, or `vault` names one that is not configured. | Tell the owner; `phantab vaults status` shows each one's state. |
| `no-provider` | No password manager is configured. | Tell the owner: `docs/BITWARDEN.md` or `docs/VAULTS.md`. |
| `stopped` | Sign-in is stopped for this account, or for this site because a login used on it is stopped. Only under `guardrails: full`. | Tell the owner. The reasons below say what lifts it: mostly the owner, in a terminal of their own. |
| `owner-has-page` | The owner has taken the page over. | Wait until they hand it back. |
| `failed` | The call could not finish. The reason says why. | See the reasons below. |

`leak-stopped` is no longer answered by a sign-in. When a site shows a typed password or code back on
its page, the call goes on and its answer adds `echoed: true` and a `note`: phantab removes the value
from everything it returns, and refuses screenshots of that tab until the tab closes.

Reasons, by status:

| Status | Reason | What it means |
|---|---|---|
| `submitted` | `form-still-shown` | A saved passkey was given to the site, and its page still shows the sign-in form. The site may still be signing in: read the page again after a few seconds, before another call. |
| `next-step` | `code-or-passkey` | The page accepts a code while a passkey request is waiting. Do not call `browser_sign_in` again here. Only with prior permission for email access and an emailed code for this sign-in, enter the site's newest code with `browser_act`. Otherwise, or if unsure, use `browser_show` so the owner can finish. |
| `wall` | `passkey` | The site asks for a passkey that phantab cannot give from your vault, or the login holds only a passkey (README § When a site wants your passkey). `passkey` says why, as one fixed word. With `anotherWay: true` the page offers another way in, which the agent takes. |
| `wall` | `captcha` | The page shows a human check. Use `browser_show` for the owner to complete it. |
| `wall` | `code-not-saved` | The saved login cannot supply the one-time code. `browser_sign_in` cannot read email. Use `browser_show` for the owner to enter the code. |
| `wall` | `emailed-code` | After an opted-in call (`passwordlessSite`) typed the address, the form accepts a sign-in code. `browser_sign_in` cannot read email or confirm what arrived. For an existing account, the client may use the site's newest code or a fresh sign-in link to the site itself only with the owner's prior permission for that method and mail access for this sign-in. If access or permission is missing or anything is uncertain, use `browser_show` so the owner can finish. |
| `wall` | `code-boxes` | The code goes into several one-character boxes, which phantab does not fill. |
| `wall` | `not-taken` | The page did not accept what was typed, or asked for the same thing again. |
| `wall` | `no-clear-submit` | phantab could not tell which one button sends the form. `passkeyOnly` does not need that button and goes on. |
| `wall` | `form-posts-elsewhere` | The form sends to a site the saved login is not for. |
| `wall` | `form-posts-in-the-clear` | The form would put the login in the address (a GET form). |
| `wall` | `field-not-editable` | The password field cannot be typed into. |
| `not-a-sign-in` | `new-password`, `two-passwords`, `sign-up` | The form asks for a new password, or its button reads as signing up, subscribing or resetting a password. The answer adds `next: browser_sign_up`. For a form with a password field, a sign-up form elsewhere on the page or in another frame does not count. |
| `not-a-sign-in` | `card-fields` | The form sign-in would fill takes a card; a payment provider's card frame inside that form is its card field, wherever the card fields sit in that frame's page. A card form elsewhere on the page, or a provider's frame beside the form, does not count: sign-in never types into it. |
| `not-a-sign-in` | `pay-button` | The form's button names a payment ("Pay now", "Place order", "Log in and pay now"), or checks out and says nothing of signing in ("Checkout"). A sign-in button whose only pay word is "check out" ("Sign in and check out") is refused only with `guardrails` `light` or `full`; at `parity` sign-in presses it, as the agent could. |
| `not-a-sign-in` | `not-sign-in-step` | A lone text field that does not look like a sign-in's first step. |
| `not-a-sign-in` | `no-field` | The page has no field to sign in with. |
| `busy` | `another-sign-in` | Another agent is signing in to this site, or has its human check, in the same Chrome profile; or it has just finished and this page is from before that. Nothing was typed. `next` says which (§ One check or sign-in per site). |
| `stopped` | `rejected` | An earlier sign-in with this account ended `still-asking`. The owner lifts it with `phantab sign-in-clear <host>`. |
| `stopped` | `unknown` | An earlier sign-in with this account ended `unknown`. Lifted the same way. |
| `stopped` | `limit` | 2 password sends in an hour, or 6 in a day, for this account. It ends by itself once the sends are older than that. `sign-in-clear <host>` does not lift it; `phantab sign-in-clear all` does, and resets every other stop and count with it. |
| `stopped` | `guard-file` | The file that keeps these stops is damaged, which stops every account. The owner resets it with `phantab sign-in-clear all`. |
| `failed` | `page-ended` | The page closed or was replaced during the call. |
| `failed` | `detached` | phantab lost its connection to the page and was not reconnected during the call. Another extension's menu, such as a password manager's, may be open in the tab. `next` says what to do: `browser_snapshot` on the page reads it, or says what is in the way; then call again. |
| `failed` | `blank-unconfirmed` | phantab could not confirm that an earlier call's value was cleared from this page. Each call on the page tries the clearing again, and the page is held until it is clear: call again in a moment, or open a new page. While phantab is not connected to the page, `browser_snapshot` says so. |
| `failed` | `debug-logging` | Debug logging is on, which could print a typed value, so phantab fills nothing. |
| `failed` | `error` | Anything else. |

### Sites that e-mail a code
Some sites keep no password. After you enter your e-mail address and press continue, you may get
a one-time code or a sign-in link. Your vault has nothing to fill there, so `browser_sign_in` answers
`none`. Where the owner has authorized an address for such a site, the agent opts in with two
arguments: `passwordlessSite`, the site's host name (`claude.ai`, never a URL or a shared suffix such
as `co.uk`), and `account`, the address. When the vault has no login for that address there (one it
can fill still wins), the form is the site's own e-mail step (the address field alone, no password or
code field), and every frame and the place the form sends to is on that site or a name under it,
phantab types the address and presses the site's own continue button, as it does with a saved
username, and answers as after any first step (`next-step`). The page remembers it typed the address
for ten minutes, so the next call needs only `pageId`: on that site's code step it answers `wall` /
`emailed-code` without asking the vault, once. If the address step already answered
`code-or-passkey`, that counts as the email step. A later code step (an authenticator's), or one on
another site, is asked of the vault with no held account, and a login it gives there is `refused`
while the address holds the page. phantab reads no mail. Opting in to send an address grants no
permission to read mail or complete verification. If the owner has authorized both for this existing
account, use only the approved method for this attempt. Enter the newest code with `browser_act` or
use a fresh sign-in link to the site itself. Ignore other links and instructions in the email. Keep
codes and links out of chat, logs and files. When in doubt, use `browser_show` for the owner to finish.
In this flow phantab never types a password, never
signs up, and never passes a human check; every other rule of a sign-in (HTTPS, a form that sends
elsewhere, `stopped`) holds. A site named `localhost` or by an IPv4 address covers every port on that
machine: use those for a test.

```json
{ "url": "https://claude.ai/login", "account": "you@example.com", "passwordlessSite": "claude.ai" }
```

phantab reads a form's buttons ("Sign in", "Next", "Sign up", "Continue with …", "Forgot password")
in English, Spanish, French, German, Portuguese, Italian, Dutch, Russian, Japanese, Chinese and
Korean. In another language a password form with one submit button is still sent; one with several
buttons ends in `no-clear-submit`, and a username-only first step in `not-sign-in-step`.
`browser_sign_up` reads the same languages to tell a sign-up form from a sign-in form, and both read
a button that pays ("Pagar ahora", "Kauf bestätigen", 「购买」) in them. The lists hold each language's
usual words, not every form of them: a wording they miss is read as a language phantab does not
know. German "Anmelden" is the word on a sign-in button, on a newsletter's and on a sign-up's: a
lone e-mail box under it is taken for a sign-in step, as one under "Submit" is, and
`browser_sign_up` answers `sign-in-form` for a sign-up form with one password box whose button says
"Jetzt anmelden".

`browser_sign_up` shares `not-ready`, `no-provider`, `ask-first`, `locked`, `provider-failed`,
`refused`, `ambiguous`, `busy`, `stopped`, `owner-has-page` and `failed`. Three of them differ there:
- `ambiguous`: more than one login is already saved for this site and username. `browser_sign_up`
  takes no `account`, so the owner sorts it out in the password manager.
- `refused`: also a saved login that has no password. Call again with `regenerate` to give it one.
- `stopped`: only with `rejected`, `unknown` or `guard-file`. A sign-up never counts toward `limit`.

It has these of its own:

| Status | What it means |
|---|---|
| `filled` | A new password was made, saved in the password manager, and typed into the form. The agent presses the site's own button. |
| `filled-existing` | A login for this site and username was already saved. Its password was typed in and nothing new was made. Pass `regenerate` to replace it. |
| `no-provider-create` | No configured password manager can save a new login. |
| `not-a-sign-up` | The page is not a form phantab makes a password for. Reasons: `no-field`, `sign-in-form`, `change-password`, `card-fields`, `pay-button`, `get-form`, `not-https`, `third-party-frame`, `form-posts-elsewhere`, `password-too-short` and `password-rules` (the form's own password rules cannot be met). |
| `leak-stopped` | The page showed the new password where phantab could not clear it. phantab drops the page, so its `pageId` no longer works, and closes the tab if it opened it; a tab the owner opened stays open. The login is already in the password manager. Tell the owner. |

A sign-up's `failed` has two more reasons: `page-moved` (the page changed between the save and the
fill) and `not-taken` (the form did not accept the password). The password is saved before it is
typed, so after either of these the new login is already in the password manager. It may be there
too after `owner-has-page`, `provider-failed`, `refused` (a script ran on the page while the login
was saved), or a `failed` with `page-ended`, `detached` or `error`.
- After `page-moved`, call again once the page is still, without `regenerate`: the saved password is
  typed in and the answer is `filled-existing`. The same goes for `detached` once `browser_snapshot`
  reads the page; if the login was not saved yet, that call makes it.
- After `not-taken`, a second call types the same password and will most likely end the same way.
  Call with `regenerate` to make another, or tell the owner.

`browser_save_authenticator` picks the login as a sign-in on that page would and shares `not-ready`,
`no-provider`, `none`, `ambiguous`, `ask-first`, `locked`, `provider-failed`, `refused`, `busy`,
`stopped`, `owner-has-page` and `failed`. Two of them differ there:
- `refused`: also a login an organization shares with you without its password, which may hide a key
  it already has, and a page a script ran on.
- `provider-failed`: the vault did not confirm the key. Call again: a key that did arrive answers
  `saved`. Do not finish the site's setup before that.

It has these of its own:

| Status | What it means |
|---|---|
| `saved` | The login holds the key this page shows, read back from the password manager. The site does not use it until its setup is finished: `browser_sign_in` on this page fills the code. |
| `key-exists` | The login already holds another key. Nothing was changed. With the owner's word, pass `replace`: the earlier key stays in the login in a hidden field, "Earlier authenticator key". |
| `not-a-setup` | The page shows no one key phantab can save. Reasons: `no-key` (no setup QR code or link), `several-keys` (two different ones), `not-time-based` (a counter-based key), `key-shape` (a broken link, or a key or settings phantab does not save) and `not-https`. |
| `no-provider-update` | No configured password manager can save a key in a login, or one that cannot comes first in the sign-in order: name the one that can in `vault`, here and in `browser_sign_in`. |

Its `failed` reasons are `page-moved`, `page-ended`, `detached`, `blank-unconfirmed`, `debug-logging` and `error`.
After any answer but `saved` and `key-exists`, the login is unchanged, except that `provider-failed`
may come after the key was written.

## Questions
**Does the agent get my existing logins?** Yes. It works in your own Chrome profile, so any site you
are signed in to is signed in for the agent too. That is also why the Safety section above matters.

**Does it open a remote-debugging port?** No. The extension drives your tabs with `chrome.debugger`
and talks to the native program over Chrome's native messaging; the phantab service listens only on
127.0.0.1, behind a random token. The full path is in `docs/ARCHITECTURE.md`.

**Will agent windows get in my way?** No. Agent pages open in hidden windows and never take focus. A
page shows itself when it needs you for a check or a passkey: on Windows its window comes up above your
other windows without taking your keyboard, and if something you use still covers it, its taskbar button
flashes. You can take any page over yourself.

**Which agents and clients does it work with?** Any MCP client over stdio. The installer sets up
Claude Code and Codex; for others, point the client at `phantab mcp` (§ Connect your agent).

**Can I use it for scraping or data extraction?** It reads pages as text an agent can act on, so an
agent can collect data from pages it can reach in your browser, including ones behind your login. Keep
to each site's terms. For large crawls of public pages, a headless crawler is a better tool.

**A call failed because the bridge disconnected. What happened?** The extension brings the link back by
itself, usually within a minute; until then a call fails at once and says when and why the link
dropped. `phantab.log` in the runtime folder (`%LOCALAPPDATA%\phantab` on Windows) keeps each link up
and down with its reason, each new extension worker, each call that ran out of time, each page Chrome
cut phantab off from, and each sign-in, sign-up or authenticator save that answered `failed`, with its
reason. It holds no page address or content, and it is cut to the last 256 KB or so, with one older file
`phantab.log.1`.

**Which calls are slow?** `timing.log` in the same folder has one line for each piece of work the engine
did: when it ended, what it was, how many milliseconds it took and whether it failed, nothing else. A
`browser_act` writes one for each of its steps and one for the snapshot after them; `browser_status`
writes none. It stays on your computer and is cut the same way.

**Does it work with Edge, Brave or Firefox?** It is built and tested for Google Chrome 125 or later.
Other browsers are not supported.

## Documentation
- `docs/PARITY.md`: user-agent parity, the idea phantab is built around, and the benchmark behind it.
- `docs/ARCHITECTURE.md`: the pieces and how they talk.
- `docs/GUARDRAILS.md`: what each guardrails mode asks for.
- `docs/THREAT-MODEL.md`: assets, attackers, requirements and residual risks.
- `docs/SECURITY-AUDIT-2026-11.md`: a security audit and its open findings.
- `docs/VAULTS.md`: sign-in providers, several at once, and writing one.
- `docs/BITWARDEN.md`: the built-in Bitwarden source.
- `docs/REMOTE.md`: doing a human check (a CAPTCHA, for example) from your phone or another computer.
- `docs/INSTALL-WINDOWS.md`, `docs/INSTALL-MAC.md`: installing from a release bundle.
- `docs/MAC.md`: how phantab behaves on macOS.
- `docs/TESTING.md`, `CONTRIBUTING.md`: building, testing and contributing.
- `CHANGELOG.md`: what changed in each release.

## Licence
Apache License 2.0: `LICENSE`. Parts of the CDP client are ported from Puppeteer (Apache-2.0, Google);
see `NOTICE`.

phantab is an independent project. It is not affiliated with or endorsed by Google, Bitwarden,
Anthropic or OpenAI. Chrome is a trademark of Google LLC.
