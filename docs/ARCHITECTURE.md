# phantab architecture

phantab lets AI agents use the owner's own signed-in Chrome profile, in Chrome windows the owner never
sees. When the owner wants, a window is handed over and handed back.

## Goals
- A stable MCP tool surface (names, arguments, results) that any MCP client can use.
- Generic: no product, person or machine names in names, messages or paths.
- One static binary, no Node, no PowerShell at runtime. Window control calls Win32 directly, so no
  script interpreter starts on an open, show or hide.
- Lean results: an agent pays tokens for every byte phantab returns, so results say only what changed.
- Windows and macOS.
- Tested as a black box (lanes below), on both OSes: `scripts/check.sh` on a Windows machine and a
  macOS arm64 machine, both in the `ci` workflow on GitHub runners (`docs/TESTING.md` § 3).

## Pieces

```
agent ──stdio MCP──> phantab mcp ──HTTP /rpc──> phantab serve (the service) <──bridge socket── phantab (native host) <──native messaging── extension (MV3, TypeScript) ──chrome.debugger──> owner's Chrome tabs
                                                   │
                                                   └── isolated-headless: launches its own headless Chrome over a CDP pipe (no port)
```

| Piece | Where |
|---|---|
| MCP server | `crates/phantab/src/mcp.rs` (rmcp) |
| Client runtime: endpoint, ensure service, RPC | `crates/phantab/src/runtime.rs` |
| Service (HTTP, queue, sweeps) | `crates/phantab/src/service/` |
| Bridge server, framing, profile check | `crates/phantab/src/bridge.rs` |
| Engine (pages, ownership, locks, handoff, recover) | `crates/phantab/src/engine/` |
| Sign-in | `crates/phantab/src/signin/` |
| Built-in Bitwarden source, `phantab bitwarden` | `crates/phantab/src/signin/bitwarden/`, `crates/phantab/src/bitwarden.rs`, `docs/BITWARDEN.md` |
| QR reader, a child process (`phantab read-qr`) | `crates/phantab/src/qr.rs` |
| In-page scripts (readFrame, findSignIn, …) | `crates/phantab/src/page_js/*.js`, `include_str!`'d into the binary |
| Native host | `crates/phantab/src/host.rs` |
| CLI | `crates/phantab/src/cli.rs` |
| Installer | `crates/phantab/src/install/` |
| Installed extension file record (SR-74) | `crates/phantab/src/extension_files.rs` |
| Phantab Live, the one page for requests and agents | `crates/phantab/assets/live.html` |
| Window control | `crates/phantab-window` |
| CDP client (a subset of puppeteer-core 25.11.0) | `crates/phantab-cdp` |
| Extension | `extension/src/background.ts` |

## One binary
`phantab` and its subcommands:
- `phantab mcp`: the MCP stdio server.
- `phantab serve`: the service. Clients start it detached when it is not running (`ensure_service`).
- Native host mode. Chrome starts the manifest's `path` with the caller origin as argv[1]
  (`chrome-extension://<id>/`), plus `--parent-window=<n>` on Windows. When argv[1] starts with
  `chrome-extension://`, the binary runs as the host.
- `phantab <method> ['<json>']`: the CLI. It includes `doctor` and `sign-in-clear <host|all>`.
- `phantab install …` / `phantab uninstall …`: the installer (Windows and macOS).
- `phantab bitwarden connect|status|disconnect`: the built-in Bitwarden source (`docs/BITWARDEN.md`).

### Processes and threads
`phantab::mode` picks each process's tokio runtime. Only `serve` answers many clients at once, so only
it is multi-threaded, with `SERVICE_WORKERS` (2) workers. `mcp`, the native host, `bitwarden` and the
CLI each serve one caller and run on a current-thread runtime. A multi-thread runtime would start one
idle worker per CPU in each of them, and an owner runs one MCP server per agent session. Stdio uses
tokio's blocking pool in every mode; file I/O is small and runs inline, except the check before each
agent call of the installed extension's files (SR-74, up to 64 MiB, which a virus scanner can hold up),
which runs on the blocking pool; the one at each bridge connect stays inline. Windows window calls (`hide`,
`show`, `quiet`) run on the blocking pool too: a show or hide waits on the window's own thread, which a
hung Chrome never pumps, so it holds a pool thread (the pool grows) and not one of `serve`'s two
workers. `install` runs without a runtime.

`phantab mcp` run from the installed binary is a **front** (`mcp_front.rs`), so an open agent chat
follows each install without its client restarting (THREAT-MODEL SR-100). It owns the client's stdio for
the chat's life and starts a **back**, `<runtime>/bin/phantab mcp --back` (`mcp.rs`, the MCP server
proper), passing each JSON-RPC line through after reading its envelope (and a client call whole, to
refuse one the back would not answer by its id). Each heartbeat the back compares its build
(`paths::build_version`) with the install record's: when they differ and the service already runs the
installed one, it sends `notifications/phantab/switch`. The front starts a new back from the same path,
opens it as the client opened its chat, and checks that the new back speaks the same protocol, has the
same server name, is the build asked for and lists every tool the old one did. A client of an older
protocol opens with `initialize` and `initialized`, which the front replays. One of protocol 2026-07-28
has no handshake: each request says in its `_meta` which protocol, app and capabilities it has, so the
front asks `server/discover` and puts the client's `_meta` on each of its own calls. A discover opens
nothing, so a back started after a crash gets a `tools/list` too before the client's lines. The front also
answers such a client's `subscriptions/listen` itself, since that stream outlives every back. At the
first instant with no call in flight, within 5 minutes, it holds the client's lines, moves the chat's
short page ids across (`phantab/carry`, then `phantab/adopt`), retires the old back, sends
`notifications/tools/list_changed` when the tools differ, and lets the held lines go. A step that fails
keeps the old back and tells it why (`notifications/phantab/switch_failed`), which `phantab update
--health` shows. The front is never replaced while its chat lives, so it stays small: `FRONT_PROTOCOL`
(`paths.rs`) is what fronts and backs of different builds agree on. A build that is not the installed
one (a dev build, a test binary) serves in its own process with no front.

### Handover
A running service can pass its pages to the next start, so a restart (an update's, say) costs no agent
its page: `phantab handover` asks the running service for it, waits for that process to exit and starts
the next one. The service refuses, and keeps running, while anything lives only in its memory that the
next one could not carry on: an owner holding a page the debugger is still attached to (a passkey
hand-off, a remote viewer), a hand-off's wake watch, a sign-in or sign-up on a page, a verification
hand-off, an isolated page, a trace, a page being opened, a call in flight, or a secret a site showed
back while pages remain (redaction needs the value, which is never written down). A page handed to its
owner with the debugger detached (SR-69) does not hold it back: it crosses as they have it, as long as
its window is shown. Otherwise it:
1. closes its spare window;
2. sends `handover {ms}` to each linked profile's extension: for up to 60 s, that link's drop does not
   clean up, and its tabs stay attached and their hidden windows open (`chrome.storage.local` keeps the
   deadline, so a worker that restarts meanwhile waits too);
3. writes `<runtime>/handover.json` (SR-92): each record's ID, owner, profile, tab, window and flags (and a
   held page's address at its hand-off), the shared-tab marks, and how long ago each client was last seen;
4. answers every later call with "handing over … Retry" and exits without closing its pages.

The next service reads and deletes the file at start when it is under two minutes old, seeds its client
table from it, and on each profile's link adopts that profile's pages: the extension gives a handed-over
tab a fresh debugger session (the old one has the old service's domains enabled and scripts registered),
and the service rebuilds each record with its old ID, keeps a hidden window rendering and re-hides it.
A page its owner holds is not attached: the service asks the extension for its tab (one closed in the
gap is not taken back) and keeps the record paused and handed, with no debugger, its address the one it
had at the hand-off (never the tab's now) and its site lease, until the owner's hand-back attaches it,
as the old service would have. A file with such a record is format 2, which a
service from before does not read: it takes nothing, and the owner's tab stays theirs. It then sends
`handoverDone`, and the extension cleans up
whatever was not taken back, as after any dropped link. A call that arrives meanwhile waits for that, up
to 60 s. A client that gets "handing over" retries for up to 30 s, so an agent sees nothing but a slower
call.

A first install uses the Store bridge, unless it asks for more profiles or its own extension folder; a later
one keeps what `config.json`'s `storeBridge` says, and unset means unpacked. The Store bridge has its own
version in `onboarding/store-package.json`. Chrome updates it by itself: a newer version is accepted when
Google signed it and its manifest is the reviewed one but for the version (`store.rs`,
`store_signature.rs`). The engine compares the worker's `code` with the pin, or with the newer version its
manifest names, and reports `staleBridge` and `storeUpdate` for a mismatch or missing code.

The unpacked extension and the service share a version. Tests hold the manifest to the crate and
`CODE_VERSION` in `background.ts` to the manifest. Chrome can keep running an older worker under newer
files, across its restarts too (Chrome 158 ran the worker of 0.6.2 under the files of 0.6.8), and
getManifest() then names a newer version than the code. The hello names both (`version`, the
manifest's, and `code`, from 0.6.8); a link whose code is not the service's version, or names none, puts
`staleBridge` in status, until the link drops, and the code's version in `phantab.log`. The engine then
reloads the bridge itself (`engine/reload.rs`): it opens the bridge's `reload.html`, a page of the files
on disk that calls `chrome.runtime.reload()` and then closes its own window, in a hidden window with
the `createWindow` op every bridge version has. Left to the reload, Chrome 158 shows the New Tab page in
that tab and shows its window, so the engine keeps the window hidden (`keep_hidden`) until the reload
ends, then closes the tab through the new bridge if it still shows the reload page or the New Tab page. Only when Developer mode is on in that profile (Secure Preferences
`account_values.extensions.ui.developer_mode` in a profile that syncs it, else
`extensions.ui.developer_mode`: Chrome turns an unpacked extension off when it reloads with it off), the
bridge's files are the service's version and hold the page, the profile holds nothing a reload would
lose (no agent page, none being opened, no kept window, no handover), the link has been up 20 s, and no
reload failed in the last hour (a page Chrome did not open, a minute). Developer mode is read as on,
off, not set (Chrome reads that as off, so no reload) or unreadable, and the last two are said as
unknown, never as off. The check that the profile is idle and the mark that it is reloading are one
step under the state lock; from then until a new worker's handshake names the service's code, or 60 s
pass, an open or attach in that profile waits for it (`use_profile`) and a handover is refused, while
other profiles go on. An open or attach holds the profile (`using`) until it returns, so a reload never
starts under one. The reload state outlives the link's drop: a handshake from the same worker, from a
new worker on old code, or none within 60 s are each a failure of their own, and status says them as
`bridgeUpdate` per profile, which `phantab update --health` reads. For `CONNECTING` (30 s) after the
service starts, a profile with no link is `connecting`, not `closed`: a bridge connects within seconds
of a start, and health run just after a handover must wait for it. Each MCP process sends its build,
pid, start, client app (MCP's `clientInfo`), front and last switch (`front`, `switch`; null
until a process has a front, `FRONT_PROTOCOL` in `paths.rs`) with its 30 s heartbeat, and the reply names
the service's build (a service before 0.6.17 answers `{ok}` alone). Status lists those heard in the
last 75 s under `mcp`, never by client id, and `mcpSettling` while the service is younger than a
heartbeat and a client it knows of (a handover's, or one that called) has not beaten yet. Health reads
both, and marks each process on another build `switching`, `restart` or, when the service lists no
`front` at all, `unknown`; `browser_status` drops them. A bridge from before handovers
(no `handover` op) cannot pass its agent pages on, so the handover is refused until they close, and the
next service reloads that bridge itself. The welcome names no version since 0.6.9, so no bridge reloads itself
(0.6.3 to 0.6.8 did when it named another version, and turned themselves off with Developer mode off).
`SERVICE_PROTOCOL` and `BRIDGE_PROTOCOL` are accepted from `MIN_SERVICE_PROTOCOL` and
`MIN_BRIDGE_PROTOCOL` up, so the old and new halves of an update keep talking while it settles.

## Names and constants
| Thing | Value |
|---|---|
| Runtime dir | env `PHANTAB_RUNTIME`; else Windows `%LOCALAPPDATA%\phantab`, macOS `~/Library/Application Support/phantab` |
| Event log | `phantab.log` in the runtime dir: link up (extension version and worker) and down (reason), calls that timed out or ran past the client's 90 s, pages Chrome detached, sign-in calls that answered `failed` with their reason; at 256 KiB it becomes `phantab.log.1` (`event_log.rs`) |
| Call times | `timing.log` beside it, cut the same way: one line per engine call with its method, milliseconds (its wait in the queue included) and `ok` or `failed`, nothing of the page or the client |
| Native host name | `dev.phantab.bridge` |
| Bridge HTTP upgrade | `Upgrade: phantab-bridge` on `/bridge` |
| Health | `{service:'phantab',version:<crate version>,protocol:1}` |
| Bridge protocol | 1; the welcome names the events the extension should send (`events`) |
| Window token | `PHANTAB-<uuid>` |
| Extension | its own key and ID (`extension/manifest.json`, `extension/extension-id.txt`) |
| Client id env | `PHANTAB_CLIENT` |
| Seal HKDF info | `phantab-sign-in-seal-1`, the wire contract with sign-in providers |
| MCP server key in client configs | default `phantab` (`install --server-name` picks another); tools are then `mcp__phantab__browser_*` |
| MCP tools | 16: `browser_status`, `browser_connect`, `browser_open`, `browser_pages`, `browser_tabs`, `browser_attach`, `browser_snapshot`, `browser_act`, `browser_wait`, `browser_show`, `browser_resume`, `browser_screenshot`, `browser_close`, `browser_sign_in`, `browser_sign_up`, `browser_save_authenticator` |
| Provider env allow-list | includes `PHANTAB_RUNTIME` |

### Keeping results small
Every byte a tool returns costs the agent tokens, so the MCP surface is built to say little:
- `browser_snapshot` gives the page as lines, not JSON, and on a repeat only what changed; `full` asks
  for the whole page again. A repeat compares control lines whole, place included, so a control that
  moved is new at its new x,y. It names up to 5 controls gone and counts more, saying an earlier x,y may
  be stale; text lines gone are counted. A repeat that would not be much shorter is the whole page.
- `find` searches up to 11 parts of the page (a search cut short says where to read on) and keeps only the controls whose text or name holds
  it (never a place, id, href or value) and the text lines that do. A word is worth `ln(1 + lines /
  lines holding it)`, so a rare word counts most and a common one still counts; a line worth under a
  third of the best is counted, not shown. The best come first up to 4,000 characters of text and
  2,000 of controls, in page order, and the rest are counted. A short line (60 characters at most)
  brings the lines after it up to the next short one, a longer line comes after the nearest short line
  above it, and `…` marks each run left out. A line past 1,000 characters is cut around the match. A
  find is not kept as the last snapshot, so the next diff is against what the agent last saw whole.
- `browser_act` takes `then` (more actions, in order) and `snapshot` (the page after them), so a run of
  steps and its check is one call. A wait among its `steps` is the service's own `wait`: `["wait"]` until
  the page stops changing (`page_js/settled.js`, `engine::read::settle`), or `["wait", text, seconds]`.
  It is not a write, so it takes no turn on the page. A wait whose time runs out returns the page's
  snapshot with the failure. `browser_open` takes `snapshot` (the new page, read at once).
- Results show page ids by their first 8 characters and leave out page fields unchanged since the last
  result for that page.
- `browser_wait` and `browser_show` take `verification` (README § When a site asks if you're human);
  `browser_connect`, `browser_open`, `browser_tabs` and `browser_attach` take `profile` (README § Another
  Chrome profile, THREAT-MODEL SR-76). Every result may carry `verification`.
- `engine/site_turn.rs` gives a site's check or sign-in to one session at a time; the others' `verification`
  says they wait (README § One check or sign-in per site, THREAT-MODEL SR-107). There is no queue and no
  stored owner: a page has the turn while its own record holds a live check or a running sign-in, so a page
  that goes takes its turn with it. A waiting page remembers the document it showed when the other one
  ended, and asks for a check of its own only once it shows a newer one.

## CDP layer (`phantab-cdp`)
This crate is the subset of puppeteer-core that the engine uses, written for exactly one page and any
transport.

- `Transport`: `send(session: Option<SessionId>, method, params) -> Result<Value>`, plus a stream of
  `TransportEvent::{Event{session, method, params}, Closed(reason)}`.
  - **Extension relay**: the root session is `None` (the tab itself, through `chrome.debugger`). Child
    targets (OOPIF iframes) have flat session ids. Their events arrive tagged with a `sessionId`.
    Only the events phantab reads cross the relay: `phantab_cdp::EVENTS`, which the bridge welcome
    hands the extension and the bridge enforces too. A newly matched event goes on that
    list. A test in `cdp_methods.rs` fails until it does when the code reads it in a shape the scan
    knows (a match arm, a `match` or `let` pattern, `==`/`!=` with the literal on either side or
    with `Some` of it on the right, `matches!`, an inline list's `.contains` or a `const`). Filed as a
    command instead, it fails another test, which wants every command name sent from a call. The
    service can read an event only by its exact name: a prefix literal (`"Page."`,
    `format!("Page.{e}")`, `starts_with("Page.frame")`) fails a test, and a name split at its dot is
    not seen.
  - **`Connection`** (isolated-headless, tests): browser-level connection, over Chrome's debugging pipe
    (`Connection::pipe`, JSON plus a NUL byte each way) or a WebSocket (`Connection::connect`). The
    page's root session is the id that `Target.attachToTarget{flatten:true}` returns.
- `Page::attach(transport, root_session, PageOptions{protocol_timeout: 15 s})` does the following:
  - Enables Page, Runtime and lifecycle events. Network and Audits are **never** enabled, on purpose:
    they are 80–95% of a heavy page's traffic.
  - Turns on auto-attach (flatten, wait-for-debugger), tracks the frame tree, OOPIF child sessions and
    the default execution context per frame.
- The engine uses these methods. Each follows the puppeteer call of the same purpose:
  - `url()`, `main_frame()`, `frames()` (every frame, including OOPIFs, with url, parent and detached state).
  - `evaluate(frame, js_function_source, args)`: `Runtime.callFunctionOn` with returnByValue and
    awaitPromise, in the frame's `phantab` isolated world (`Page.createIsolatedWorld`, kept per frame
    and document; THREAT-MODEL SR-34). It waits for the frame's context the way puppeteer does.
    `evaluate_main` runs in the page's own world, for the documented exceptions and the tests.
  - `evaluate_handle(...) -> JsHandle`, `JsHandle::evaluate(js_fn, args)` (the handle is the first
    argument), `JsHandle::dispose`.
  - `frame_element_box(frame) -> Option<BoundingBox>` in page coordinates (puppeteer
    `frameElement().boundingBox()`).
  - `screenshot_jpeg(quality) -> base64`; `capture(png, quality, clip)` for a PNG, a full page
    (`full_page()`) or an element (`element_clip(el)`, scrolled into view, in document coordinates).
  - `set_viewport(Option<(w, h)>)`: `None` clears the override; `viewport()` is the size it set.
    `emulate_focus(bool)`.
  - `goto(url, timeout)`: waits for DOMContentLoaded, or same-document navigation; errors like puppeteer.
  - `mouse_click(x, y)`, `mouse_wheel(delta_y)`, `mouse_reset()`, `key_down(key)`, `key_up(key)`,
    `key_press(key)`, `type_text(text)`. These use puppeteer's US keyboard layout table (Apache-2.0,
    attributed).
  - Selector helpers with puppeteer semantics, in the main frame: `click_selector`, `fill`
    (`Locator.fill`), `select` (`page.select`), `eval_on_selector`.
  - `closed()` watch and `close()`.
- `CdpError` classifies errors as `is_timeout()` and `is_navigating()` (context destroyed, cannot find
  context, detached frame, inspected target navigated) instead of matching message text. Display
  strings keep puppeteer's wording where the engine shows them: "… timed out", "Navigation timeout of
  30000 ms exceeded". The engine follows a command's "… timed out." with why it most often happens (a
  hidden window's renderer runs at idle priority unless quiet debugging's second flag is on) and what to
  do. An attach's set-up commands and each document's `Page.createIsolatedWorld` get `attach_timeout` (25 s on relay pages), not the 15 s
  `protocol_timeout`, because that renderer answers them itself.
- `Browser::launch(LaunchOptions{executable, headless, user_data_dir, args})` uses
  `--remote-debugging-pipe`, so no port is open (THREAT-MODEL R13). On Windows Chrome inherits two pipe
  handles named by `--remote-debugging-io-pipes`; on macOS they are fds 3 and 4. A
  `--remote-debugging-port` in `args` selects the old route (DevToolsActivePort, then a WebSocket).
  `Browser::connect(ws_url)` attaches to a Chrome that is already running. It provides `new_page()`,
  `pages()` and `close()`. It serves isolated-headless and the tests.

## Window control (`phantab-window`)
The `WindowControl` trait: `arm_hide(spec) -> Guard` (`guard.settle() -> Option<Handle>`), `find(token)`,
`hide(h)`, `show(h, maximize)`, `snapshot()`, `quiet(&QuietRequest) -> QuietState`,
`quit_browser(&Browser)`. Implementations:
- **Windows**: Win32 through the `windows` crate, with these parts:
  - The `EVENT_OBJECT_SHOW` WinEvent hook runs on its own thread with a message pump, under per-monitor
    DPI awareness.
  - The window is matched by rect at its DPI and by being a chrome.exe process. The token is confirmed
    in the title. A window that is never confirmed is restored with `SW_SHOWNOACTIVATE`.
  - Show never activates the window: `SW_SHOWNOACTIVATE` (or `SW_SHOWNA` when already maximized), sized
    to the work area of its own display for a maximize, then `SetWindowPos` into the topmost band and straight back out with
    `SWP_NOACTIVATE`, which puts it above every ordinary window without taking the owner's keyboard. The
    foreground lock refuses a background process `SetForegroundWindow` and Chrome's focus, so the old
    show left the window behind the owner's active app. `show` answers whether nothing the owner works in
    still covers it: windows it owns, click-through ones, cloaked ones (another virtual desktop, read with
    `DwmGetWindowAttribute` from dwmapi.dll loaded at first use, SR-58) and topmost ones other than the
    owner's foreground app do not count. When something does cover it, its taskbar button flashes
    (`FlashWindowEx`) and `browser_show` says `onScreen: false` with a `note` (a verification check's
    `verification` field too). The extension's `focus` op then gets `window: false`, and an extension
    before 0.6.3, which would ignore it, gets no `focus` at all. Hide is `SW_HIDE`.
  - `keep_hidden` (SR-61): a keeper thread holds one `EVENT_OBJECT_DESTROY`..`EVENT_OBJECT_SHOW` hook
    per Chrome process that owns a kept window, scoped to that process, and hides a kept window again at
    its show. A process's hook goes when its last kept window is released or destroyed, or when the
    process ends: the keeper holds each hooked process open with `SYNCHRONIZE` (so its id cannot be
    reused while hooked) and waits on it with its messages. A hook that cannot be set fails only the
    calls for that process. A call the keeper does not answer in 5 s fails, with its window still kept;
    a keeper thread that quits with windows still kept is started again. Each new hook hides its
    process's kept windows shown while it had none, after answering its calls, and a window let go
    unwatched is hidden first. A release waits for a keeper hide of that window under way. The thread
    ends when none is kept. The engine hides the window whatever its keep answers; a hand-back that fails
    with its window hidden marks it hidden, and `show` shows such a window again. Chrome misses a hide
    that cuts into its own show and then draws the page at the monitor's full rate for good, so 3 s after
    each keep or re-hide the keeper sends the window the `WM_WINDOWPOSCHANGED` of a hide (`tell_due`).
  - `quiet` adds or removes `--silent-debugger-extension-api` and `--disable-renderer-backgrounding`
    (`START_FLAGS`), and only those, on the HKCU Run values
    and this user's own `.lnk` shortcuts (the user Start menu, Quick Launch with its `User Pinned`
    folders, the user's Desktop) that start the configured Chrome, or the `chrome_proxy.exe` beside it
    (installed web apps); on, it changes only those on the configured user-data dir. It does the
    same for the open command of Chrome's `ChromeHTML` and `ChromePDF` types (links, web pages, PDFs),
    which starts Chrome when it is closed: the machine's command is read and a copy with the flags goes
    under HKCU `Software\Classes`, which Windows prefers (`linkTypes` counts them). A `phantabCopy` value
    beside it marks it as phantab's: each pass makes it anew from the machine's command, and deletes it
    when that is gone, names another Chrome, or the flags are off. A command without that mark (a Chrome
    installed for this user) only gains or loses the flags.
    All users' shortcuts (the `ProgramData` Start menu, the Public Desktop) and
    those on a `OneDrive` Desktop are read but never written: `sharedShortcuts` and `syncedShortcuts` list
    the ones not in the asked mode. A shortcut or link type it cannot write is reported (`unwritable`), and tried
    again at each bridge connect while quiet is on. It then reads the running browser's command line:
    `running` is whether the browser on that user-data dir has the first flag, `runningPriority` the
    second. The second keeps the renderers of hidden windows at normal priority: Chrome otherwise runs
    them at idle priority, and each navigation can start a new one, so setting a process's priority once
    does not last. With 2 cores kept busy (2026-12, a throwaway Chrome, two runs), a page's median answer
    took 7,338 and 622 ms at idle priority, 7 and 48 ms with the flag; with nothing else running, 4 to 6 ms
    either way.
  - `quit_browser` is the Restart Manager's shutdown of that one browser process, registered by pid and
    start time: Chrome is asked to end as at a system restart, saves its session and exits itself.
    Nothing is forced. It returns the pid and the arguments the browser was running with. The shutdown
    and the wait for the exit share one deadline (`QUIT_WAIT`).
- **macOS** (`mac.rs`, compiled everywhere, so its logic is tested on any OS): `quiet` writes or
  removes the `dev.phantab.chrome` LaunchAgent (`RunAtLoad`, `open -a <Chrome> --args <flags>`), never a
  plist without that label, and reads the running browser's arguments with `ps`. `quit_browser` is a
  `SIGTERM` to that one pid, then a wait for it to exit (`docs/MAC.md` Q4).
- **Noop**: for headless test lanes.

### Quiet debugging in the engine
- The answer is install's: `quiet-debugging.on` or `quiet-debugging.off` in the runtime dir. Install
  asks at a terminal (default yes) unless `--quiet-debugging on|off` gives it; with neither, nothing
  changes and install says how to turn it on.
- While on, the engine applies `quiet` again at every bridge connect, so a new Chrome shortcut or an
  updated Run entry gets the flags, and keeps the answer for `status` (`quietDebugging`, with a plain
  `note` while the running Chrome lacks either flag).
- `restart_quiet` (CLI `phantab chrome restart-quiet`, at a terminal on a typed y only; no MCP tool
  reaches it) needs quiet on, `chromeExecutable`, and no agent pages. When the browser on the configured
  user-data dir runs without either flag, it calls `quit_browser`, starts that Chrome again with the
  switches it was running with (`--proxy-server` and the like are kept; positional URLs and the sign-in
  entry's `--no-startup-window` are not), `--user-data-dir` when none was named and it is not Chrome's
  default, both flags and `--restore-last-session`, and waits for a new bridge link (not the one from
  before the quit). The quit, the start and the wait fit one budget inside the CLI's 90 s call timeout.
  A Chrome asked to close that still runs after the quit's 45 s gets an answer that says so, and the
  engine watches that process for 2 more minutes and starts Chrome the same way if it closes, so a slow
  close does not leave Chrome closed. Until then no page opens in it, and a handover and `shutdown` are refused.
  From the ask to the start, no other profile is started either.
  Another browser started on that dir meanwhile ends the watch. On Windows a Chrome counts as closed
  once it has an exit code and holds no handle: Windows can take over a minute more to free a big one's
  memory.

## What a site can tell
Sites' bot checks score how a tab behaves, and a score past their line walls the page with a check
(Amazon's `/checkpoint/continue`, an "I am human" box on the site's own page). Phantab never passes one;
it tries not to earn one, by acting like the owner's own tab where Chrome lets it:
- A click by selector is a person's press in every window, a hidden agent window too
  (`click_selector_in`): the pointer moves to the element, presses and releases, so the page gets
  trusted pointer and mouse events at a point with `detail` 1. It was once a DOM `click()` in hidden
  windows, an untrusted click at 0,0 with no pointer events, and Amazon walled the owner's account
  pages after a run of them (`a_selector_click_in_a_hidden_window_is_a_persons_press`).
- A site's own "I am human" box, with no provider frame and a plain title, is a check like any other
  (`VERIFY_STATE` and `look-quiet.js` say `humanCheck`, which the two must read alike): a wall when
  nothing else in its form asks to be filled, else a widget until it is ticked. A wall is handed over
  after its grace and hands back only once the page goes on, not at the tick.
- A title is a wall by itself only when no ordinary page has it: Cloudflare's "Just a moment..." and
  "Attention Required! | Cloudflare", and the words that ask whether you are human ("Are you a
  robot?", "Verify you are human"), each as the whole title, read by its letters in any script.
  "Security check" and "One more step" are in ordinary titles too (Google's "Security Checkup"),
  and so are the human words inside a longer title (a post named "Are you a robot? Introducing…";
  a news site's own check ends its title with them as well), so they count only beside a sign of a
  check: a check's frame that shows; a shown element with "captcha" in its id, class or name
  ("recaptcha" as a word of the name aside: its badge and terms line are on every page of a site
  that scores its visitors unseen; the picture challenge that reCAPTCHA puts up when it does ask
  is a frame of its own, and a mark once it shows); a shown picture with "captcha" in its address,
  inside a form with a field to type into, which asks for what the picture shows, or in no form
  within three parents of a field in no form, as a page that sends its answer by script has it (a picture
  anywhere else is an illustration, as a post about captchas shows them); or a page with at most
  three controls (`NEARLY_EMPTY`) and no field to type into, which is a page that waits, a slider
  or a lone button. An ordinary page under such a title is the agent's to use, as it is the
  owner's (`a_loose_title_is_a_check_only_beside_a_sign_of_one`), unless it names an element of
  its own for a captcha: a post whose markup carries a `tag-captcha` class is still handed over.
  The rule gives something up, knowingly: a check a site draws itself under a loose title, with no
  provider's frame, nothing named for a captcha and more on the page than three controls or a
  field to type into (a slider inside the site's own navigation; a typed word check whose markup
  says "puzzle", or whose picture sits in a form with no field of its own) is not recognised, and stays
  the agent's page as such a check under any other title always did. Before this rule the title
  alone took those, and every ordinary page with the words. A small page with no field (a two-button
  "Security check: was this you?") is still taken for a check.

What a site can still tell, and why it stays:
- A hidden agent window's viewport is emulated (1280x900) inside a window of another size, so
  `outerWidth`/`outerHeight` and an event's `screenX`/`screenY` do not add up as in a real window. A
  real window of that size needs the window lane.
- `click_xy` and a selector click start where the pointer is, with no path to the target.
- `Page.navigate` (open, navigate) sends `Sec-Fetch-Site: cross-site` and no `Referer`, where a typed
  address sends `none`; CDP has no way to send it as typed. Clicked links send what a person's would.
- Pace: an agent reads and moves faster than a person.

## Test lanes (`docs/TESTING.md`)
1. Unit tests in every crate. They run offline on any OS.
2. CDP lane: `phantab-cdp` against real Chrome over its debugging pipe, on fixture pages served from a local
   HTTP server. The pages include cross-site iframes on 127.0.0.1 vs localhost, so OOPIFs are covered,
   along with shadow DOM and slow pages.
3. Engine lane: the full service against a **CDP-backed fake extension**, which implements the bridge
   ops on a real Chrome over CDP. It covers engine, service, MCP and CLI end to end, with no extension
   and on any OS.
4. Real-extension lane: Chrome for Testing (or branded Chrome, through `Extensions.loadUnpacked`),
   the built TS extension, and a test-only native host name, so the owner's registration is never
   touched.
5. Window lane: real headful windows, hidden and shown (Windows only; Mac window findings are in
   `docs/MAC.md`).
6. Golden-file lane: phantab's wire formats and known-answer vectors (the MCP tool list, the seal)
   compared with golden files checked in beside the tests.

Tests that need Chrome read `PHANTAB_TEST_CHROME` (an executable path). Without it they **skip at
runtime**, printing why. They are not `#[ignore]`d, so `cargo test` stays one command.
