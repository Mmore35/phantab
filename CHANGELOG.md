# Changelog

What changed in each release. Numbers in brackets are pull requests. Releases are on the repository's
Releases page; `CONTRIBUTING.md` says how one is made.

## Unreleased

### Fixed
- When a site offers a code alongside a passkey after sign-in, the agent can enter an authorized emailed code without waiting for you.
- An agent that fills in a field, types after a click or signs in now goes on after a password manager's menu,
  such as Bitwarden's, opens. Chrome disconnects Phantab when that menu opens, and the text was cut off or the
  sign-in answered `detached`. Phantab now lets the menu open and go first. Filling a field, or a step right
  after a click, takes up to about a tenth of a second longer for it, and about a second the first time the
  menu opens on a page.
- A page that was busy for more than half a second as that menu opened could keep Phantab off its tab until the
  page was left, and a sign-in there answered `unknown`, which stops the account. Phantab now reconnects once
  the page is free again. One case is left, in Chrome itself: a password manager that takes its own menu away
  the moment a busy page is free. Showing the page with `browser_show` works there.
- After a passkey sign-in that such a menu cut off, the page's later passkey requests went past the password
  manager until the page was left. They reach it again.
- Typing in a field that does not take the focus, such as one behind a dialog, is refused. The text used to go
  to the field that had it.
- The Bitwarden and guardrails guides now explain why an agent can open a site on your ask-first list
  when you're already signed in and who can grant approval.

### Performance
- A page an agent has open but is not using no longer keeps your processor busy (Windows). Three seconds after the
  agent's last action Phantab stops making Chrome draw it, and starts again with the next one. An agent's wait,
  a page still opening and a trace count as use. The page still counts as visible, and its timers and loading
  go on; its animations, and anything a page does frame by frame, slow down meanwhile.

## 0.6.30 (2026-12-31)

### Changed
- Phantab Live is just its address. Open it on any phone or computer signed in to your private network as you,
  keep it open, and that is all: no link to connect with, nothing that expires, no limit of eight browsers.
  `phantab watch --phone` prints the address, and `--forget-phones` is gone: remove a lost device from your
  private network instead. Agents' pages stay off the address, isolated ones now too.
- `phantab watch` opens that same address on this computer, when it works from here over plain HTTP. Before, it
  opened a second page that ended at every reload, restart and after eight hours.
- A request opens by itself at the top of Phantab Live on the computer too, and on a phone left alone for a
  while: no **Do it here** or tap first. **Open in Chrome** moves it to its Chrome tab and keeps it there,
  and the next request still opens by itself. While you use a page of your Chrome in Live, handed over or
  taken with **Take control**, its agent cannot read it.

### Performance
- Phantab Live costs next to nothing while you are not looking. A page in a background tab or on a locked phone
  asks nothing and runs no timer; before, its clock went on every second. One in sight with nothing to show asks
  6 times a minute, from about 60, and still shows a new request within a second.

### Fixed
- Asking to show a verification check while Phantab waits for it to clear now brings it to the owner on the first request.
- Phantab Live can stay open day and night. From this version on, a page left open across an update loads the
  new one by itself, once nothing on it is in use. Reload one that is open now a last time. Coming
  back to the page no longer waits up to 10 seconds for a question the network had lost.

## 0.6.29 (2026-12-28)

### Changed
- One agent at a time gets a site's human check or sign-in; the others wait and share the result. Before, every
  agent's page brought you its own "are you human" check for the same site, and several could sign in at once,
  which sites answer with "too many requests". A waiting agent is told to use `browser_wait`, then opens its page
  again. Pages of one agent, other sites, other profiles and checks inside ordinary forms do not wait.
- A human check or passkey request nobody answers in 15 minutes now closes the page the agent opened, and the
  agent is told why. Left open, such a page could go on reloading itself. Your own tabs, pages you already
  held, isolated pages and forms with a check in them stay open.

## 0.6.28 (2026-12-28)

### Changed
- Phantab Live works at the plain address Tailscale gives, with no HTTPS certificate: `phantab watch --phone`
  prints one link that connects every phone and computer, this one too, with one tap, and
  `phantab watch --forget-phones` disconnects them all. It replaces the typed pairing code and the **Paired
  browsers** panel; browsers paired before stay connected. Agents cannot open that address. [179]
- Phantab Live is one page. A request opens by itself at the top, live and ready to use, and goes away when it
  is done; others wait in rows under it, and the agents' moving pictures are below. There is no second page to
  open, reload or go back from, and a link to one check opens the same page. **Done** hands a page back,
  **Skip** turns a check down (they were **Return to agent** and **Not now**), and the settings, page pickers,
  labels and explanations are gone. [179]
- On a phone a finger scrolls the page you control, a held press drags and two fingers zoom. A tap on a text
  field brings up the keyboard, as on any page, with the field in view above it, and what you type goes into
  the page as you type it. There is no separate typing box or keyboard button. Input goes out in order and joins up on
  a slow connection. [179]
- A page your agent handed over in Chrome comes into Phantab Live by itself on a phone, when you open Live or
  touch it. On the computer it stays an ordinary tab until you press **Do it here**. [179]
- A sign-in you type on a phone in Phantab Live hands itself back a few seconds after it went through, unless
  you touch the page. **Done** is there for everything else. [179]

### Performance
- The agents' pictures on Phantab Live move at up to 20 a second, from about 6. [179]

### Fixed
- A request on Phantab Live no longer sticks at "Connecting…". Each picture, press and reload waited for every
  agent's running call to end; now it waits only for calls on its own page. The views a reload or a lost
  network left open no longer lock the phone out either. [179]
- Phantab Live keeps its place: a lost answer, a phone that was locked or in another app, an agent that thinks
  for a few minutes or signs in no longer empties the page or closes the request you have open. A connected
  phone also comes back by itself after a service restart; the computer's own page is opened again. [179]
- A picture on Phantab Live, or in a view of a page you were handed, no longer stays one change behind the page
  until it changes again: now and then Chrome kept sending the old one, seen in tests on a Mac. [179]
- Several lines pasted into a page on Phantab Live go in as they are. Each line's end pressed Enter, so a chat
  sent the first line alone. [179]
- A check the site turned down for good now says so inside Phantab Live, where it said only that it ended. [179]
- A check Phantab Live does not find on its page opens near enough to touch, where it showed the whole page with
  the check too small for a finger. [179]

## 0.6.27 (2026-12-27)

### Fixed
- Chrome's debugging bar no longer comes back with quiet debugging on when a closed Chrome is started by a link,
  web page or PDF opened from another program, or by the shortcut of a web app installed from Chrome (Windows).
  When an agent finds Chrome closed, the error now names the switches to start it with: agents started it
  without them, and the bar stayed until Chrome's next restart.
- A link you click in another app (your mail, a chat) no longer opens unseen in a hidden agent window. Chrome
  opens such a link in the window used last, which could be an agent's; it now comes to your own window, in
  front. Links to the Chrome Web Store, and now and then one whose page forwards by script the instant it
  loads, are still missed. [194]

## 0.6.26 (2026-12-27)

### Changed
- When several saved logins fit the site, or the `account` given matches none of them, `browser_sign_in` and
  `browser_save_authenticator` list the site's logins in `logins`: each one's username, whether it holds a
  passkey, and its name in the vault where the username alone does not tell it apart. Before, agents got only a
  count and tried one spelling after another. Passwords, codes, keys and other sites' logins stay hidden. Only
  the built-in Bitwarden source lists them. [184]

### Fixed
- Windows and Mac Setup recognize Chrome profiles with custom folder names such as `Work`, so reopening
  Setup no longer reports a broken installation for those profiles.
- Changing the Chrome profile or user data folder with `phantab install` now stops the idle service or explains why it kept running.
- A saved passkey whose user handle phantab cannot use (seen with PayPal, `key-shape-user`) is no longer refused:
  white space in it is dropped, and one that still does not read or is over 64 bytes is left out. The passkey
  then signs in wherever the site names the passkey it wants. If the site does not take it, the wall says
  `key-shape-user` or `key-shape-user-long`. [185]
- After a site takes a saved passkey, its login form still showing is no longer read as `next-step` (seen with
  PayPal, which keeps it up for seconds while it signs in). phantab waits for the page, up to 15 s; if the form
  stays, the answer is `submitted` with `form-still-shown`, whose `next` says to read the page before trying again.
  On a page with only a passkey button that silently asks again, the wall now comes after up to 15 s. [191]
- A saved passkey that signed in just as its page moved on was now and then reported as the wall `asked-late`:
  a page between two documents answers no read, and a new one on the same path starts its counts again. phantab
  took both for a no. It now asks again, and tells the documents apart. [191]
- The wall `no-control` says that some sites show their passkey button only once they remember the account. [185]
- The Chrome Web Store bridge works in a usual profile whose folder is not `Default` or `Profile <n>`, which
  Chrome makes when it is started with `--profile-directory`. Install took such a profile, and then every page
  was refused with `select a standard Chrome profile`. [187]
- When the Store bridge is also installed in another Chrome profile, the error names that profile. [187]
- After the bridge is removed from a second Chrome profile, as the error asks, pages open again. Chrome keeps
  an empty record of a removed extension, and phantab took it for an installed one, so every page stayed
  refused. [190]
- `phantab install --profile` saves the folder's name as it is on disk: `default` in place of `Default` was
  taken, and then every page was refused. It refuses Chrome's Guest and System profiles. [187]
- Remote viewer tests no longer send requests to another test's service when it takes the same port. [186]

## 0.6.25 (2026-12-25)

### Fixed
- `browser_sign_in` finds the button of a login page that badges it "Last used" (seen on Shopify's login), where
  it answered `no-clear-submit`. [182]
- `browser_sign_in` with `passkeyOnly` presses the page's passkey button also when the form beside it has no clear
  submit button of its own, where it answered `no-clear-submit`. [182]
- A page that asks for a password, with a saved login that holds only a passkey, is no longer handed to the owner
  as a site that wants their passkey: the wall says `passkey-only-login`, and `next` says what to try. With
  `guardrails` at `light` or `full` it is handed over as before. [182]
- A saved passkey phantab does not take says which field is at fault (`key-shape-counter`, `-site`, `-id`,
  `-user` or `-key`, in place of `key-shape`). A key Bitwarden holds with standard base64, a site name in
  capitals or a plain 0 as its count now loads. [182]
- The walls `no-control`, `no-login`, `several-logins` and `none-saved` of `passkeyOnly`, and `ambiguous`, say what
  to do next: ask the owner which account to use, where agents tried one spelling of a username after another. [182]

## 0.6.24 (2026-12-24)

### Fixed
- A sign-in, sign-up or authenticator save on a page Chrome cut phantab off from answers `failed` /
  `detached` and says what to do, where it answered only `error`. [174]
- A sign-in that gave up while the password or code was in the page, and could not confirm it was cleared,
  now holds the page until it is, as one that submitted already did. [174]
- `phantab.log` keeps each page Chrome cut phantab off from, and each of those calls that answered
  `failed`, with its reason. [174]
- When no other extension's frame was seen in such a tab, the error gives the reason the page could not
  be reached again, where it blamed an extension nobody saw. [174]
- A hidden page that does not answer, or cannot be opened, on a busy computer: the error now points to
  `browser_status`, which says when Chrome runs without the switch that keeps hidden pages at normal
  priority, also while the debugging bar still shows, and that `phantab chrome restart-quiet` puts it on. [174]
- `browser_sign_in` answers `wall` with the reason `captcha` on a login page with a human check whose own frames
  do not answer (seen on Shopify's login), instead of `not-ready` on every call. [171]
- The error of a hidden page that another extension's frame keeps detached names `browser_show`, which gives the
  owner the same tab with a half-done sign-in still in it, instead of only a retry or closing the page. [175]
- A hidden page its owner gave back, or one another extension's menu cut off, is attached again also when clearing
  other extensions' frames gets no answer on a busy computer: phantab gave up there without trying to attach.
- Tests: on a busy machine, the test of one agent's snapshots during another's slow navigation and the test of
  how often a wait checks the page no longer fail.
- Tests: on a busy machine, the test that a snapshot reads the page and its website frames at once no longer fails.
- Tests: the Windows test of a window kept hidden when the wait behind it fails no longer times out at random
  when another test shows a window at the same moment. [99]
- Release tooling: a published release can also send its extension to the Chrome Web Store, where Google reviews
  it before Chrome updates anyone. It stops for the owner when the extension would ask for anything new. Off
  until the owner connects the Store account.

## 0.6.23 (2026-12-24)

0.6.22 was never released: its changes are in this version.

### Changed
- A newer version of the Chrome Web Store extension works with this phantab: Chrome installs it by itself, and
  phantab checks Google's signature on it. A version that asks for more permissions still needs a phantab update.

### Fixed
- The live pictures (Phantab Live's previews, the phone view) work again on Chrome 153 and later, which refuses a
  second picture stream on a tab: the extension now ends the one that keeps a hidden page painting first. This
  needs the extension of this version, and on those Chromes so does the next entry.
- Phantab Live asks Chrome again when a preview's picture does not come, so the preview of a page that holds
  still no longer stays empty or shows how the page looked before its last change.
- Tests: the live view's picture rate is held against what the page painted, as GitHub's Macs paint the test
  page only about 25 times a second.
- Running an install again after a switch between the two extensions that failed halfway stops the old browser
  service, so the new extension connects.
- `phantab update` no longer registers phantab again in a client it was uninstalled from.
- Tests: the test of a page that asks before it is left no longer takes screenshots during the reload,
  which could stall it on macOS.
- Tests: a test Chrome that hangs at the test's first window is replaced instead of failing the case.
- Tests: on a busy machine, the test of an authenticator key whose save runs out of time no longer fails, nor does
  the Windows test of what covers a shown window when another copy of the tests runs on the same desktop.

## 0.6.21 (2026-12-23)

### Added
- Tests: the `store-test` workflow checks a Chrome Web Store installation on GitHub's Windows and Apple silicon machines.

### Changed
- A new installation gets the extension from the Chrome Web Store: Setup opens its page and you click Add to
  Chrome, with no Developer mode. It works in one Chrome profile; for several, tick "I use several Chrome
  profiles" in Setup or install with `--bridge-source unpacked`. Existing installations keep what they have.
- Switching an installation between the two extensions stops the browser service, so the new one works at
  once. With agent pages open the service keeps running, and the install says how to stop it.

### Fixed
- `phantab install` with a setting and no client file, such as `phantab install --bridge-source unpacked`,
  keeps the clients already registered instead of stopping with an error.
- `phantab chrome restart-quiet` no longer leaves Chrome closed when Chrome takes long to close, as one
  with many tabs can: it waits the full 45 seconds even when Windows stops waiting earlier, and a Chrome
  that closes within 2 minutes after that is opened again too.
- With light or full guardrails, equivalent key presses now get the same confirmation check.

## 0.6.20 (2026-12-22)

### Added
- With quiet debugging on, agent pages stay fast while other programs keep the computer busy: Phantab
  also starts Chrome with `--disable-renderer-backgrounding`, so hidden pages no longer run at the lowest
  priority. Your own background tabs are no longer held back either. It counts from Chrome's next start,
  or `phantab chrome restart-quiet`.
- `browser_act` can wait among its steps: `["wait"]` until the page stops changing, or
  `["wait", text, seconds]` until a text shows. Acting, waiting and reading the page is one call. A wait
  whose time runs out now also returns the page as it is.
- `timing.log` in the runtime folder keeps how long each piece of work took, such as each step of a
  `browser_act`: its name, milliseconds and whether it failed. It never holds a page's address or content,
  and it stays on your computer.

### Fixed
- Chats of clients on MCP 2026-07-28, such as current Claude Code, follow each install by themselves
  again, hear when the tools changed, and are named in `phantab update --health`. The fix counts from
  the client's next start.
- After Load unpacked, status no longer keeps saying that the Chrome profile does not list the bridge
  until the first task: Phantab checks again by itself once Chrome has recorded it.

## 0.6.19 (2026-12-21)

### Added
- Bookmark `/view` on paired browsers to see waiting requests and active previews together.
  Pair from `phantab watch` over a private HTTPS route with trusted identity. Individual
  check links still work without pairing. An optional redirect keeps old private HTTP
  bookmarks working without serving previews over HTTP.

### Fixed
- When an agent stays on an older build and its switch stalls, `phantab update --health` now recommends restarting that agent.
- When asked for another profile, Phantab now names the one the Chrome Web Store bridge serves and explains how to switch to the unpacked bridge.
- Phantab no longer asks for a Chrome Web Store update when the bridge already runs the pinned Store version.
- Phantab rechecks the Store bridge when Chrome records it after connecting, without a service restart.
- Tests: the rejected widget test no longer takes screenshots during the reload, which could stall it on macOS.
- Live view streams stay at about 30 pictures a second. After a still moment, a fast machine sent up to
  38 a second.

## 0.6.18 (2026-12-17)

### Added
- Work through isolated requests inside Phantab Live. Repeated checks for one waiting task
  stay in the queue while Live is visible, with a Chrome fallback when Live stops refreshing [141].
- Pass the same optional `initiative` to `browser_open` on retries to group human checks in
  Phantab Live. Each waiting page stays accessible [140].
- Watch active agents in Phantab Live’s **Working now** gallery. Preview up to four hidden
  shared workspace tabs at once or open one full size. **Take control** pauses the agent
  on the selected page while work continues on other pages [143].
- Run `phantab watch` locally to see pending checks and handoffs, open their Chrome windows
  and see which sites agents have used recently [138].
- `browser_show` accepts an optional `handoffNote` explaining the owner's next step in the live viewer [136].
- The live browser viewer shows the site and the next step, with zoom, pan, phone scrolling,
  keyboard controls and in-place reconnection. Returning control waits for pending input [135].
- A check the site rejects ("Couldn't verify your browser", "Try again") is set up again on the same
  link: the view says so, and Phantab reloads the page 2 seconds later, up to 3 times. It never presses
  the site's button. The fourth rejection ends the hand-off with the new state `rejected`; results
  carry `resets`, and a check that is gone after a reload tells the agent to fill the form again. A
  page a form brought is not reloaded, which would send the form again, nor one that you or the agent
  reloaded before, which may be one; a page on its way elsewhere gets 15 seconds to arrive first.
  Phantab empties the page just before the reload, so it asks no "Leave site?", which would wait at the
  computer (THREAT-MODEL SR-102) [142].

### Changed
- On phones and desktops, the live viewer streams about 30 frames per second, up from about
  three. Once a check stops moving, the viewer shows a sharp still. If streaming is unavailable,
  the viewer requests each picture as soon as the last arrives (THREAT-MODEL SR-101) [139].

### Fixed
- Lane 4's second-profile case makes that profile's window the active one before loading its copy
  of the bridge. On Windows the copy could land in the usual profile, and the case then failed waiting
  for the second profile to connect, about once in 9 runs; its failure now says connect's last error [137].

## 0.6.17 (2026-12-16)

### Added
- `phantab update --health` names each agent chat still on an older build by its agent app and pid
  (`claude-code 2.1.348 (pid 1234)`), and says whether it switches to the installed build by itself or
  needs its client restarted once (`pieces.mcp[].moves`: `switching`, `restart`, or `unknown` while an
  older service runs). An agent's phantab process now sends its client app with its heartbeat, and the
  service's reply names the service's build [131].
- An agent chat moves to each new phantab build by itself, within about a minute of `phantab update`
  or a rollback, keeping its pages, with no client restart. The installed `phantab mcp` stays running
  as a small front that starts the MCP server proper as a back from the installed binary, warms a new
  back up beside the old one when an install changes the build, and moves the chat at an instant with
  no call in flight. A switch that fails keeps the chat on its build and says why in `phantab update
  --health`. A chat opened before this release needs its agent restarted once [133].

### Fixed
- The Chrome lanes' test Chrome is replaced when it hangs at its first window, which a fresh headless
  Chrome on the macOS runner did about once in 800 launches, failing a case with "did not answer attach
  in 15 s" [132].
- On macOS, an agent window hidden while a page asked "Leave site?" is minimized again when Chrome
  restores it late to draw the dialog, so it is no longer left on the screen [130].

## 0.6.16 (2026-12-16)

### Added
- `phantab update --min-age 48h` selects the highest stable upgrade old enough, even when newer
  releases are still waiting. It reports a blocked installer once as new and remembers it until
  a different build or an explicit `--retry-blocked` attempt. Plain `update` still follows latest
  [124].
- `browser_save_authenticator` saves a site's authenticator key in its Bitwarden login, read from the QR
  code on the site's two-factor setup page and never answered to the agent. `browser_sign_in` then fills
  that site's codes, where it used to stop at `wall` / `code-not-saved` because nothing in phantab could
  put the key in the vault. An earlier key is replaced only when asked, and kept in the login [120].

### Changed
- A snapshot writes a link that opens an authenticator app as `otpauth:` alone. Before, its address gave
  the agent the account's authenticator key [120].

### Fixed
- A click whose release Chrome answered before its press no longer leaves the mouse button recorded as
  held, which made every later click fail with "'left' is already pressed." until the mouse was reset
  [127].
- The follow-click test moves its button with the pointer so a slow runner no longer mistakes movement
  for a cover [126].
- When the Windows install check finds that Windows blocks `phantab.exe` itself while it lets the test
  program run, `install.ps1` now says so, and that `-SkipCheck` will not help. It names the Event Viewer
  logs that record which rule it was, and says nothing was installed. Before, it guessed AppLocker or
  WDAC and pointed at `-SkipCheck` [125].

## 0.6.15 (2026-12-15)

### Added
- `phantab update --health` names every running piece under `pieces`, each with its own state: the
  service, each Chrome profile's bridge, and each agent's phantab process with the build it runs. An
  agent process on an older build is named in `reason` without failing the check. No running service
  is now its own state, `notRunning` (still exit 0), instead of `current` [118].

### Fixed
- On a sign-in's code step, `browser_sign_in` says only that the form accepts a code, no longer that
  the site e-mailed one: it cannot read mail, and a site may have sent a link instead [117].

## 0.6.14 (2026-12-15)

### Added
- `browser_sign_in` signs in to a site that e-mails a code and keeps no password (Claude is one), when
  the agent opts in with `passwordlessSite` and the address the owner authorized in `account`: with no
  saved login for that address it types it on that site's own e-mail step and presses continue. That
  site's code step after it answers `wall` / `emailed-code`; phantab never reads mail, types a
  password or signs up [116].

## 0.6.13 (2026-12-14)

### Fixed
- An update no longer waits for you to finish with a page an agent handed you. The page stays in your
  hands across the restart, with no debugger attached, until you give it back. Services from 0.6.12 and
  earlier still wait, so the step to this version happens once you give such a page back [114].

## 0.6.12 (2026-12-14)

### Added
- An opt-in desktop preview pairs the Chrome Web Store draft with one verified Chrome profile.
  Existing installations keep their unpacked bridge unless the owner switches sources [110].
- `browser_sign_in` accepts `passkeyOnly: true` to choose a saved passkey directly on a mixed
  login page. The call cannot fall back to a password [111].
- Windows Setup reopens as a control center with diagnostics, updates and optional Bitwarden setup [106].
- Native Apple silicon Setup packages the existing Mac installer with profile selection and a first task [106].
- Store draft tooling checks the assigned extension ID against the dashboard public key and local host [106].

### Fixed
- A link mentioning passkeys on a dashboard after sign-in no longer reports `asked-again` [111].
- Hidden Windows tabs and isolated headless pages start with the native passkey picker off,
  including before the first sign-in and after the saved key is removed [111].
- `browser_sign_in` presses an email step's own "Continue with email" button (and a password form's
  "Sign in with password"): it read "with" as another way in, like "Continue with Google" beside it,
  and stopped at `no-clear-submit` before the email was sent [109].
- `browser_sign_in` now tells the agent how to hand the page back after a refusal, a human check or a code
  the saved login cannot supply [108].
- A passkey sign-in whose page was answered by its password manager while phantab asked again no longer
  hands the page over as `asked-late`: the key stays armed and what the page shows next is the answer [107].
- A client now waits up to 25 s for the browser service it starts, however its last run ended:
  about as long as it ever waited, on Windows after a crash. It could wait as little as 5 s (on a
  first start, after a clean stop, and on macOS after a crash), so a loaded machine could report
  "Browser service failed to start" for a service still coming up. A service that cannot start is
  now reported after 25 s, not as little as 5 s; for a call refused by a service handing over, after
  up to about 55 s, not 35 s. Windows Setup's connection check waits 35 s for it, not 15 s, so it
  reports a service that did not respond rather than one that was slow [105].

## 0.6.11 (2026-12-13)

### Added
- Windows Setup checks the live bridge, Chrome profile and agent settings. Chrome extension options
  show the local connection and three first tasks. Local builds prepare a download site and store draft [103].
- Windows x64 users can run Phantab-Setup.exe to choose a profile, add the Chrome extension and try a first task [102].

### Fixed
- A saved passkey now answers a request the page made after it loaded (once a button was pressed or
  a step sent) or on a page a form sent: the sign-in asks that request again where it is, past the
  pop-up that was waiting, instead of handing the wall over as `asked-late`. The page is not loaded
  again and no form is sent again. A request inside a frame is still the owner's [100].
- A saved passkey's virtual key no longer takes a later sign-in's key down on the same tab: Chrome
  keeps one `WebAuthn` environment per tab, and it is now turned off only with the tab's last key,
  and a key's removal finishes even when the call that started it is cancelled [100].

## 0.6.10 (2026-12-13)

### Added
- `mask` on `browser_screenshot`: up to 20 CSS selectors whose matches, in the page, its open shadow
  roots and its website frames, are painted black before the picture is saved or answered, with the
  matches of each counted. It hides only what the selectors match and finds no personal data. A
  masked picture is a PNG, and it is refused with nothing saved, an existing file left as it was,
  when a box cannot be placed for certain or the page moves while it is pictured. A service that
  predates masks refuses the call rather than taking an unmasked picture [96].
- A mint ghost icon for phantab bridge in Chrome's toolbar and on the extensions page [97].
- The browser handoff page shows the same icon in its header and browser tab, and its title names phantab [97].

### Fixed
- The shortcut rewrite could end the whole process with 0xc0000409 (`STATUS_STACK_BUFFER_OVERRUN`):
  a COM apartment that started on one thread as another thread's, the process's last, was ending was
  refused WinRT classes, and the shell's sync-root lookup threw past a frame that cannot unwind. Two
  shortcut passes at once did this, as did the `phantab-window` tests in parallel. Apartments now take
  turns [98].

## 0.6.9 (2026-12-12)

### Added
- `find` on `browser_snapshot`, `browser_open` and `browser_act`: phantab searches up to 11 parts of the
  page and answers only the controls whose text or name holds the text asked for (`a|b` for
  several, case ignored) and the text lines that do, those holding its rarer words first, up to 4,000
  characters of text and 2,000 of controls. A short line such as a heading comes with the lines under
  it, a longer line with the nearest heading above it, and `…` marks lines left out. What is left out,
  cut or unread is said, with how to read it. `find` with `full`, `path`, `textFrom`, `elementsFrom` or
  `snapshot` false is refused, and a find is not the last snapshot a repeat's changes are counted
  from. [89]
- `follow` on `browser_snapshot` and `browser_act`: a control that moved between the snapshot and the
  click (a late banner, rows that traded places) is pressed once where it is now. `browser_snapshot`
  `follow: true` shows the whole snapshot and answers a `followToken`; `browser_act` with that `follow`
  and `["click_xy", x, y]` at a control it showed presses that same element, checked on its whole
  label, what it does (a button's caption, its accessible name), its state and each row, section or
  booking around it up to the booking. Nothing is pressed when any of them changed, the control is
  disabled, went or was drawn again, sits beside a look-alike, is covered or keeps moving. With
  guardrails on, the check reads the element it would press, in its own frame, and the frames around
  it. The click is a service method of its own, so a service from before it refuses it instead of
  clicking at x,y. Ordinary snapshots and clicks are unchanged. [95]
- `browser_show` with `wakeOn: {confirm, error}`: the agent declares a few phrases the site shows when
  the owner's step went through or failed, and gets a `wake` command (`phantab handoff-wait <token>`)
  that exits with `handoff confirm` or `handoff error` the first time one shows as new on the page the
  owner holds, or with `returned`, `closed` or `expired`. Nothing attaches, resumes or acts; only the
  handed-over origin's readable text is read, never fields or editable content, and only the category
  leaves. A stale phrase, its reload or a back/forward return never counts. Needs bridge 0.6.9
  (THREAT-MODEL SR-94).
- `select` chooses in a searchable combobox (React Select and its kind), not only a `<select>`: given
  the field (`<input role=combobox>`), it types the label and clicks the one option with exactly that
  name in the list the field names with `aria-controls` or `aria-owns`, waiting for an async list to
  settle, and succeeds only when the field shows the label as chosen. No such option, several, a list
  not tied to the field, an option that is a link or a submit button, a field already holding text or
  reading as a password or card field, and the focus leaving it are refused, with what it typed
  removed; an option click the widget does not show as taken is an error. It never presses Enter.
  Under guardrails `light` or `full` the field and the option are each asked about as a click on them
  would be [94].

### Changed
- A repeat snapshot compares control lines whole, place included: a control that moved shows at its
  new x,y and as gone from its old one. Up to 5 controls gone are named after `GONE`; more are counted,
  with word that an earlier x,y may be stale and `full` shows every control where it is now. Text lines
  gone are counted. A link's target reads `href=..`, so a link to `#part` of the page is not taken for
  a `#id` [88].

### Fixed
- An update reached Chrome only when the owner reloaded the bridge at chrome://extensions: Chrome kept
  running the bridge worker of 0.6.2 under the files of 0.6.8, across its restarts, and that code
  cannot reload itself. phantab now reloads a bridge whose code is not its version by itself, in a
  hidden window, once no agent page is open in that profile: the bridge's new `reload.html` is a page of
  the files on disk, so even old code can be sent to it. Chrome turns an unpacked extension off when it
  reloads with Developer mode off, so phantab reloads it only while Developer mode is on, and no bridge
  reloads itself any more (0.6.3 to 0.6.8 did, and turned themselves off with it off). `staleBridge`
  says what happens next: the reload, Developer mode to turn on once, or files of another version.
  An open or attach in that profile waits for a reload under way, and a reload never starts under one;
  other profiles are not held up. A reload counts as done only when a new bridge worker connects
  running this version's code; a reload page Chrome does not open, a bridge that does not reload or
  does not come back, and one that comes back on old code are each said as such, in `bridgeUpdate` in
  status for every profile. Developer mode that cannot be read is said as unknown, not as off.
  Developer mode is read where Chrome keeps it for a profile signed in to a Google account that syncs
  it (`account_values` in Secure Preferences), so a synced profile with it on is not taken for off.
  The reload page closes its own hidden window: left to the reload, Chrome 158 shows the New Tab page
  in it and shows the window on the owner's screen. Should the reload come first, phantab keeps the
  window hidden and closes it once the new bridge connects. A handover refused for a bridge from before handovers asks no
  one to reload it: it goes ahead once that profile's agent pages close [91].
- `phantab update --health` passed while a bridge still ran old code. It now also waits up to 150 s for
  every connected bridge to run the installed build while the service reloads it, and prints JSON with
  `state` `current`, `pending` (a reload not yet made, or a Chrome closed before it) or `error` (exit 1:
  one that will not happen without someone, naming the profile), and each profile's `bridgeUpdate`. A
  profile with no Chrome open is checked when it next connects. For 30 s after the service starts, a
  profile with no bridge yet is `connecting`, not closed, so health run just after a handover waits for
  it instead of passing on a bridge it has not seen [91].
- An open could fail at 15 s with "Page.navigate timed out." though it had 30 s: the command that starts
  a navigation (and a reload or Back/Forward) now has the navigation's own time [90].
- Tests: the agent cost lane measured Chrome's start as much as phantab: a lane's Chrome had loaded
  no page, so the agent's first page waited 2 to 17 s on a busy Windows machine for Chrome to spawn
  its processes. The lane now loads one page first, as a person's running browser has. Its task app
  also forgot a tick on reload, so an agent that reloaded to check ticked the task again; a tick
  now lasts the tab's session [86].
- Tests: the `phantab-cdp` case of a closed connection failing a command still waiting
  (`transport_close_fails_pending_and_later_sends`) gave that command 300 ms, so on a loaded machine
  the command timed out before the close reached it and the case failed; it now gives it 60 s [92].
- Tests: lane 4 upgrades a real bridge of 0.6.2 in a disposable Chrome through the service and
  `update --health`, with no click, the agent's work kept, and no window shown [91].

## 0.6.8 (2026-12-12)

### Fixed
- Chrome can keep running an older bridge worker under the files an update installed, across its
  restarts too: Chrome 158 ran the worker of 0.6.2, which predates the self-reload, under the files of
  0.6.7 while its hello named the manifest's 0.6.5, so every saved passkey was refused
  (`extension-refused`) and nothing said why. The self-reload of 0.6.3 to 0.6.7 compares the
  manifest's version, which Chrome can report newer than the code it runs. The bridge now names the
  version its code was built as (`code` in its hello) and reloads when that is not the service's.
  `browser_status` says `staleBridge` while Chrome runs bridge code of another version, and
  `phantab.log` keeps the code's version. Code from before 0.6.3 cannot reload itself: reload the
  bridge once at chrome://extensions [85].
- README said the service log keeps Chrome's own answer when a passkey step is refused. The service
  writes no such line; it no longer says so [85].

## 0.6.7 (2026-12-12)

### Fixed
- A passkey wall said `extension-refused` whenever arming the saved passkey failed, though the bridge
  extension relays the `WebAuthn` commands since 0.6.3: it blamed the extension for a step Chrome
  refused. It now says which step: `webauthn-refused`, `authenticator-refused`, `key-refused`,
  `on-load-refused` or `direct-refused`, and keeps `extension-refused` for a method the extension
  does not relay. The service log keeps Chrome's own answer [82].
- `phantab update` failed, and so did putting the old version back, when the install held clients
  registered under different server names (a trial install under another name, say): it reinstalled
  them all in one `phantab install`, which refuses that. It now reinstalls each name on its own with
  `--server-name`, and puts each back the same way [83].

## 0.6.6 (2026-12-11)

### Added
- A `wall` / `passkey` answer says why no saved passkey was used, in `passkey`: one fixed word, such
  as `none-saved` (the login holds no passkey), `several-saved`, `key-counts`, `asked-late` or
  `vault-cannot-release`. README § When a site wants your passkey lists them. Before, every reason gave
  the same answer, and neither the agent nor the owner could tell a key phantab could not load from one
  that was never saved [80].

## 0.6.5 (2026-12-11)

### Changed
- `CONTRIBUTING.md` has a guard rule: a check that refuses, stops or hides something names what it
  protects, reads only that scope, matches whole words (a list that hides a secret may match inside a
  name, and then lists the ordinary words it lets through), and ships with a test page shaped like a
  real site where it must not fire [45].

### Fixed
- `browser_sign_in` refused a password form that shares its page with a card form (a store checkout's
  returning-customer sign-in), a payment provider's card frame beside it, or a sign-up widget in
  another frame, as `card-fields` or `new-password`. It now reads those signs only from the forms it
  types into or presses and the frame they are in. A form that takes a card itself, in a field of its
  own or in a provider's frame inside it, or that asks for a new password is still refused, and so is
  a step without a password field (an email or a code) beside a sign-up form. A code step no longer
  types the username into a field of another form [46].
- `browser_sign_in` refused a sign-in form whose button also reads as checking out (a store's "Sign
  in and check out" for a returning customer) at every `guardrails` setting. At `parity` it now
  presses it like any other sign-in button; `light` and `full` still answer `pay-button` before
  anything is filled. A button that names a payment ("Pay now", "Place order", and "Log in and pay
  now" with them) and a form that takes a card are still refused at every setting [47].
- `browser_snapshot` hid the value of any field whose name or id held the letters of a secret word:
  `passengerName`, `passportNumber`, `bypassRoute`, `businessname`, `secretary`. Those are now
  shown. A name with `pwd`, `cvv`, `cvc`, `cardnum` or `card_num` anywhere in it is hidden as
  before. So is one with `pass`, unless the word of the name it sits in is a whole ordinary word
  (`passage`, `passed`, `bypass`, `compass`) or holds `passenger` or `passport` (`passengername`,
  `epassport`): `passAgain`, `passagain`, `passEdit` and `lobbyPass` stay hidden, though their
  letters spell `passage`, `passed` and `bypass`, and a lower-case `bypassroute` or
  `compassheading` stays hidden with them. `otp`, `ssn` and `secret` now count as a word of the
  name (`otpCode`, `OTPcode`, `user_ssn`, `client_secret`), so a lower-case name with one of them
  run into its middle is shown: `footprint` and `businessname`, and also `myssnhere`. Newly hidden:
  a card number written with `cc` or with `no` (`cc-number`, `ccnum`, `card_no`), which was shown
  [48].
- An action on a control the page was still fetching failed after 1.6 s with "the page had stopped
  changing", whatever the wait asked for. The quiet time no longer counts until the document first
  goes idle (Chrome's `networkIdle`), or for 5 s after its load on a page that keeps a request open.
  As before: a request an idle page starts later (a click that fetches) is not waited for, nor is a
  tab phantab did not open itself until it navigates, and on an idle page a wrong selector still fails
  after 1.5 s [50].
- A snapshot of a page longer than its limits (180 controls, 18,000 characters of text) had no way to
  the rest. It now says where the rest starts (`more`), and `browser_snapshot` with that `textFrom` or
  `elementsFrom` reads on from there, part by part, to the end of the page. The limits do not change.
  A password or code the site showed back is redacted before the text is cut, so no part shows a
  piece of one, and no part starts or ends on half a character [51].
- Sign-in through Bitwarden on a laptop whose network re-signs HTTPS with a company certificate: phantab
  now sets `NODE_USE_SYSTEM_CA=1` for every `bw` it starts, so a `bw` that runs on Node 22.19 or later
  (24.6 or later in the 24 line) trusts the certificates the system trusts. That is a `bw.js` run by
  your own Node today; the standalone `bw` 2026.10.1 carries Node 22.15.1 and does not read it yet.
  `NODE_EXTRA_CA_CERTS` and every other `NODE_*` variable are still kept out of `bw`'s environment [52].
- `phantab bitwarden connect` in Git Bash on Windows asked its `yes` and then failed at the password,
  which Windows cannot read hidden from that window. It now checks before its first question and stops
  with the command to run in Windows Terminal, PowerShell or cmd [53].
- `browser_sign_up` refused a form on `www.example.com` that sends to `accounts.example.com`. A form may
  now send to any host of the page's registrable domain, by the Public Suffix List, as a saved login is
  matched. Another name on a shared suffix (`b.github.io` from `a.github.io`) is still another site, and
  one case is now refused that was not: a page on a shared suffix's own host (`github.io`, `localhost`)
  that sends to a name under it [54].
- `browser_sign_in` and `browser_sign_up` read a form's buttons in English only: a "Siguiente" or
  「ログイン」 button was no sign-in button, and a "Registrarse" form or a newsletter box was not told
  apart. They now read Spanish, French, German, Portuguese, Italian, Dutch, Russian, Japanese, Chinese
  and Korean too, the words for a button that pays among them: "Pagar ahora" or 「购买」 on a password
  form was pressed, and is now `pay-button` as "Pay now" is [55].
- `browser_sign_in` answered `busy` again and again with the built-in Bitwarden source on a slow
  machine. A `bw sync` that did not finish left the local copy old, so every call started another one,
  which used the time the login list after it needed. A sync that does not finish is not started again
  for that vault until `syncAfterSeconds` has passed, so the next call has its whole time for the
  list [57].
- An `ambiguous` sign-in could not be settled: `account` had to be the item's exact name in Bitwarden,
  which the agent is never shown and the owner rarely knows. `account` now also matches a login's
  username, the email the owner signs in with, with case ignored. The answer still carries only the
  count [57].
- Reads on a heavy page in a hidden window failed again and again with "Page.createIsolatedWorld timed
  out." when every core was busy (the idle-priority renderer of [43], after each navigation). That
  command now gets the attach's 25 s, and a command that times out says why and that a reload does not
  help [57].
- A page whose title held "security check", "one more step", "attention required" or "just a moment"
  anywhere was taken for a verification check and handed to the owner: Google's "Security Checkup"
  or a shop's "One more step to your order". Those words now make a check only beside a sign of one:
  a check's frame that shows, a shown element named for a captcha (reCAPTCHA's badge is not one; its
  picture challenge, once it shows, is), a picture addressed as a captcha in a form that asks for its
  letters (or beside a field when there is no form), or a page with three controls or fewer and no
  field to type into. So do the words that ask whether you are human inside a longer title, which a
  post named "Are you a robot?
  Introducing…" has, pictures of captchas and all. Cloudflare's own two titles and a title that is
  only those human words ("Verify you are human") are a check as before. Given up: a check a site
  draws itself under one of those titles, with nothing named for a captcha and with a field to type
  into or more than three controls on the page, is no longer recognised (`docs/ARCHITECTURE.md`)
  [59].
- A conformance test that reads what Phantab may have left in the temp folder read a FIFO another
  program had left there, and waited for a writer forever: on the macOS gate it hung the whole job.
  It now reads regular files only [60].
- Tests: a `phantab serve` a test started was left running when its wait for the endpoint gave up, and
  held the test build's `phantab` binary open, so every later build in that tree failed to link. The
  test kit now stops it before the test fails [76].
- `browser_sign_in` stopped at passkeys an agent could have gone round, so a plain request ended at
  the owner. A page that asks for a passkey and offers another way in (Google's "Try another way",
  GitHub's "Use your authenticator app") was handed to the owner and paused, under the very control
  the agent needed; it now answers `wall` / `passkey` with `anotherWay: true` and a `next` that says to
  take that way and call again, and hands the page over only where there is none. A page that offers
  to set up a passkey or two-step verification with a control to go on without it (Atlassian's
  security screen) read as a passkey wall; it is now no wall, and a password that lands on it is
  `submitted`. `next-step` and `ambiguous` now carry a `next` saying what to call [77].
- Tests: `verification`'s `a_check_that_clears_by_itself_never_pops_up` failed on the macOS runner
  when the open's look ran past the detector's 300 ms budget, so the open reported no check. It now
  takes the next call's report, as the link case does [78].

## 0.6.4 (2026-12-09)

### Added
- The service keeps `phantab.log` in its runtime folder: each bridge link up and down with its reason,
  a new extension worker, and each call that timed out or ran past the client's 90 s, so a drop can be
  traced afterwards. `status` keeps only the last disconnect. The file stays under about 256 KB, with
  one older copy [63].
- `phantab update`: installs the latest published release of the repository it follows when it is
  newer, after checking GitHub's digest of the bundle, its `.sha256`, its build attestation
  (`gh attestation verify`) and every file against `SHA256SUMS.txt`, then asks the running service to
  hand over, so no page is lost. It prints one line of JSON (`current`, `updated`, `pending`,
  `skipped`, `error`) for a person or any scheduler. A failed install is put back at once, an
  interrupted one at the next run, and a release that fails three times is skipped. `--health` waits
  for the running service to be the installed build. Needs the GitHub CLI; `updateRepository` in
  `config.json` names another repository (`docs/INSTALL-WINDOWS.md` § 5) [49].
- Each release's files now carry a build provenance attestation from the release workflow [49].
- The install record now holds the installed version and which client each config file is, so an
  update can reinstall the same way [49].

### Changed
- The merge gate runs in the new `ci` workflow at every push to a PR: `scripts/check.sh` on a GitHub
  Windows runner and `scripts/check.sh --chrome --real-extension` on a GitHub macOS runner, so a merge no
  longer waits for a maintainer's Windows PC or Mac, and PRs are gated side by side (`docs/TESTING.md` § 3)
  [69].

### Fixed
- A page that focuses a field while it loads, as Shopify's admin sign-in does, could not be opened
  hidden next to a password manager: the manager's menu over the field made Chrome detach the page
  during the open, and the open closed its window and answered "The page was not opened and its window
  was closed; open it again." every time. The open now removes the menu's frames, as a call on an open
  page does, attaches again and goes on; a menu that comes back three times still ends the open as
  before [72].
- A call made after the bridge link dropped waited 10 s, then told the owner to load the extension, as
  if it had never been loaded. It now fails at once and says when and why the link dropped, and that
  it comes back by itself [63].
- `scripts/check.sh` now also runs `cargo clippy --workspace --locked -- -D warnings`, test-seams off
  as released. Main failed it once on `ask_provider`, which only test-seams code called (fixed in [40]),
  and no gate step saw it [32].
- `browser_open` waited out its 30 s and failed on a page that sends itself on before it first loads,
  as with a script that calls `location.replace()` at once: the wait looked only for the first
  document's load. It now follows the document the page sends itself on to [64].
- A Bitwarden CLI test wrote over its copy of the fake `bw` in place and then started it again; on
  macOS arm64, where the fake is a signed program, that start failed once. The copy is now replaced by
  rename [58].
- A `browser_open` whose page does not load in its 30 s no longer closes the page. The error names
  the pageId it was kept as, so the page can still be read where it got to or closed [64].
- Two `scripts/gate-heads.sh` runs could go at once from different worktrees, and each failed the
  other's timing-bound tests. It now refuses, with exit 75, while another run in the repository, or
  anything it started, is still going [67].
- The Bitwarden sign-up tests gave a write 20 s for status, list, create or edit, get and the closing
  sync; in a loaded full test run the sync found the time spent and was skipped, and
  `regenerate_edits_the_saved_login` failed. A write now has 45 s in these tests [44].
- `browser_snapshot` failed with "Execution context was destroyed" when the page moved to a new
  document while it read, as right after a form is sent. It now reads the new document, for up to 5 s;
  a page still navigating after that fails as before [75].

## 0.6.3 (2026-12-09)

### Added
- `phantab handover`: the running service passes its pages to the next start, so a restart keeps
  every agent's page (same page IDs, tabs and hidden windows), and exits; the command then starts the
  next service. It is refused, and the service keeps running, while an owner holds a page, a sign-in,
  sign-up or verification hand-off is on one, an isolated page or a trace is open, or a call is running
  (`docs/ARCHITECTURE.md` § Handover) [24].
- A call that reaches a service that is handing over is retried by the client for up to 30 s [24].
- The extension reloads itself when a service of another version welcomes it and it holds nothing, so
  an update's extension files take effect without a trip to `chrome://extensions` [24].
- `phantab --version` prints the installed build and exits. It needs no `PHANTAB_CLIENT` and starts
  no service; before, it asked for a client ID. The install guides' Update step names it beside
  `phantab status`, which gives the running service's `version` [28].

### Changed
- The service and the bridge accept a range of protocol versions, so an older and a newer half keep
  talking during an update [24].

### Fixed
- A sign-in that met a passkey request handed it to you even when that passkey was saved in your
  Bitwarden vault, so a site that asks for a passkey (GitHub's second step, say) waited on you. At
  `guardrails: parity` phantab now signs in with the vault's passkey through a virtual authenticator
  on that one tab, for that one site, and takes it out again straight after. A passkey the page asked
  for as it loaded is answered after one GET reload, never a form's post sent again; one it asked for
  later stays yours. Windows Hello, a phone or a security key, and `light` and `full`, stay yours too
  (README § When a site wants your passkey, THREAT-MODEL SR-93) [65].
- `browser_open` (and `browser_sign_in` with `url`) sometimes failed with a bare "Page.enable timed
  out." when every core was busy. Chrome runs a hidden window's renderer at idle priority, and the new
  agent window answered its first commands after the 15 s per-command limit. An attach's set-up commands
  now get 25 s, under the bridge's own 30 s, and an attach that still times out says why [43].
- `browser_sign_in` refused a sign-in form that shares its page with a separate sign-up form, as Hacker
  News's login page does, as `new-password`: it read the new-password and two-passwords signs across the
  whole page. It now leaves out only another form that itself asks for a new password, and picks a
  field that is not a new password first. Any other second password field, a new password in the same
  form, in no form or in another frame, is still refused [29].
- A site's own "I am human" box is a check for the owner, as on Amazon's `/checkpoint/continue`, which
  has no provider frame and only the site's name for a title. `browser_show {verification:true}` said
  "No verification check is on this page." there, and nothing popped up. Now it is a wall when nothing
  else in its form asks to be filled, which pops up after its grace and goes back once the owner
  continues the page, and a widget in a form of fields until it is ticked. Both the debugger's read and
  the detached hand-off's `lookQuiet` see it. A "Keep me signed in" box is not one. Phantab still never
  ticks it [31].
- A click by selector in a hidden agent window was a DOM `click()`: an untrusted click at 0,0 with no
  pointer events, which sites' bot checks score, and Amazon walled the owner's account pages after a
  run of them. It is now the same pressed and released pointer as in every other window [31].
- `browser_sign_in` refused Amazon's email step as `not-sign-in-step`: its Continue is a submit with
  no words of its own, named by `aria-labelledby`. A control's name now includes the text its
  `aria-labelledby` points to, as a screen reader reads it [33].
- `browser_sign_in` called Craigslist's login form a `no-clear-submit` wall because "E-mail a login link"
  sat beside "Log in". A submit with its own `formaction` posts somewhere other than the form, so among
  several sign-in submits it is now passed over; two of the form's own submits with different words
  are still a wall [33].
- `browser_wait` for a selector or text gave up after 15 s whatever `seconds` asked for. It now waits up
  to `seconds` (at most 60, as a plain pause), 15 s when left out [33].
- A Bitwarden sign-in whose `bw sync` hung answered `busy` although the local copy could answer. The
  sync now stops with 20 s left, as much as the list after it needs, and the local copy answers [33].
- The gate's `provider_conformance` canary test read every file changed in the shared temp folder while
  it ran. Beside other gates' browser profiles, that grew past 10 GB and the test never ended. It now
  reads only temp entries made during the test, which is where anything Phantab wrote would be. A
  canary planted there still fails it [35].
- The DevTools MCP acceptance test read a page while it was handed to the owner, which [27]'s
  detached hand-off refuses, so the gate's `cargo test` failed on main. It now expects that refusal,
  and reads the draft after `browser_resume` [36].
- A closed page's hidden window, kept 30 s for its client's next open, was closed 30 s after the first
  close of its tab instead of its own: a client still opening and closing pages after that lost the
  window between a close and its next open, and waited for a new one. Each keep now ends on its own
  timer. It made the Chrome lane's `a_kept_window_takes_each_next_page_of_its_client` fail on a busy
  machine [37].
- `browser_act` said only "not a valid selector" when an agent wrote a Playwright selector
  (`text=`, `:has-text()`, `>> nth=`), and listed every step form for a `["wait", ms]` step or a
  two-number `["scroll", 0, 400]`; agents retried by guessing. A refused Playwright selector, in
  `browser_act`, `browser_wait` or `browser_screenshot`, now says a selector is CSS and to use the
  snapshot's x,y with `click_xy` for a control found by its text; a wait step says to call `browser_wait`
  between two acts, and a two-number scroll says it takes deltaY alone. The tool's description says a
  selector is CSS [38].
- After Chrome reset its protected settings, as it did once at a restart, every tool was refused with
  "lists the phantab bridge without its folder yet. Wait a few seconds after installing". Waiting never
  ends that: the reset drops every extension's folder from the profile's settings and turns Developer
  mode off. The error now says to turn Developer mode on and click the bridge's reload button at
  chrome://extensions, or to load the bridge's folder again, before Chrome restarts [39].
- A drag whose `to` selector Chrome refused retried it for the locator's 10 s and then said the drag
  "may still have landed". A refused selector, the drag's `from` or `to` or any act's, now fails at
  once with Chrome's words, and a refused Playwright `to` gets [38]'s hint too [40].
- A Playwright selector longer than about 225 characters lost [38]'s hint: the 300-character cut of a
  thrown error took Chrome's "is not a valid selector" off the end. The cut now shortens the echoed
  selector and keeps Chrome's words after it [40].
- A refused `phantab shutdown` said "Active pages remain." without naming them. It now gives their
  count and the first five pageIds, marks an orphaned hand-off, and says to ask the owner, then clear it
  with `browser_resume` and `ownerConfirmed` once they confirm, then `browser_close` [40].
- `fill` on a React-controlled input appended to the old text: the clear before typing did not reach
  React, whose re-render on focus put the old value back. The clear now goes through the input's own
  value setter and is followed by an `input` event, as a clear that is the whole fill is by `input`
  and `change` [40].
- A Bitwarden CLI test shared one 5-second deadline across three runs and failed once in a loaded full
  test run; each run now has its own [40].
- `scripts/dev-env.sh`, which is sourced, overwrote its caller's `d` with WinLibs' bin folder: a
  `for d in ...` loop that sourced it then ran in that folder. Its loop variable is now its own [42].
- A hand-off's window (`browser_show`, a verification check) could open right behind the app the owner
  was using, out of sight, while the result read as shown: Windows refuses a background program the
  foreground, and Chrome's focus with it. The window now comes up above the owner's other windows
  without taking their keyboard, even from their own Chrome window, and fills the screen without being
  maximized. When something still covers it, its taskbar button flashes and the result says
  `onScreen: false`, with a `note` on what to tell the owner [34].

### Changed
- `docs/ARCHITECTURE.md` "What a site can tell": what Phantab does so a site sees an ordinary tab, and
  what it still cannot hide (an emulated viewport's window size, a pointer with no path, a navigation's
  `Sec-Fetch-Site`) [31].

### Security
- pin-project-lite 0.2.19: 0.2.17 was yanked, which failed the gate's cargo-deny and cargo-audit steps [30].
- serde, serde_core and serde_derive 1.0.230: 1.0.229 was yanked, which failed the gate's cargo-deny and
  cargo-audit steps on main [66].
- serde_json 1.0.157, past RUSTSEC-2026-0649 (a `RawValue` read from a map skipped JSON validation;
  phantab turns `raw_value` on) and RUSTSEC-2026-0650 (parsing a `Value` from untrusted input could
  overflow the stack; phantab parses what Chrome and pages send). Both failed the gate's cargo-deny and
  cargo-audit steps on main [41]. 1.0.157 refuses a value holding an object whose first key is its
  private `RawValue` marker, which a page can return to `browser_evaluate`; the bridge dropped the whole
  link on a frame it could not read, ending the profile's shared pages. Such an answer now fails only
  its own call, and such an event is dropped [41].

## 0.6.2 (2026-11-30)

### Fixed
- An install that swapped the binary under a running phantab service of another build left that
  service running the old build, and Chrome's native host could start the old file again a moment
  before the swap. `phantab install` now stops a service that runs another build, so its next start
  runs the one installed; when the service still has pages it stays, and the install says to run
  `phantab shutdown` once they are drained [26].

### Added
- `browser_status` and `phantab status` give the service's `version`. When it differs from the
  client's, `browser_status` adds `serviceStale`, a line that says which build runs and how to restart it [26].

### Changed
- A page handed to the owner in their Chrome (`browser_show`, a verification check) is detached from
  phantab while they have it, so they work in an ordinary tab with no debugger on it, and it is attached
  again at hand-back. The check's watcher reads its end through the extension (`lookQuiet`, the main
  frame's isolated world, never the check's frame). Meanwhile the agent cannot read or capture that
  page; its emulation ends with the hand-off. Pages with a remote viewer, a passkey request, a check
  inside another site's frame or no ordinary tab stay attached. The owner still does every check [27].

### Security
- url 2.5.9, past RUSTSEC-2026-0592: `Url::origin()` overflowed the stack on a deeply nested `blob:`
  address, and the service takes the origin of the addresses pages report [25].
- curve25519-dalek 5.1.0, past RUSTSEC-2026-0620. Only its AVX-512 backend was affected, which no
  phantab build turns on [25].

## 0.6.1 (2026-11-17)
An install flag for the developer tools, and one Windows install guide.

### Removed
- The `work` setting and `phantab install --work` (with the bundles' `install.ps1 -Work` and
  `install.sh --work`). A `config.json` that still holds `"work": true` now ignores the key, as it
  ignores any key it does not know: the sign-in tools are listed again, sign-in providers start, a
  human check is handed to the owner after its grace, and `remoteViewer` listens as configured.
  `devTools` keeps whatever value the config gives it. `install --work` is refused as an unknown flag.

### Added
- `phantab install --dev-tools` (the bundles' `install.ps1 -DevTools` and `install.sh --dev-tools`)
  writes `"devTools": true` to `config.json` and keeps every other setting, and says when it turns the
  setting on that a phantab service already running must be restarted. A later install without it
  keeps it (`docs/INSTALL-WINDOWS.md` § 4).

### Changed
- The Windows install guide is renamed `docs/INSTALL-WINDOWS.md`, and the bundle ships it under that
  name. It keeps the hash check, the optional check run, the install, update
  and undo, and the developer tools; the table of policies and whom to ask, the message to send and the
  `chrome://policy` list left it.
- `install.ps1` and `install.sh` say what blocked a run and print the programs' hashes, with no advice
  about whom to ask. `install.ps1`'s check messages are reworded to match.
- The engine test form's ids are `request.*` and its setter `requestForm`, with neutral sample texts;
  the DevTools acceptance test is `devtools_mcp_acceptance.rs`.

## 0.6.0 (2026-11-16)
At parity with Chrome DevTools MCP: forms in frames and shadow roots filled and read
back, agents sharing a site, the developer tools, emulation and traces, and the `work` setting.

### Changed
- Agents share a site by default. Another agent's page on a site, open or handed to the owner, no
  longer refuses a write: only a page handed to the owner refuses its own agent's writes. The new
  `siteLock` setting in `config.json` brings back one writer per site with `exclusive`; `shared` is
  the default, and any other value counts as `exclusive`.
- `browser_show` takes `release: true`: the page becomes the owner's ordinary tab for good. Phantab's
  record of it ends (it leaves `browser_pages`, with nothing to resume or close) and the tab stays
  open, debugger detached, never closed by later cleanup.
- `browser_screenshot` saves files and takes more than the view. `path` saves the image there and
  answers the path and its size in bytes and pixels, not the image. `format` is `png` or `jpeg` (still
  the default, but a `.png` path with no format saves PNG). `fullPage` takes the whole page, `selector`
  one element, found as `browser_act` finds one (frames and open shadow roots included), and `width`
  and `height` set the view's size for that picture alone, put back after it. The path must be
  absolute and its folder must exist; an existing file is replaced only with `overwrite: true`. A page
  whose screenshot is refused refuses every form of it. On a page handed to the owner, whose view is
  his window, `fullPage`, `selector`, `width` and `height` are refused until handback; the plain
  picture is not.
- `browser_snapshot` takes `path` the same way and saves the whole snapshot there as JSON, redacted as
  its answer is.
- Any form can be read and filled, including one in a frame inside shadow roots, the way some apps
  hold theirs. A selector in `browser_act`'s `click`, `fill` and `select`
  steps finds its element in the main document first, then in each website frame. With guardrails
  `parity` (the default), a snapshot shows what each text field holds as `value=`, so the agent can
  check its own work; a password, and every field of a form that holds a new password, a card field,
  a code field or two password fields, never shows. With `light` or `full`, no value is shown. A framed
  control is checked against the sensitive set in its own frame, and the act lands on the element that
  was checked. A `type` whose text has a space is checked as a press of Space.
- `browser_sign_in` is faster. It takes `url` in place of `pageId`: it opens the page as
  `browser_open` does and signs in there, so the agent needs one call and not two. After `submitted`
  or `next-step`, the result ends with a snapshot of the page, so the agent can see where it landed
  without another call. When a sign-in loads a new page, the wait for it now ends once that page has
  held still (1.5 s), not after the full settle time. In the parity benchmark the three sign-in tasks
  took 21.4 s, against 35.7 s before, measured side by side.
- Install allows every Chrome profile, not only the ones named with `--add-profile`. Each profile gets
  its own copy of the bridge, and agents can use it once you load that copy there at
  chrome://extensions. `--remove-profile` now leaves a profile out (a leave-out list later installs
  keep), `--add-profile` brings it back, and a profile made later joins at the next install.
  `--all-profiles off` returns to only the profiles you name. An install from before this turns it on
  at its next run. Install now prints the load step only for profiles that have not loaded the bridge,
  a reload step for those that have, and the removal step only for a profile left out that had loaded
  it.

### Added
- Developer tools, off unless `config.json` sets `"devTools": true` (`docs/GUARDRAILS.md` § Developer
  tools). `browser_evaluate` runs a function in the page's main world or a frame, with arguments,
  awaiting a promise; a result over 20,000 characters is cut unless saved with `path`, a throw is an
  error with its message, and a script still running at its time limit (10 s, or `seconds`) is
  stopped. It is a write, and with guardrails `light` or `full` every call is asked about first.
  `browser_console` gives a page's errors, warnings and uncaught exceptions; `browser_network` its
  requests, failed ones first, and one request's headers and body by `id` or into a file. A page is
  recorded from the first call that asks, which says so. Cookie and authorization headers never leave
  the service, and no cookie command is relayed. A script and a password phantab fills never share a
  page: `browser_sign_in` and `browser_sign_up` refuse on a tab a script ran on, until it closes, and
  `browser_evaluate` refuses on a page a password was filled into, until a reload or a fresh page.
  Reload the extension at `chrome://extensions`.
- `browser_emulate` and `browser_trace`, developer tools too (on only with `devTools`).
  `browser_emulate` sets one page's CPU slowdown, network conditions (offline, latency, download and
  upload speed), location, user agent or colour scheme until `clear`, its close or its release; the
  location is the position the page is told, with no permission granted, and `browser_pages` lists
  what is on. `browser_trace` starts a performance trace (optionally reloading the page inside it) and
  stops it into a file the Performance panel opens, with a time limit (30 s unless `seconds`, at most
  120) and a 20 MB size limit, one trace at a time. The stop answers the page's own load time, largest
  paint and its element, layout shift, long tasks and ten slowest requests, a missing number with its
  reason. No screenshots, request headers or cookies are recorded. Reload the extension.
- The `work` setting and `phantab install --work`, which turned off the sign-in tools, sign-in
  providers, the automatic hand-off of a human check and the phone viewer, and wrote `devTools` on.
  0.6.1 removed them.
- `docs/COMING-FROM-DEVTOOLS-MCP.md`: each Chrome DevTools MCP tool, the phantab call that replaces
  it with an example a test makes, what is different on purpose and what is not included.
- `browser_act` takes `["type", text]`: it types at the focus, as after a `click_xy` on a field.
- `browser_act` takes new steps: `hover` and `hover_xy`; `drag` (an element onto another) and `drag_xy`
  (a point onto a point); `upload` (a file input, one or more absolute paths, no file chooser);
  `dialog` (accept or dismiss the page's next dialog, once, with a prompt's text; a page you can see
  answers its own); `back`, `forward` and `reload`; and `press` with a combination such as `Control+A`.
  A dialog answered during a step is reported in its result, as before. With guardrails `light` or
  `full`, every upload and every dialog accept is asked about first, and so is a `back`, `forward` or
  `reload` onto a page a form sent; a drop and a combination are checked as a click and a press are.
  A `drag` by selector is refused, as a click is, when something else is on top at either end, checked
  before the pointer moves and again once it has arrived at the start, before anything is pressed.
  Reload the extension at `chrome://extensions` for `dialog` on a hidden page.
- phantab no longer starts a closed profile where the bridge was never loaded, nor waits for you to
  open one under `guardrails: full`: the call says how to load it. A call naming a profile that is left
  out, or one made since the last install, says so and names the install command that changes it.
- `browser_sign_up`: an agent can make an account for you. It fills in the sign-up form; phantab makes
  the password, saves it in your Bitwarden and reads it back, then types it into the page. The agent never
  sees it and presses the site's own button. While the password is on the page, a copy the page makes is
  blanked and screenshots of the page are refused. Only the built-in Bitwarden source can save one.
- Any password manager, several at once (`docs/VAULTS.md`). `signInProviders` lists sign-in providers
  by name: the built-in Bitwarden source and provider commands. They are asked in order, and a vault's
  no is never overruled by the next. Account keys are namespaced per vault, an owner can pin sites to
  a vault, and `signInSaveTo` picks where a sign-up saves. A provider command that declares `caps` is
  pinned by hash and speaks protocol v2, which adds `create`, so sign-up can save there too.
  `browser_sign_in` and `browser_sign_up` take an optional `vault`. `phantab vaults status` shows each
  provider's caps, pin and lock state, and sites named twice. Install has
  `--add-sign-in-provider`, `--remove-sign-in-provider` and `--sign-in-save-to`. A config with one
  provider answers exactly as before. A conformance kit and a fixture provider test any provider.
- `docs/PARITY.md`: user-agent parity, the idea phantab is built around, and what it does not cover. With
  it a benchmark anyone can run, `bench/parity/`: eight tasks with phantab, Playwright MCP and Chrome
  DevTools MCP, and the recorded runs. The tasks start at a sign-in page, a sign-up page, a look-alike
  of the sign-in page, or in a browser that is already signed in and is asked for the password again.
- README, "What a sign-in answers": every status and reason `browser_sign_in` and `browser_sign_up`
  answer, with what each means and what an agent does next. `browser_sign_in`'s description pointed
  to this list, and it was not there. A test now fails when a status or reason is not named in it.

### Fixed
- A stray gap of spaces in the "refused in every profile" error.
- A sign-in is no longer walled by a human check no one can see. Invisible reCAPTCHA, hCaptcha and
  Turnstile widgets load zero-size, hidden or offscreen frames on ordinary sign-in pages; a check is now a
  wall only when it is at least 10 by 10 CSS pixels, visible and not pushed further off the page than a
  person could scroll it back. The owner hand-off pops a page up only for such a check too.
- A check the owner has solved no longer walls the sign-in it was solved for: a shown check whose own
  kind of response field is filled, in the document that holds it, is no wall. Another kind's filled
  field does not count.

## 0.5.0 (2026-11-15)
Faster, cheaper agent tasks, and no "started debugging this browser" bar.

### Changed
- A `browser_act` click, fill or select whose selector matches nothing on a loaded page now fails once
  the page has stopped changing for 1.5 s, instead of after the full 10 s: `#x: not found after 1.6 s,
  and the page had stopped changing`. A page that is still loading or changing keeps the 10 s. In an
  agent benchmark, a guessed selector cost the app and shop tasks about 9 s each.
- A `browser_act` select also matches an option by the label a person sees (`March`), not only by its
  value (`3`), and one that matches no option fails and lists the options; before, it succeeded with
  nothing chosen. A snapshot marks a ticked checkbox or radio `checked` and shows a select's chosen
  option as `selected="March"`; typed values are still never read. In an agent benchmark's sign-up
  task, every run took two screenshots to check what the form held.
- A `browser_act` selector that matches nothing in the document but does match an element in an open
  shadow root, which selectors never reach, now fails saying where: `(an open shadow root has it at
  32,192: click_xy reaches it, a selector does not)`.
- A `browser_act` with `snapshot` true now ends a failed step with the page's snapshot too, so an agent
  whose step failed need not read the page in a call of its own.
- `browser_act`, `browser_snapshot`, `browser_screenshot` and `browser_wait` may leave `pageId` out for
  the page the agent's last call named or opened. In an agent benchmark, wall time followed the agent's
  output tokens, and nearly every call named the one page it had open.

### Added
- `browser_act` takes `steps`, each action written as a list: `[["fill", "#qty", "2"], ["click",
  "#add"]]`. With `steps` the page's snapshot comes unless `snapshot` is false. `action` with its fields
  and `then` still work as before. Each field an agent named cost it about 20 output tokens, and a
  five-step act named `action` and `selector` five times.
- Quiet debugging: install at a terminal asks once, **Hide Chrome's debugging bar?** (Enter is yes),
  and keeps the answer; `--quiet-debugging on|off` answers it without asking. On adds Chrome's
  `--silent-debugger-extension-api` to Chrome's Windows sign-in entry and your own Chrome shortcuts, or
  on macOS installs a LaunchAgent that opens Chrome with it at login. Shared and OneDrive shortcuts are
  named, never changed. The trade-off, which the question states: every extension that uses Chrome's
  debugger then attaches silently. Uninstall takes it off again.
- `phantab chrome restart-quiet`, at a terminal on a typed y: closes the Chrome phantab is set up for as
  a system restart does, its tabs saved, and opens it again with its own switches, the quiet flag and
  its tabs. It refuses while agent pages are open; phantab never restarts Chrome on its own.

### Fixed
- A `browser_act` click given `x` and `y` but no selector clicks at that point, as `click_xy` does; it
  failed with `undefined: not found`. A click, fill or select with neither now says it needs a selector.
  A click whose selector matches only an element in an open shadow root clicks it at its point; a fill or
  select there still fails saying where `click_xy` reaches it, now at once rather than after 1.5 s.
- The release workflow's draft job no longer fails after both builds pass: it copied the two halves in one
  `cp`, which refuses to overwrite the shared `extension.zip` it had just copied. v0.4.0's files were
  uploaded by hand from the same workflow run.

## 0.4.0 (2026-11-14)
The first open-source release.

### Changed
- When a site shows the password or code back on the page, sign-in no longer stops. It goes on to its
  outcome with `echoed: true` and a note; phantab redacts every form of the value from everything the
  agent receives for the rest of the service's life, refuses screenshots of that tab until it closes,
  and stops no account for it. This closes finding 4 of the security audit [54].
- phantab is open source under the Apache License 2.0 (`LICENSE`), with a `NOTICE` for the code ported
  from Puppeteer.
- The documentation is rewritten for anyone installing, using or contributing to phantab.
- The installers' default MCP server name is `phantab`, so the tools appear as
  `mcp__phantab__browser_*`. `--server-name` still picks another name.
- The sign-in wire names are phantab's own: the account key is `sha256("phantab-sign-in:" + id)` and
  the seal's HKDF info is `phantab-sign-in-seal-1`. An external sign-in provider must use the new seal
  label, and guard-file limits start fresh for each account.
- The example Chrome profile in the docs and installer help is `Work`.

### Removed
- The installer's `--instance-root` and `--migrate-from` flags and the setup-intent file.
- The parity tests against an earlier implementation; golden files of phantab's own outputs replace
  them (`docs/TESTING.md` § 7).

## 0.3.1 (2026-11-13)
The release with the security audit's fixes (`docs/SECURITY-AUDIT-2026-11.md`).

### Security
- A page can no longer switch off the sensitive-step check with markup that shadows a form's names
  (SR-77) [47].
- Opening a closed profile in your own Chrome takes the spawn guard, like every other process start
  (R13) [48].
- The release workflow names every action by its full commit, and a test refuses one named by tag or
  branch (SR-56) [49].
- Detach messages never name a page-chosen host, and extension names and scan errors are cut to 300
  characters (SR-32) [51].
- A security lane in the merge gate: `scripts/security-tests.txt` names every hostile-input test, and
  `scripts/security-check.sh` fails when one is missing, skipped or failing [50].
- The install guides compare the download with the hash on the release page, not with a file that
  travels with it [50].

### Added
- `scripts/gate-heads.sh` runs the gate for one or more commits as a detached job, with a log and a
  status line per commit, and puts the worktree back on its branch when it ends [45, 46].

### Changed
- `scripts/check.sh` refuses to run under Rosetta on Apple silicon [45].
- Version 0.3.1 [53].

## 0.3.0 (2026-11-13)
Smaller, cheaper tool results.

### Changed
- MCP snapshots are plain lines, not JSON [37].
- A repeat snapshot of a page shows only what changed [38].
- Page ids are shown short, and unchanged page fields only once [39].
- Snapshot links on the page's own origin are written as paths [36].

### Added
- `browser_act` takes `then` and `snapshot`, so a run of steps and the check after them is one
  call [40].
- `browser_open` takes `snapshot`, and a link to the page itself is shown as its `#part` [41].
- Lane 3 measures what six browser-heavy tasks cost an agent [30].
- Version 0.3.0 [44].

## 0.2.0 (2026-11-13)
Hardening, speed, human checks, passkeys, guardrails and more Chrome profiles.

### Added
- Verification hand-off: a page that meets an "are you human" check pops up for you, and hides again
  once it clears; a remote view lets you do the check from another device [15], and the agent can wait
  on a `wake` command until you have [21].
- Passkeys: a sign-in that meets a passkey request hands the page to you, then resumes [34].
- The `guardrails` setting: `parity` (the default), `light` and `full` [24].
- Other Chrome profiles: `install --add-profile` and `--remove-profile`, a copy of the bridge per
  allowed profile, and a `profile` argument on the tools (SR-76) [35].
- Release bundles for Windows x64 and macOS arm64, with install scripts that check every file, built
  as a draft release [33].

### Security
- Sign-in holds unconfirmed pages until they are clean, catches an echoed code, cross-checks frame
  URLs, and `sign-in-clear` runs only from a terminal [7].
- Local hardening of the runtime folder, the service, the installer and the binary [8].
- The Bitwarden session is pinned to its `bw` binary; Keychain writes delete then add; other
  credential hardening [9].
- Page functions run in an isolated world; a click on a covered element is refused; snapshots are
  capped [10].
- The installed extension's files are recorded and checked; a test build cannot be installed;
  `npm ci --ignore-scripts` everywhere [12].
- rmcp 3.9.0, past RUSTSEC-2026-0462 [22].

### Changed
- Clients keep the connection the service proved itself on [13].
- The bridge forwards only the CDP events phantab reads [14].
- Faster failed calls, fills, reconnects and frame snapshots [16].
- Page calls wait only for calls on the same page [17].
- Idle processes run fewer threads; the Windows window keeper hooks only Chrome, and only while a
  window is kept [18].
- A reused window goes to the new page without waiting for its blank page [27].
- A closed hidden page closes its window, so no "Leave site?" prompt reaches your screen [25, 28, 31].
- The service passes `LANG` and the proxy variables on, so `bw` run from it gets them [20].
- Release builds pin overflow checks off [19].

### Tests
- Lane 3 times open, snapshot, act, wait and close per call [23].
- macOS checks run with the screen locked; lane 4 stays in the merge gate [29].
- Window-keeper tests no longer race the keeper thread [32].
- Testing guide: where a Mac checkout should live [26].

## 0.1.0 (2026-11-05)
First release.

### Added
- One native binary, `phantab`: the stdio MCP server, the local service, the Chrome native messaging
  host, a CLI (`doctor`, `sign-in-clear`, `shutdown`) and the installer.
- The bridge extension, Manifest V3, in strict TypeScript.
- A CDP client: the subset of Puppeteer the engine uses, over any transport.
- Window control: hidden agent windows on Windows (Win32, no PowerShell) and on macOS (minimized,
  with focus emulation so pages keep rendering).
- `browser_sign_in` with an external sign-in provider, and a built-in Bitwarden source driving the
  official `bw` CLI [1, 5].
- The threat model and the test kit.
- A release script that remaps local paths and refuses a binary that still names one [6].

### Changed
- macOS: a minimized agent window stays hidden after a popup or a dialog [2].
- A hidden agent page closes without its "Leave site?" prompt [4].
- Checks run by hand through `scripts/check.sh` on Windows and macOS [3].
