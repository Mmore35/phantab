# phantab threat model

This document says what phantab protects, from whom, and how each protection is proved. Every
defence is a numbered requirement (§ Requirements), and each requirement names the test lane that
proves it. Lanes are the ones in `docs/ARCHITECTURE.md` § Test lanes:

| Lane | Name | Short form |
|---|---|---|
| 1 | Unit tests, offline, any OS (includes installer tests on temp dirs and the static checks in `scripts/check.sh`) | L1 |
| 2 | CDP lane, real Chrome over its debugging pipe, fixture pages | L2 |
| 3 | Engine lane, full service against the CDP-backed fake extension | L3 |
| 4 | Real-extension lane, Chrome for Testing, the built extension, a test-only host name | L4 |
| 5 | Window lane, real headful windows | L5 |
| 6 | Golden-file lane, phantab's wire formats and known-answer vectors against checked-in golden files | L6 |

"Must" in this document means a release blocker.

## Assets

| # | Asset | Where it lives | Why it matters |
|---|---|---|---|
| A1 | Sessions and cookies | The owner's Chrome profile. phantab never copies them. | Whoever drives a tab acts as the owner on every signed-in site: banking, mail, travel. |
| A2 | Credentials during sign-in | Provider stdout (sealed), service memory, the bridge pipe, the page's input fields. | A leaked password outlives the session. The rule: no agent can read a password. |
| A3 | Page content | CDP results: snapshots, screenshots, evaluate results. | Mail, statements, card numbers shown as text, one-time codes. |
| A4 | Endpoint token | `<runtime>/endpoint.json`, service memory, client memory. | It opens `/rpc` and `/bridge`. Holding it means driving the owner's browser. |
| A5 | Viewer token | Service memory; the fragment of the `/view` URL in the owner's tab. A verification link's token is also in the agent's chat and on the owner's other device. | It drives one paused page through `/viewer`. |
| A6 | Owner attention and consent | The handoff (`show`/`resume`), the badge, Chrome's debugging bar, the sign-in limits. | An agent must not fake the owner's approval, and the owner must be able to see and stop agent work. |
| A7 | The machine | Owner's Windows or macOS account: HKCU Run key, client configs, registry, runtime dir, window state. | phantab writes config, launches processes and moves windows. A bug here reaches beyond the browser. |
| A8 | Sign-in guard state | `<runtime>/sign-in-guard.json`. | It holds the per-account send limits and stopped hosts. Tampering lifts the limits. |
| A9 | Bitwarden CLI session key (built-in source) | Windows: `<runtime>/bitwarden/session.dpapi` (DPAPI). macOS: the login Keychain. Service memory and a `bw` child's environment during a call. | With the CLI's data folder it decrypts the owner's whole vault until `bw lock`. |
| A10 | Bitwarden master password | Only during `phantab bitwarden connect`: the owner's console, phantab's zeroized buffer, one `bw unlock` child's environment. | It opens the vault everywhere, not only on this machine. |

## Trust boundaries

| # | Boundary | What crosses | What each side trusts |
|---|---|---|---|
| B1 | Agent ↔ `phantab mcp` | MCP tool calls over stdio. | The MCP server trusts nothing in arguments. The agent trusts tool results, which carry page text. |
| B2 | `phantab mcp` / CLI / host ↔ service | HTTP `/rpc` and the `/bridge` upgrade on 127.0.0.1, with the bearer token. | The service trusts a request only with the token. Clients trust the port in `endpoint.json`. |
| B3 | Any local process ↔ service port | TCP to 127.0.0.1:<port>. Loopback is shared by every user and process on the machine. | Nothing, without the token. A browser page on the same machine can also reach this port. |
| B4 | Web page ↔ CDP ↔ agent | Page text, DOM, frames, screenshots into agent context; agent actions into the page. | Page content is data. It can never supply owner authorization or handback. This is the prompt-injection boundary. |
| B5 | Extension ↔ native host ↔ service | Native messaging frames (stdio), then the bridge socket. CDP commands, results and events. A new extension sends only the events phantab reads (`phantab_cdp::EVENTS`, named in the welcome) and the service drops the rest, a performance measure only: what does cross is page-controlled (B4). | Chrome allows only `allowed_origins` to start the host. The service trusts the extension after the profile check. |
| B6 | Other extensions ↔ agent tabs | Foreign frames, content scripts, open shadow roots in pages the agent reads. | Nothing. A foreign extension's frame force-detaches the debugger. |
| B7 | Service ↔ sign-in provider | Request on stdin, sealed answer on stdout, public key in argv. | The service trusts only a sealed answer whose digest matches. The provider should trust only a parent that is the endpoint's service. |
| B8 | Installer ↔ client configs, registry, Run key | Writes to `~/.claude.json`, Codex configs, HKCU NativeMessagingHosts, HKCU Run, macOS host manifest dir. | The installer trusts its arguments after validation. Everything it did not write stays untouched. |
| B9 | Update path ↔ installed binary and extension | A new binary, a new extension folder, a protocol number. | A running service trusts its own code. A client trusts a service with its own protocol. |
| B11 | Owner's other device ↔ their private route ↔ remote listener | `GET /view` and `POST /viewer` with a link's token, through the owner's route (for example Tailscale Serve), to a loopback port. | The listener trusts the identity header as the route's own: the route must set it and drop any the device sends (Tailscale Serve does). A link token opens one check; the owner's own login opens Live (SR-105). The route is the owner's (SR-70). |
| B10 | Service ↔ Bitwarden CLI (built-in source) | argv and a minimal environment with `BW_SESSION`; vault JSON, a TOTP code or a session key on stdout. | phantab trusts the configured `bw` program as the owner's choice, and nothing it prints beyond the JSON fields it needs. `bw` trusts its environment and data folder. |

## Adversaries

| # | Adversary | Can | Wants | Boundaries |
|---|---|---|---|---|
| X1 | Malicious web page | Run script in its own origin, frame other sites, show text crafted for an agent, try `fetch` to 127.0.0.1, DNS rebinding. | Reach the service, steer the agent, harvest credentials, act on other sites. | B3, B4 |
| X2 | Prompt-injected agent | Call every tool with any argument, as its own session. | Act on another site, read another session's pages, fake owner consent, get a password. | B1, B2, B4 |
| X3 | Another local user or process | Connect to loopback, read world-readable files, race file creation, squat a freed port. As the same user: read memory and owner-only files. | Steal the token, impersonate the service, drive the browser. | B2, B3, B8, B9 |
| X4 | Malicious extension in the profile | Inject frames and content scripts, read open shadow roots, clone the phantab extension ID with the public key, use `chrome.debugger` silently if quiet debugging is on. | Break agent pages, read what the agent reads, pose as the bridge. | B5, B6 |
| X5 | Compromised provider | Answer anything on stdout, hang, spawn children, read its own environment. | Feed a wrong credential, make the service leak, keep running. | B7 |
| X6 | Supply-chain dependency | Ship malicious or vulnerable code in a crate, an npm package or a toolchain. | Run inside the service with access to every asset. | B9 |
| X7 | A second agent session | Hold the same token (every client reads `endpoint.json`), claim any client id. | Take over or read another session's pages, race its site. | B1, B2 |
| X8 | Another device or member on the owner's route, or someone who reads the chat | Reach the route's port, read a posted link. | Drive the owner's page through the link, or reach the service behind it. | B11 |
| X9 | A site's bot check, or a page that fakes one | Show a check, show many, look like a check. | Get the owner's attention again and again; push a page in front of them. | B4 |

## Threats and defences

Columns: the threat, the requirement that answers it (§ Requirements), and the lane that proves it.

### B1 and B4: agent, page and prompt injection

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T1 | Page text tells the agent to open, navigate or attach to `file:`, `chrome:`, `javascript:` or another extension's URL. | SR-30 | L1, L3 |
| T2 | An injected agent drives a page owned by another session. | SR-27 | L3 |
| T3 | Two sessions act on the same site at once and corrupt each other's flow. | SR-28 | L3 |
| T4 | An injected agent learns where other sessions have been. | SR-29 | L3 |
| T5 | An injected agent fakes owner consent to adopt an orphan or resume a shared tab. | SR-31; rest is residual R3 | L3 |
| T6 | A page's text returned to the agent claims to be a tool instruction or owner approval. | SR-32, SR-33 | L1, L3 |
| T7 | A page or injected agent reads typed field values, including a filled password. A page replaces the `value` setter or a DOM method to see what a sign-in writes, or to change what a read returns or where a click lands. | SR-34 | L2, L3 |
| T8 | A huge or deep page stalls the service or floods the agent, or a frame places an element over the embedding page or a banner over a control, so the agent clicks something it did not mean to. | SR-34 | L1, L2, L3 |
| T9 | An action interrupted by a detach is replayed, so a payment or send happens twice. | SR-35 | L3 |
| T10 | A recovery loop against a frame that keeps coming back. | SR-36 | L4 |
| T11 | Page-controlled text inside an error carries injection or very long output. | SR-32 | L3 |
| T92 | An injected agent uses a screenshot or snapshot saved to a file (`path`) to overwrite a file the owner keeps, to write where the service was started rather than where it was told, or to save a picture of a page whose screenshot is refused. | SR-88 | L1, L3 |
| T93 | An injected agent uploads a file the owner keeps (a key, a tax form, a browser profile file) to a site, accepts a dialog that says yes to a deletion or payment, or reloads or moves back or forward onto a page a form sent so the form is sent again. | SR-89; an agent that sets `ownerConfirmed` unasked, and every one of these under `parity`, is residual R3 | L1, L3 |
| T94 | With `devTools` on, an injected agent runs a script in the owner's signed-in page through `browser_evaluate`: it reads what the page's own scripts can (`document.cookie` without the httpOnly cookies, local storage, a field's value) or does what they can (send a form, call the site's API as the owner). | SR-90; that reach is what the setting turns on, residual R22 | L1, L3 |
| T95 | With `devTools` on, an injected agent reads the owner's cookies or authorization through `browser_network` (a request's `Cookie` or `Authorization` header, a response's `Set-Cookie`, the raw header text an `...ExtraInfo` event carries), or saves them to a file with `path`. | SR-90 | L1, L3 |
| T96 | With `devTools` off (the default), an agent or a page reaches a developer tool anyway: a call to `evaluate`, `console`, `network`, `emulate` or `trace`, or one of SR-20's developer-tools commands sent through the bridge. | SR-90, SR-91, SR-20 | L1, L3 |
| T97 | With `devTools` on, an injected agent saves the owner's cookies or authorization in a trace file (a request's headers, a response's `Set-Cookie`, Chrome's command line naming the profile folder), saves pictures of the page in it, or reads another Chrome stream than its own trace's. | SR-91; the URLs and page timings a trace holds are residual R23 | L1, L3 |
| T98 | With `devTools` on, an injected agent leaves an emulation on the owner's page (a slowed CPU, an offline network, a false location or user agent), or a trace running after its page closes, so the owner's own browsing is changed or recorded. | SR-91 | L1, L3 |
| T99 | With `devTools` on, an injected agent uses `browser_emulate`'s location to make a site read a position without the owner's permission. | SR-91 | L3 |
| T103 | A screenshot asked to hide some elements (`mask`) shows them anyway: saved or answered before the mask is painted, by a service that predates masks and ignores the key, with a box placed wrong (a device scale, a scroll, a frame, a shadow root, an overflow or shadow past the box, a page that moved between measuring and capturing), or with an earlier file overwritten by a picture that was then refused; or the mask is used to read more of the page than its selectors' boxes. | SR-95; a value no selector matches and a page written to defeat the checks are residual R25 | L1, L3, L4 |
| T88 | With `guardrails` `light` or `full` (phantab only), a page that wants an injected agent's payment, password change or delete to go through unasked shadows the DOM names the sensitive-set check reads (a form field named `querySelector` or `querySelectorAll`), so the check throws and an unreadable page lets the act through. | SR-77; an agent that sets `ownerConfirmed` unasked is residual R3 | L3 |
| T104 | A page makes an agent's `select` in a searchable combobox choose something else or send the form: an open list the field does not name, an option named as another is, an option that is a link or submit button, a list or field swapped before the click, the focus moved so the typed label or a key lands in another field, or text elsewhere in the widget (a hint) that reads as the label though the click was ignored. | SR-96 | L1, L3 |

### B2 and B3: clients, local processes and the service port

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T12 | A web page posts to `http://127.0.0.1:<port>/rpc` (CSRF), or rebinds a DNS name to 127.0.0.1. | SR-1, SR-2, SR-3 | L3 |
| T13 | A web page or remote host reaches the port. | SR-1 | L3 |
| T14 | A local process guesses the token or learns it by timing. | SR-4, SR-5 | L1, L3 |
| T15 | Another user reads `endpoint.json`. | SR-10, SR-11 | L1 |
| T16 | A local process squats the port after the service dies, then receives the token from a client that trusts a stale `endpoint.json`. | SR-13 | L3 |
| T17 | Two services start at once, or a reused PID blocks a start. | SR-12 | L3 |
| T18 | The first client's environment reaches the service (`NODE_OPTIONS`, `DEBUG`, `RUST_LOG`, injected loaders). | SR-14 | L3 |
| T19 | The service is started from a path an attacker controls. | SR-14, SR-48 | L1, L3 |
| T20 | Oversized request bodies exhaust memory. | SR-6 | L3 |
| T21 | Responses cached, sniffed or framed. | SR-7 | L3 |
| T22 | The viewer page is swapped on disk between requests. | SR-7 (embedded asset) | L1 |
| T23 | A viewer-token holder floods actions on the isolated page. | SR-8 | L3 |
| T24 | A second session claims another session's client id (X7). | SR-26, SR-98; rest is residual R4 | L1, L3 |
| T25 | Stopping the service mid-takeover strands the owner. | SR-37 | L3 |
| T109 | A page fakes a rejection, or shows "try again" for its own reasons, to make Phantab reload it in a loop or keep the owner's view open. | SR-102 (3 resets, 2 seconds apart, then the end; a reload with no check after it ends the check) | L1, L3 |
| T111 | A stale preview exposes a private page or pauses a replacement page. Too many live tiles crowd out agent work. | SR-104, SR-103 | L1, L3 |
| T110 | A holder of one handoff link or an unrelated site tries to discover other waiting tasks or select an old one after it was replaced. | SR-103 | L1, L3 |
| T107 | An update's switch of an open chat is turned against it: the client, a page's words through the agent, or a back sends the front's own methods or ids so the front starts another program, moves the chat at a bad moment, or gives the new back pages the chat never had; or a back runs with no front. | SR-100; a same-user program that swaps the installed binary is residual R1 | L1, L3 |
| T108 | The live view's moving picture (`stream`) shows or holds more than the polled frame did: another tab's or another view's pictures, pictures after the link died, a picture's bytes in a log; or streams, their pictures and their page reads hold the service's memory, the bridge's event queue or the page's slot, or keep a tab painting after its view went. | SR-101, SR-8 | L1, L3 |
| T100 | A handover writes a secret down, or a local process plants or swaps `handover.json` so the next service adopts pages or clients it should not. | SR-92 | L1, L4 |

### B5: extension, native host and bridge

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T26 | A web page talks to the extension. | SR-18 | L1, L4 |
| T27 | Another extension or program starts the native host. | SR-15 | L1, L4 |
| T28 | A web page opens the bridge as a WebSocket. | SR-16 | L3 |
| T29 | A peer sends a frame with a huge length prefix. | SR-17 | L1 |
| T30 | An unpacked extension carrying the public `key` gets the same ID and poses as the bridge. | SR-19 | L1, L4 |
| T31 | The service, or anyone holding the bridge, sends any CDP command, such as `Network.getAllCookies` or `Storage.getCookies`, or a developer-tools command while `devTools` is off. | SR-20, SR-90 | L1, L4 |
| T32 | A second profile's bridge connects and agents reach the wrong profile. | SR-21, SR-76 | L3, L4 |
| T33 | A slow or silent peer holds the bridge. | SR-17 | L3 |
| T34 | The owner cannot see or stop agent work. | SR-22 | L4 |
| T35 | A dropped service leaves attached tabs or hidden windows. | SR-22 | L4 |
| T36 | An unknown bridge op runs. | SR-20 | L4 |
| T86 | A same-user program swaps a file in the installed unpacked extension (`background.js`) and keeps its `key`, so the ID, the path and the native host's origin check all still pass. | SR-74; the rest is residual R1 | L1 |
| T87 | With other profiles allowed (phantab only; by default every profile but those left out), a copy of the bridge in one profile speaks for another: a hello that names a profile it is not in, a copy loaded where the owner allowed none or left the profile out, or a reply on one profile's link to another's call, so agents act in a profile the owner did not allow; or phantab starts a profile where the owner never loaded the bridge. | SR-76 | L1, L3, L4 |

### B6: other extensions (foreign-frame defence)

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T37 | A password manager's frame force-detaches the agent's tab. | SR-23 | L4 |
| T38 | The clear removes frames in a window the owner can see. | SR-23 | L4 |
| T39 | Page script tampers with the clear script, or markup steers or ends its scan. | SR-23 | L1, L4 |
| T40 | An agent reads another extension's frame. | SR-34 | L2, L4 |
| T41 | A foreign extension draws into an open shadow root, and the agent reads it as page content. | Residual R7 | — |
| T42 | Quiet debugging lets every debugger extension attach silently. | SR-49 | L1 |

### B7: sign-in provider and credentials

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T43 | A credential reaches a tool result, log, error, file or screenshot. | SR-38, SR-39, SR-40 | L1, L3, L4 |
| T44 | Debug logging prints CDP bodies, which carry the filled values. | SR-41, SR-42 | L3 |
| T45 | A credential stays in memory after use. | SR-38 | L1 |
| T46 | A provider's answer is replayed or rewritten. | SR-43 | L1, L6 |
| T47 | The provider inherits secrets from the service's environment, or hangs, or floods. | SR-44 | L3 |
| T48 | Any process asks the provider for a credential. | SR-11 (keep `pid`), SR-44 | L3 |
| T49 | A *saved* credential is sent over HTTP, through a GET form, or into a pay or sign-up form. | SR-45; a sign-in button whose only pay word is "check out" ("Sign in and check out") is pressed at `parity` (the agent can press that button itself) and refused under `guardrails` `light` and `full`, and one that names a payment ("Log in and pay now") is refused at every setting; `browser_sign_in` still refuses sign-up forms, and a sign-up's new password comes only from `browser_sign_up` (T90) | L3, L4 |
| T50 | The page moves between lookup and fill, and the value lands on another site. | SR-45 | L3 |
| T51 | Repeated sends lock the account or brute-force it. | SR-46 | L3 |
| T52 | The site echoes the value into the URL or page text. | SR-45 | L3 |
| T53 | Values cross native messaging and loopback in plain JSON. | SR-47; rest is residual R5 | L3 |
| T90 | A sign-up's new password is exposed while it waits on the page: the agent invents it, it is filled before the vault holds it, it fills another site or a reused login, the page copies it into another field, its address or its text, a show-password toggle reveals it, a screenshot shows it, or a result, log or record holds it. | SR-78 to SR-83; SR-47 and residual R5 for the way to the page | L1, L3 |
| T91 | With several providers (`docs/VAULTS.md`), a second vault overrules an owner's no in the first, a held account key goes to a vault that did not issue it, a swapped provider program is sent a sign-up's password, a sign-up password is written to two vaults, or a provider's answer carries fields the protocol does not name. | SR-84 to SR-87 | L1, L3 |

### B8: installer, client configs and registry

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T54 | A concurrent edit to a client config is lost, or unrelated config changes. | SR-50 | L1 |
| T55 | A rewritten config loses its permissions (an owner-only `~/.claude.json` becomes world-readable). | SR-50 | L1 |
| T56 | Stale extension files stay loaded after an update. | SR-51 | L1 |
| T57 | Paths or provider commands inject into a generated script or config. | SR-52 | L1 |
| T58 | The quiet edit touches Run values, shortcuts, link types or a LaunchAgent that are not Chrome's or phantab's, or changes more than the flag. | SR-49 | L1 |
| T59 | A same-user process repoints the native host registration or the service binary. | SR-48, SR-53; rest is residual R1 | L1, L3 |

### B9: update path and supply chain

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T60 | An old service runs new tool text, or a new client talks to an old service. | SR-54: clients refuse another protocol; `phantab update` asks the old service to hand over once the new build is in | L1 (`tests/update.rs`), L3 |
| T61 | Replacing a running binary corrupts it, or a half-written binary runs; an update that breaks halfway, or stops (a crash, a power cut), leaves a broken install. | SR-54: write beside, verify, rename; the update's rollback copy and journal | L1 (`tests/install.rs`, `tests/update.rs`) |
| T62 | A vulnerable or malicious crate ships. | SR-55, SR-56 | L1 (`scripts/check.sh`, `scripts/release.sh`) |
| T63 | The shipped extension carries third-party runtime code. | SR-57 | L1 |
| T84 | A `cargo test` build of phantab, with the `test-seams` overrides compiled in, is installed or released as the real one. | SR-73 | L1 (`tests/install.rs`, `scripts/check.sh`, `scripts/release.sh`) |
| T85 | An npm package runs an install script on a build machine, or a compromised dev package (the TypeScript compiler, which writes the shipped JS) is never audited. | SR-56 | L1 (`scripts/check.sh`, `scripts/release.sh`) |
| T89 | An action the release workflow runs is changed under its tag (`@v4` moved to other code), and the changed code builds or uploads the release. | SR-56 | L1 (`tests/install.rs`) |
| T101 | `phantab update` installs code that is not the project's release: a swapped or corrupted download, a draft or pre-release, a release uploaded by hand or from a fork's workflow, another repository named in its place, or a release built from a tag whose `release.yml` was changed. | SR-54: only the configured repository's latest or highest age-eligible stable upgrade; GitHub's digest, the `.sha256`, the build attestation (the signer's identity matched exactly) and `SHA256SUMS.txt` checked before anything installs. A changed `release.yml` at a pushed tag still attests: R24 | L1 (`tests/update.rs`, `update::release::tests`) |
| T112 | The automatic Store upload gives every Store user an extension the owner did not allow: code that is not the release's, new permissions, or a token used by another workflow, branch or fork. | SR-106. Whoever can change `main`, or publish a release from a tag of their own, still can: the job runs the code on `main`, and R24 | L1 (`scripts/store-upload.test.mjs`) |

### Window control (part of A7)

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T64 | The hide hook hides or shows an unrelated window. | SR-24 | L5 |
| T65 | Show or hide acts on a window that moved. | SR-24 | L5 |
| T66 | Memory-unsafe Win32 code corrupts the service. | SR-58 | L1 (`scripts/check.sh`) |
| T67 | A page in a hidden agent window opens a dialog: Chrome draws "Leave site?" on the owner's screen with no window behind it, and the close or navigation that raised it waits for an answer. The owner may answer a dialog they cannot place. | SR-60 | L1, L4 |
| T68 | A page in a hidden agent window opens a popup (`window.open` with features, as sign-in and payment pages do) or plays sound. The popup is a new top-level window nothing hides, so it appears on the owner's screen (and with popups as tabs, Chrome shows the hidden window the tab lands in); the sound comes from no window they can see. | SR-61 | L1, L4 |

### B10: built-in Bitwarden source

`docs/BITWARDEN.md`. An external provider (B7) is the other way to sign in; this source is built in.

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T69 | The stored session key is read by another account, or copied off the machine and used there. | SR-62; same-user reads are residual R16 | L1, L3 |
| T70 | The master password is captured: echoed, in argv or shell history, in a log, or kept on disk. | SR-63; the child's environment is residual R18 | L3 |
| T71 | A planted `bw` runs: a `PATH` lookup, a batch file through `cmd.exe`, a shell. | SR-64 | L1 |
| T72 | The service's environment reaches `bw`, or `bw` floods, hangs, prompts or leaves children behind. | SR-65 | L3 |
| T73 | A login for a sensitive site is filled without the owner's go-ahead. | SR-66 | L1, L3 |
| T74 | A login fills another site's form: one saved for `http`, a pattern, a host on a shared suffix (`a.github.io` for `b.github.io`), an IP or `localhost` service, or a lookalike name; or the wrong one of several logins is picked; or an answer names logins of another site, or more of a login than picks it out (the usernames of the page's own site are residual R26). A subdomain of the saved site is the same site, as in Bitwarden (a deliberate choice, R6). | SR-67 | L1, L3 |
| T105 | An agent's opt-in for a site that e-mails a code (`passwordlessSite`) types an address into another site's form, into a password or sign-up form, over a saved login, or reaches for the code itself. | SR-97 | L1, L4 |
| T106 | Saving a site's authenticator key (`browser_save_authenticator`) shows the key to the agent or a log, saves another site's key or one a script drew, loses the key the login had, or lets a picture from a page break the service. | SR-99 | L1, L3, L4 |
| T75 | Every candidate's password from `bw list items` stays in service memory. | SR-65; the rest is residual R17 | L1 |
| T76 | `bw`'s text (an error, a prompt, an email) reaches the agent or a log. | SR-40, SR-65 | L3 |

### B11: verification hand-off and the remote view

`docs/REMOTE.md` and README § Human checks.

| # | Threat | Requirement | Lane |
|---|---|---|---|
| T77 | Phantab gets past a check itself: clicks, focuses or scripts the challenge frame, uses a solving service, or hides the browser's identity. | SR-68 | L1, L3 |
| T78 | A site or page shows check after check to keep the owner's attention, or a fake check pushes a page in front of them. | SR-68 limits; SR-107; the pop-up shows the owner's own Chrome page, never a page's content of its choosing | L1 |
| T79 | A check's end hands back a page the owner was using. | SR-69 | L3 |
| T80 | The remote listener is reached by someone else on the route, another device, a web page (DNS rebinding) or a local process; or it opens `/rpc` or `/bridge`. | SR-70 | L1, L3 |
| T81 | A link's token leaks (chat history, a proxy log, a referrer) and drives the page. | SR-71, SR-8; the chat is residual R19 | L3 |
| T82 | A link holder floods the page with input. | SR-8 | L1, L3 |
| T83 | A wake token leaks (the agent's chat, the process table) and is used to read or drive the page. | SR-72: it reads only the check's state and page id, through the endpoint token's `/rpc` | L1 |
| T102 | A hand-off's watch (`browser_show {wakeOn}`) leaks what the owner types or sees, reads a site the owner went on to, takes the page back from the owner, or is fooled by a stale, reloaded or forged phrase into waking the agent as if the step were done. | SR-94 | L1, L3 |

## Rust-specific requirements

Each maps to a numbered requirement.

- **Tracing must not leak.** `RUST_LOG=trace` must not print a CDP body, a header value or a frame.
  Third-party crates (hyper, h2, tungstenite, rmcp) can log raw bytes or headers at trace. phantab
  logs CDP method, id, session, size and timing only, and caps third-party targets; sign-in is refused
  while trace logging could print a body. SR-41, SR-42.
- **zeroize.** Credentials, the ephemeral X25519 secret, the derived AES key, and bridge buffers that
  carried a credential are zeroized when dropped. SR-38, SR-43, SR-47.
- **Constant-time compare.** Endpoint and viewer tokens are compared with `subtle::ConstantTimeEq`.
  SR-4, SR-8.
- **panic=abort.** The release profile aborts (`Cargo.toml` `[profile.release]`). A panic never leaves a
  half-updated record running. Abort skips destructors, so zeroize-on-drop does not run on a panic;
  the process memory goes away with it, and core dumps are off. The panic hook prints the location,
  not the payload. SR-59.
- **cargo-deny and cargo-audit.** Advisories, licences, bans and sources are checked by
  `scripts/check.sh`, run before each merge (by the `ci` workflow, on both platforms) and each release; `scripts/release.sh` refuses to
  build while either fails. Nothing checks them on a schedule any more. SR-55, SR-56.
- **unsafe.** Only in `phantab-window`'s OS modules, each block with `// SAFETY:`. SR-58.
- **Runtime dir permissions.** Windows: a protected DACL for the owner SID and SYSTEM only, and a
  Medium no-read/write/execute-up label. macOS: `0700`, owned by the user. Set and checked at every
  service start. SR-10.
- **Binary replacement on update.** Only `phantab update`, run by the owner or a scheduler of theirs,
  downloads code. It verifies the selected stable release and its build attestation. Its install writes
  beside, verifies, renames the running exe aside (Windows) and renames the new one in; the old service
  then hands its pages over, or keeps running until a later run. SR-54.

## Requirements

Each requirement is a release blocker, and each is tested in the lanes named.
A requirement that makes phantab refuse, stop or hide something the owner could do or see in their own
browser is a guard, and a new or widened one also meets the guard rule in `CONTRIBUTING.md`: its scope,
its anchored words and a test where it must not fire.

### Service port and HTTP
- **SR-1** The service binds only `127.0.0.1` on an OS-chosen port (port 0). Never `0.0.0.0`, `::`,
  `localhost` or a fixed port. *L3: assert the bound address; connect on `[::1]` fails.*
- **SR-2** Every HTTP request, `/health` included, whose `Host` header is not exactly
  `127.0.0.1:<port>` gets 403 before any other handling. A missing Host, `localhost:<port>`,
  `127.0.0.1` without the port, and a rebinding name all get 403. *L3.*
- **SR-3** A request with an `Origin` header other than exactly `http://127.0.0.1:<port>` gets 403.
  The `/bridge` upgrade is refused when any `Origin` is present. *L3.*
- **SR-4** `/rpc` and `/bridge` require `Authorization: Bearer <token>`. The compare is constant time
  over the bytes (`subtle`), and a wrong length, a prefix, a trailing space and a wrong case all give
  the same 403 body. *L1: compare function; L3: each variant.*
- **SR-5** The endpoint token is 32 bytes from the OS CSPRNG, hex-encoded, new at each service start.
  It never appears in a log, an error, an MCP result, CLI output (`doctor` says only that it is
  present), a tracing span or a panic message. *L3: token sentinel scan of every output at
  `RUST_LOG=trace`.*
- **SR-6** Request bodies are capped at 65536 bytes while reading; the 65537th byte ends the request
  with 400 and no further buffering. `method` must be in the fixed allow-list; `client` must be a
  string of 1 to 150 characters. *L3.*
- **SR-7** Every response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer`. `/view` serves the viewer page embedded in the binary
  (`include_str!`), never read from disk, with this CSP: `default-src 'none'; script-src
  'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors
  'none'`. *L1: asset embedded; L3: headers.*
- **SR-8** The viewer token is 24 CSPRNG bytes, sent only in the URL fragment, compared in constant
  time, accepted only on `/viewer`, and never returned through MCP, CLI or `status`. A key that views
  no hand-off is refused before its body is read, as `/rpc` checks its bearer first. Viewer actions
  are limited to 20 a second per page, and pointer moves apart from them to 30 a second; more get 429.
  A local hand-off's token works only on the local listener, a verification link's (SR-71) only on the
  remote one. A device on Live or the computer's own Live page may also send its listener's token with
  `list`, which answers which of the waiting requests, already on that list, it views. *L3.*
  The optional `handoffNote` is untrusted agent text. The service keeps it in memory on the
  current viewer and sends it only in that viewer's frames. Observing a frame on another origin
  discards the note. The viewer labels it separately from the site and sets only text content.
  A link holder can read it. The caller must omit sensitive material, including from its own logs.
  *L1: handoff_note_is_one_plain_line_bound_to_one_web_origin_and_one_viewer. L3: engine_chrome,
  verification. Viewer script: extension/test/viewer.test.mjs.*
  phantab status: the 429 is tested at L1 against the engine's limit message; an L3 burst needs the viewer token, which by this rule no interface returns, so it waits on an engine test seam.
- **SR-9** `/health` returns only `{service, version, protocol}`. No pid, path or token. *L3.*

### Runtime dir, endpoint file and service start
- **SR-10** The runtime dir is owner-only, set and checked by the service at every start, including
  under `PHANTAB_RUNTIME`. Windows: protected DACL (inheritance off) with full control for the current
  user SID and `S-1-5-18` only, and the mandatory label `S:(ML;OICI;NRNWNX;;;ME)`, so a process of the
  same user below Medium (a sandboxed renderer, a Low-integrity tool) cannot read, write or traverse
  it, which the user's own DACL entry would allow. The label is best effort: an owner-only dir without
  one (made before it) is labeled at the next start, and one the OS refuses leaves the dir as before.
  macOS: mode `0700`, owned by the current uid. A dir phantab creates gets this in the create call
  (R15). A dir owned by someone else, or a symlink, junction or other reparse point, makes the service
  refuse to start with a named error. *L1, on Windows and macOS (`scripts/check.sh` on each): an open
  dir is fixed; a new dir reads back with exactly these entries and nothing inherited; a foreign-owned
  dir and a junction are refused; an owner-only dir without the label gets it, reaching the files
  inside; a Low process cannot read inside a locked dir.*
- **SR-11** `endpoint.json` holds `{port, token, pid, protocol, source}` (keep `pid`: providers check
  their parent against it). It is written to a temp file created owner-only (macOS `O_CREAT|O_EXCL`,
  mode `0600`, `O_NOFOLLOW`; Windows inside the protected dir), then renamed. It is removed on a clean
  stop, before the lock is released and only when it still names this service's token and pid. *L1:
  mode or DACL of the written file, and a file naming another service is kept; L3: removed after
  `shutdown`.*
- **SR-12** One service per runtime, by an OS file lock (`LockFileEx` / `flock`) on
  `<runtime>/service.lock` held for the service's life. No PID file decides it. A second `serve` exits
  with "already running". After a kill, the next start succeeds. The lock file is opened as itself:
  a symlink (macOS `O_NOFOLLOW`), junction or other reparse point (Windows), hard link (macOS) or
  anything but a plain file at its name is refused, so taking the lock never truncates a file elsewhere. The file is never removed, not even on
  a clean stop: removed after the unlock, it could be the one a service starting that moment had just
  locked, and the next start would lock a new file beside it. *L3: two concurrent starts give one
  listener; start after `kill -9` works; the file stays after `shutdown` and the next start works. L1:
  a link at the lock file's name is refused and its target keeps its bytes.*
- **SR-13** A client proves the service before it sends the token. It sends a random nonce to an
  unauthenticated hello and checks, in constant time, the answer `HMAC-SHA256(token, "phantab-hello"
  || nonce)`. On failure it treats the endpoint as stale and starts a fresh service. The CLI, MCP
  server and native host all do this. The proof holds for the one connection that answered it: the
  token, every `/rpc` call and the host's `/bridge` join go on that connection and no other. A client
  keeps the connection for later calls, up to 60 s idle, only when the hello's answer says the service
  holds it (`keep`), and sends them on it without a new hello; a closed connection is proven again
  from the endpoint file. *L3: a fake listener on the endpoint's port never receives an
  `Authorization` header. L1 (`runtime.rs` tests) and L3 (`cli_host.rs`): one that proves the token
  and then closes never receives it, on `/rpc` or the host's `/bridge`, on any connection.*
- **SR-14** `ensure_service` starts `phantab serve` from the installed binary path (SR-48), never from
  a path in a writable config, with the environment cleared and rebuilt from an allow-list:
  `SystemRoot`, `windir`, `PATH`, `PATHEXT`, `TEMP`, `TMP`, `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`,
  `LOCALAPPDATA`, `APPDATA`, `ProgramData`, `ComSpec`, `HOME`, `TMPDIR`, `LANG`, `http_proxy`,
  `https_proxy`, `no_proxy`, `all_proxy` (any case; the service passes these on to `bw`, SR-65, and
  takes the proxy names out of every Chrome it starts, which on Windows and macOS takes its proxy from
  the system settings anyway), `PHANTAB_RUNTIME`, and in test builds
  `PHANTAB_TEST_*`. `RUST_LOG` is not passed. Unless the Bitwarden config sets `proxy`, which replaces
  them for every `bw`, whoever set the environment of the client that starts the service chooses the
  proxy every sign-in's `bw` uses until the service stops. That proxy sees the server's name and when
  `bw` syncs. It can stall or refuse a sync, and the local copy answers, not refreshed, until the
  service restarts. `bw`'s TLS checks still hold (SR-65), so over an
  `https` server it reads no vault data (phantab's `server` setting must be `https`, but a reused CLI
  login keeps the server it had). That is someone who can already run programs as the owner. It runs
  in the runtime dir, not the client's folder (a `PHANTAB_RUNTIME` given relative is passed in full),
  and the macOS process list comes from `/bin/ps` in the C locale, not a `ps` on the inherited `PATH`.
  *L3: the names in a started service's environment, read from the running process; a client started
  with `RUST_LOG=trace` and `FOO=1` leaves neither in it, while its `LANG` and `HTTPS_PROXY` (and on
  macOS and Linux `https_proxy`) reach it; a started service's working folder is the runtime dir. L1:
  every name `bw` is given passes into the service, no loader or certificate variable does, a
  configured `proxy` is the only proxy `bw` gets, and Chrome's launch removes each proxy name in any
  case, through the one function that builds every process the browser module starts.*
- **SR-92** A handover (docs/ARCHITECTURE.md § Handover) writes `<runtime>/handover.json` as the
  endpoint is written (SR-11): a fresh temp file created owner-only, then renamed, inside the protected
  runtime dir. It holds record IDs, owners, profiles, tabs, windows and flags, the shared-tab marks
  (SR-90's script and fill marks, the echo marks) and client ages: no token, no page content, no
  credential. A handover is refused while a sign-in, sign-up or verification hand-off is on a page, an
  owner holds a page the debugger is still attached to, a hand-off's wake watch runs, or a sign-in left
  a secret's echo while pages remain, since redacting it needs the value. A page handed to its owner
  with no debugger (SR-69) is marked held in the file, with the address it had at the hand-off (the
  one the agent could already read, cut as every report of it is) and whether they put it in Chrome, which
  then is format 2: the next service attaches nothing to it, never reads where the owner has gone since,
  and keeps it with the owner, and a service from before takes nothing from that file. The
  next service reads the file once and deletes it; it takes only a file of a format it reads under
  two minutes old and not from the future, and only record IDs that are phantab's UUIDs. Only the owner
  can write the runtime dir (SR-10), so a file there was written by someone who could already run
  phantab as the owner. *L1: a refused handover sends nothing to the extension and writes no
  file; a handover's file names the record and no token, and the next service holds the same page ID;
  a non-UUID record ID is not taken; a stale file is removed and nothing taken from it. L4: two
  clients' hidden pages keep their IDs across `phantab handover`, and the file is gone after it.*

### Native host and bridge
- **SR-15** In native-host mode, argv[1] must equal exactly `chrome-extension://<phantab id>/` for the
  selected distribution. Store and unpacked installations each register one origin; a first install
  picks the store's unless it asks for more profiles or its own extension folder, and a later one keeps
  its own. Otherwise the host writes one `refused` frame and exits,
  before it reads `endpoint.json` or starts the service. *L1: argument check; L4: the real extension
  connects.*
- **SR-16** The bridge upgrade needs `Upgrade: phantab-bridge`, path `/bridge` for unpacked or
  `/bridge-store` for store mode (the running service accepts just its own route), exact Host, no
  `Origin`, a valid bearer token (SR-4), and a service that is not stopping. Any miss gets
  `403` and a closed socket. *L3: each miss.*
- **SR-17** Every framed reader (host stdin, host socket, service socket) checks the 4-byte length
  before allocating. Inbound frames over 64 MiB close the link. Outbound frames to Chrome stay under
  1 MiB. The hello must arrive within 5 s. *L1: a header claiming 64 MiB + 1 closes without
  allocation; L3: silent peer dropped at 5 s.*
- **SR-18** The extension manifest has no `content_scripts`, no `externally_connectable`, no
  `web_accessible_resources`, and the worker registers no `onMessageExternal` or `onConnectExternal`
  listener. The only channel is `connectNative`. *L1: manifest and source check in `npm test`; L4.*
- **SR-19** The profile check accepts the bridge only when the configured profile lists the phantab ID
  and no other profile does, subject to SR-76 for unpacked copies. The empty record Chrome keeps for a
  removed extension lists nothing; a record with anything in it does. In store mode the usual profile
  alone may list the configured store ID. That profile may have any plain folder name install takes
  (`paths::usual_profile_dir`), spelled as on disk, never a path or Chrome's Guest or System profile.
  Every entry must be an internal store installation whose relative path is exactly that ID and the
  pinned version or a newer one, with a numeric installation suffix. The host checks the installed
  public key, manifest and package files of the pinned version against the reviewed draft. A newer
  version must have the reviewed manifest but for its version, so it
  cannot ask for more, and Google's own signature (`_metadata/verified_contents.json`, checked with the
  key in `onboarding/webstore-signing-key.txt`) over this ID, this version and every file. So whoever can
  upload to the listing decides what a newer version does, once Google has reviewed it. Chrome can
  rewrite PNG icons and add its own verification metadata. Those files cannot substitute for the
  executable files. A copied key, a directory alone or a worker claim cannot select a profile. An older
  version, another manifest or a signature by another key fails closed pending a phantab that knows it.
  *L1: the real signed 0.6.11 package as the newer version, each refusal (`store`, `store_signature`).*
  A program with the owner's
  privileges can still change local browser or service state (R1). Store checks use local fixtures; the
  `store-test` workflow checks a real Google delivery (`docs/TESTING.md`).
  In unpacked mode the entry must be an unpacked install whose `path`, canonicalised, equals
  the installed extension folder. A same-ID extension at another path is refused with a final error.
  Every check reads each Preferences file again; a parse is reused only for bytes whose SHA-256
  matches, never on modification time, size or file identity, which a writer can set back.
  *L1: fixture Preferences with a matching ID at another path; a same-size rewrite with its
  modification time restored is refused (`tests/bridge.rs`); L4.*
  phantab status: L1 done; the L4 lane is the same opt-in real-extension lane and was not run.
- **SR-76** Agents reach a Chrome profile other than the usual one only when the owner allowed it, and
  then only in that profile. Allowed means two things: the installer listed it, and the owner loaded
  its copy of the bridge there by hand (Chrome requires that for every unpacked extension, so it is the
  owner's consent step per profile). `config.json`'s `otherProfiles` lists the profile folders the
  installer allows, and it is the only list the service reads, once, at its start; the service never
  widens it. Only `phantab install` writes it. By default (`--all-profiles on`, `allProfiles` absent)
  it is every profile folder directly in `userDataDir` with a `Preferences` file and a plain profile
  folder name (`Default` or `Profile <n>`, so never a Guest or System profile), but the usual one and
  those in `excludeProfiles`, the owner's leave-out list; `--remove-profile` adds to that list and
  `--add-profile` takes off it. A profile made after an install joins at the next one. With
  `--all-profiles off` (`allProfiles: false`) the list changes only by `--add-profile` and
  `--remove-profile`. Each flag resolves Chrome's name or a folder to a real profile folder, and the
  usual profile is refused. The service ignores an entry that is not a plain profile folder name or is
  the usual profile. A closed allowed profile whose Preferences do not list the bridge is never
  started, and under `full` the owner is not sent to open it: the call fails saying how to load the
  copy. A call naming a real profile that is not allowed says whether it is left out or not yet picked
  up by an install, and which install command changes that; it gets no access either way. Each
  allowed profile gets its own copy of the bridge at `<runtime>/extension-profiles/<folder>/extension`:
  the installed files plus a `profile.json` naming the folder. Each copy is recorded and checked as the
  usual one is (SR-74), with its own `extension-files.json` beside it. A source holding a `profile.json`
  is refused as the usual bridge. The copy's hello names its folder; a hello naming a folder that is not
  allowed is refused. The profile check (SR-19) covers every allowed profile at once. The usual profile
  must list the ID from `<runtime>/extension`, each other allowed profile from its own copy, and no
  other profile may list it. A copy in the wrong profile is a final error whichever profile was asked
  for. Each profile has its own link. An op goes only over the link of the profile it names, and a
  reply or event from another link is ignored. Pages, tab lists, site leases, checks and `status` are
  per profile, and a page stays in its profile for life. A call names a profile by its folder or by
  Chrome's name for it when that name is unique; absent is the usual profile. A closed allowed profile
  is started in the owner's own Chrome with `--profile-directory=<folder> --no-startup-window`, plus
  `--user-data-dir` only when it is not Chrome's default and the quiet flag when quiet debugging is on.
  It is started with no shell and never with a debugging port, so no cookie is copied and no profile
  lock is bypassed. Under `guardrails: full` phantab never starts a profile; it waits 10 s for the owner
  to open one. Taking a profile out of `otherProfiles` (leaving it out, or switching the profile
  `--profile` binds) while its copy is still loaded refuses the bridge in every profile until the owner
  removes that copy, and install names each such profile. *L1: `tests/bridge.rs` (links, forged
  replies, unknown labels, every profile's copy and path), `tests/install.rs` (a recorded copy per
  profile, removal, every profile by default, the leave-out list, a new profile joining, `off`, the
  owner steps only where they apply), `runtime.rs` (what the service ignores); L3: engine tests (links,
  pages, tabs, leases, a hidden start, `full`, no start where the bridge was never loaded, the
  not-allowed answers); L4: the two-profile phase of `engine_real_extension`
  (opt-in, run on a macOS machine).*
- **SR-20** The extension's `send` op and the service both enforce one CDP method allow-list. It is
  one checked-in list of exact method names, the ones `phantab-cdp` sends, from the `Page`, `Runtime`,
  `DOM`, `Input`, `Emulation` and `Target` (attach, auto-attach, detach) domains, and `WebAuthn`'s
  `enable`, `disable`, `addVirtualAuthenticator`, `addCredential` and `removeVirtualAuthenticator` for
  a sign-in's own key (SR-93; nothing that reads a credential back). It never holds
  `Network.*`, `Storage.*`, `Fetch.*`, `Browser.*`, `Security.*`, `Target.createBrowserContext` or
  `Page.setDownloadBehavior`. An unknown op or method returns an error. `Page.createIsolatedWorld`
  is listed for phantab's own world (SR-34), `DOM.describeNode` for fill's write and the covered
  click, and `DOM.getNodeForLocation` for the covered click (SR-34): it returns only the node id and
  frame id of what is on top at a point in the tab's own document, a read-only hit test of what
  `Runtime.callFunctionOn` can already read; it reaches no other process's frame and changes nothing.
  `DOM.getBoxModel` is listed for the covered click too (SR-34, a frame's offset): it returns only the
  box quads and size of a node in the tab's own documents (the list is by method, so any node can be
  asked; phantab asks it of frame elements only), geometry `Runtime.callFunctionOn` can already read,
  and like `DOM.describeNode` it changes nothing. `DOM.setFileInputFiles`, `Page.getNavigationHistory`,
  `Page.navigateToHistoryEntry` and `Page.reload` are listed for the `upload`, `back`, `forward` and
  `reload` steps (SR-89): each acts only on the tab's own page, and `DOM.setFileInputFiles` sends only
  paths the service checked first. The list has a second part, the developer-tools commands
  (`DEVTOOLS_METHODS`: `Log.enable`, `Network.enable`, `Network.getResponseBody`,
  `Runtime.terminateExecution`, and for SR-91 `Emulation.setCPUThrottlingRate`,
  `Network.emulateNetworkConditions`, `Emulation.setGeolocationOverride`,
  `Emulation.clearGeolocationOverride`, `Emulation.setUserAgentOverride`, `Emulation.setEmulatedMedia`,
  `Tracing.start`, `Tracing.end`, `IO.read` and `IO.close`),
  relayed only while `devTools` is on (SR-90): the service refuses them
  otherwise, and the extension refuses them unless the service's welcome on that connection declared
  `devTools`. `Network.enable` starts a tab's network recording and `Log.enable` its console recording;
  `Network.getResponseBody` reads one recorded response's body; `Runtime.terminateExecution` stops a
  page script that ran past its time limit. The SR-91 commands set or end one tab's emulation, start
  and end its trace, read and close the stream that trace left (the extension relays `IO.read` and
  `IO.close` only for that handle, until it is closed), and remove the measuring script the trace
  added. Neither part ever holds a cookie command
  (`Network.getAllCookies`, `Network.getCookies`, `Network.setCookie`, `Network.deleteCookies`) or any
  other `Network.*` method, and no setting unlocks `Storage.*`, `Fetch.*`, `Browser.*`, `Security.*`,
  `Target.createBrowserContext` or `Page.setDownloadBehavior`. A `send` whose
  params carry a `grantUniveralAccess` (Chrome's spelling) that is not `false` is refused, since such
  a world reads other origins with the owner's cookies. An extension older than the service refuses a newly listed
  method, and the service's error then says to reload it. *L1: every method `phantab-cdp` sends is
  on the list, and the list has none of the banned ones; `grantUniveralAccess` refused by the
  service and the fake worker; L4: `Network.getAllCookies` and `Storage.getCookies` refused by the
  extension.*
  phantab status: L1 done in Rust and `npm test` (the fake worker refuses both); the L4 real-extension lane is opt-in (`PHANTAB_TEST_REAL_EXTENSION=1`, it shows a window) and was not run.
  Note, not part of SR-20 (perf-data-3): the event filter is a performance measure, and none of
  SR-20's guarantees rely on it. The welcome names the CDP events the service reads
  (`phantab_cdp::EVENTS`); a new extension forwards only those once it has the list, and the bridge
  drops any other event after parsing its frame (the params are scanned, not copied or broadcast). It
  reduces what crosses; it is not a boundary. Page content still reaches the service in the kept
  events (a dialog's message, frame URLs and names, `frameAttached` stacks, a context's origin and
  name), and every event crosses from an old extension, from a new one before its welcome, and under
  a service that sends no list. All event params remain page-controlled data (B4). *Tests, for the
  cost only: the Rust scan fails when the code matches an event the list lacks in the shapes it
  recognises (match arms; `Some(..)`, tuple and `let`/`if let` patterns; `==`/`!=` with the literal
  on either side, or `== Some("X")`/`!= Some("X")` with `Some` on the right; `m.eq("X")`;
  `matches!`; an inline list's `.contains`; `const`s and `static`s). It does not see
  `Some("X") == m`, `"X".eq(m)`, `eq_ignore_ascii_case`, a `let` list or set searched later, or a
  macro's literal argument; such a read filed as a command still fails, because every command name
  the code uses must be passed to a call somewhere (a read through a helper call is the gap). A
  prefix literal (`"Page."`, `format!("Page.{e}")`, `starts_with("Page.frame")`) fails a test of its
  own; a name split at its dot does not. The scan also fails when the list names an event no code
  literal names. `npm test` checks the filter, its fallbacks, the first-welcome rule and that the
  worker's own handling (dialogs, foreign frames, screencast ack) runs before it.*
  Developer tools (SR-90) add events of their own, outside that list: the console's
  (`Runtime.consoleAPICalled`, `Runtime.exceptionThrown`, `Log.entryAdded`) and the network's
  (`Network.requestWillBeSent`, `Network.responseReceived`, `Network.loadingFinished`,
  `Network.loadingFailed`) and a trace's (`Tracing.bufferUsage`, `Tracing.tracingComplete`, SR-91). The
  extension forwards them only for a tab the service started recording (`Log.enable` starts the
  console, `Network.enable` the network, `Tracing.start` a trace, which its `Tracing.tracingComplete`
  ends) on a connection whose welcome declared `devTools`, so a page that never asks sends what it sent before; and it never forwards an
  `...ExtraInfo` event, whatever the list says. That last rule is part of SR-90, not of this note: an
  `...ExtraInfo` event carries a request's raw headers, cookies included, and the service never enables,
  forwards or reads one either.
- **SR-21** One link per profile: a second live extension instance in the same profile that answers
  ping is refused; the same instance replaces its own link. Profiles other than the usual one link
  only as SR-76 allows. *L3, L4.*
- **SR-22** The badge shows while any tab is attached, a session kept only for a hidden window's
  close (SR-60) included. A click takes the agents' control away at once: it posts
  `canceled_by_user` for each tab the current service attached, and from then on the service's
  commands to that tab are refused as not attached and its events are not posted. A session kept only
  for a close whose window is no longer closing is detached at the click. Each of the service's tabs
  is detached right after one `chrome.tabs.get` reads its window, unless that window's hidden close is
  already running. The sessions of such a window, attached or attached only for the close, are kept
  only for that close, so it stays quiet, and end with
  their tabs or when the close ends (about 8 s at most, and after a fallback once the window is gone,
  at most 10 s more; SR-60). The engine does not re-attach after a click. If it then closes the tab,
  the extension attaches briefly only to close the page quietly (SR-60), and a second click during
  that close keeps the session for it the same way. A dropped service detaches the other tabs that
  were attached when it dropped, at once, so the next service can attach them again, and closes
  unshown agent windows the way the agent's close does (SR-60). Their tabs are held for that close,
  no longer the service's, so a later click reports only the tabs the next service attached. A tab
  the next service attached since cleanup began keeps its session (a token per attach). The tabs of
  a window being closed are never detached before its close ends: their sessions end as the tabs
  close, so the close's fallback still has them, and the window's record stays until the window is
  gone. *L1; L4: a
  hidden page with a `beforeunload` closes when the service is killed, with no dialog and (macOS) its
  window minimized throughout.*
- **SR-23** `clearForeignFrames` runs only in a tab whose window is recorded hidden (`=== false`; an
  unknown window is refused). It runs in the isolated world, removes only `iframe`, `frame`, `embed`
  and `object` elements whose source is another extension's `chrome-extension://` URL, never their
  hosts, and stops on `markShown(true)`. phantab: such an element goes once it has let go of its
  first, empty document (`contentDocument` is null), a sandboxed one or one in a sandboxed page, which
  never shows a document, once it has loaded, and either after a second of the page's own turns, a
  busy spell counting for half of one: removed before the page has heard that Chrome moved the frame,
  it would leave the frame with Chrome and keep every debugger off the tab until the page ends. A page
  left meanwhile answers at once. phantab: it reads `children`, `tagName`, `nodeType` and
  `documentElement` through the prototypes' getters, so markup that shadows a form's or the document's
  own properties neither ends a frame's scan nor hides an added form's subtree. The guard it keeps per
  frame is read only as the global's own `phantabForeignFrames`, never by name, so
  `<div id=phantabForeignFrames>`, which the window's named properties give for that name, is not taken
  for it. *L1: `extension/test/frames.test.mjs`, the guard in a fake DOM, a clobbered form and document,
  an element named like the guard, a frame still on its first document, a sandboxed one and a page
  left meanwhile included; L4: the foreign-extension fixture, a fill and a sign-in on a page busy as
  the menu opens included; refused on an owner tab and a shown window.*

### Window control
- **SR-24** A window is hidden, shown or moved only when it belongs to a process whose image path is
  the configured Chrome, its rect matches at its DPI, exactly one window matches, and its title holds
  this record's `PHANTAB-<uuid>`. The handle's process is re-checked before every show or hide. A
  window hidden by the hook but never confirmed is restored with `SW_SHOWNOACTIVATE`. A window that
  moved since it was recorded is refused. *L5: an unrelated Chrome window at the same rect is restored
  and never activated.*
  phantab status: the L5 test (`crates/phantab-window/tests/window_lane.rs`) no longer runs
  automatically. The `ci` workflow's Windows job runs `scripts/check.sh` without `--chrome`, the lane is Windows-only (on the Mac it passes without running), and it opens
  real Chrome windows, so it is not run on a desktop in use. It runs only by hand, with `scripts/check.sh
  --chrome` on a spare Windows machine or a Windows desktop session where pop-ups are OK. SR-25's L5
  check is in the same lane.
- **SR-25** The window module touches no window of another user session or desktop, and never takes
  the keyboard: it calls no `SetForegroundWindow`, and `show` raises the window with `SWP_NOACTIVATE`
  and shows it with `SW_SHOWNOACTIVATE` or `SW_SHOWNA`, so the app the owner types in keeps their typing.
  The window lane checks the foreground window is the same after a show. *L5.*

### Engine: ownership and agent safety
- **SR-26** The client id comes from `PHANTAB_CLIENT`, the session variables, or a random UUID, and
  is 1 to 150 characters. Every page call checks `owner == client`, with one message for an unknown
  page and another session's page. *L3.*
- **SR-27** No page method returns or changes a record owned by another client, except `adopt` of an
  orphan. *L3: every page method called with a foreign pageId.*
- **SR-28** Under `siteLock: exclusive`, `act`, `navigate` and `show` take the origin lease, refused
  while another owner or a paused record holds that origin. `navigate` locks the destination origin
  before it goes. Under `shared`, the default, no lease is taken and another owner's page refuses
  nothing; a paused record still refuses its own agent's writes. Any value but `shared` counts as
  `exclusive`. `show` with `release` ends the record (no lease, nothing to resume or close) and leaves
  the tab open as the owner's. *L1; L3.*
- **SR-29** `pages()` shows another client's orphaned record with only its pageId, mode and origin.
  No path, query, fragment or title. *L3.*
- **SR-30** Open, navigate and attach accept only `http:` and `https:`. Only the service itself makes
  the workspace `data:` URL. `allowLoopback` exists only in test builds (`cfg(test)` or a test feature
  that release builds cannot enable). *L1: URL table; L1: release build has no `allowLoopback`;
  L3.*
- **SR-31** `ownerConfirmed` is read only from the MCP argument, never from page content. The isolated
  view resumes only after the owner's Return-to-agent click through `/viewer`; `ownerConfirmed` is
  ignored there. *L3.*
- **SR-32** Errors to agents are bounded: page-derived text in an error is cut to 300 characters, and
  no error carries the token, a credential, an environment value or a file path inside the runtime
  dir. Internal errors become a fixed message plus a short code. *L3: sentinel page title of 10 kB;
  token sentinel.*
  The message for a detach caused by another extension's frame is held to the same rule. The page in
  the tab chooses the `chrome-extension://` address it frames, so that address's host is page text:
  it is looked up and named only when it has the form of an extension ID (32 letters `a` to `p`), and
  otherwise the message says "The other extension". An installed extension's name and the bridge's
  words for a frame scan that failed in the page are cut to the 300 characters too. Every session
  reads this message through `status`. *L2:
  `a_detach_message_never_names_a_page_chosen_host_and_cuts_names_and_scan_errors`.*
- **SR-33** MCP tool schemas set `additionalProperties: false`; unknown tools and extra arguments
  are errors. *L1, L3.*
- **SR-34** The page scripts read no `value` of an input
  or select, no textarea text, no frame that is not http(s), and keep the caps: 18000 text characters,
  180 elements, 500 shadow roots, 3 s per frame, reported through `framesUnread`, `framesSkipped` and
  `elementsOmitted`. The caps are per call: a snapshot whose text or controls they cut says where the
  rest starts (`more`; a frame past the first 20 and a shadow root past 500 are not read on), and
  a call with its `textFrom` or `elementsFrom` reads the next part under the same caps and the same
  rules for what is read. A value SR-45 redacts is taken out of the text before the text is cut to a
  part, so no part starts or ends inside one and shows a piece of it. While a password is filled, reads and screenshots are blocked. The sign-in's scripts of
  phantab's own are `CONTROL`, which hands the locator click the control, and `WATCH_INPUT`,
  `INPUT_SEEN` and `STOP_WATCH`. They take no argument and read no field
  value: the last three listen for a trusted pointer move in the control's document;
  `WATCH_INPUT` returns only `true`, `INPUT_SEEN` only whether one came. A page can end the wait
  early or, by blocking its main thread, delay the click by up to the wait's bound (about 3 s plus
  the moves): at worst a dropped click, which it could already cause by ignoring the click.
  phantab runs the page scripts and the sign-in scripts, these four among them, in an isolated world
  per frame and document (`Page.createIsolatedWorld`,
  kept once Chrome reported it for that frame and called by its unique context id), so page script
  cannot change what they see or see what they write. The world does not stop DOM clobbering, where
  markup alone shadows a document's or a form's own properties (`<input name=action>`, `<img
  name=body>`, `<img name=querySelectorAll>`): the click checks, readFrame, the in-page checks (the
  actionability check's `disabled` too) and every sign-in script, `findSignIn` and the aim on each
  element they judge (a `<form role=button>` control among them) and the leak sweep's `readInputs`
  and `blankInputs` included, read those through
  the prototypes' own getters and methods, and a sign-in whose form action cannot be read or resolved
  is refused, never let past the cross-site check (`page_js/mod.rs` and `signin/page.rs` list each
  such read). The
  engine's click script is left as it is: a form whose field shadows `click` makes it throw, so
  nothing is clicked. Only fill's writes and the SR-61 popup script run in the page's world: fill
  reads the field and focuses it in the isolated world, and the engine decides what to clear and type,
  so the page cannot choose the keys. The service cuts the title and each element's `tag`, `id`,
  `name` and `type` to 300, `text` to 160 and `href` to 2048 itself, the page's URL in every result to
  2048, and marks a frame element outside its frame's box offscreen. A locator click is checked and
  pressed at one point, on whole CSS pixels. A click on an element something else covers there is
  refused, not pressed, and so is one where layout has a frame element on top there, other than the
  element or one holding it, whatever its `pointer-events`, opacity or origin
  (`DOM.getNodeForLocation` with `pointer-events: none` ignored: `elementFromPoint` sees through such
  a frame, yet headless Chrome routed the press into a cross-site one). The command is asked again
  with `pointer-events` honoured. Other content both answers put on top must be the element's own
  (the element, inside it through shadow roots, or inside a label for it, but not inside a link, a
  button, a form control, a `summary`, a nested label, a `details`, a `video` or `audio` with
  `controls`, an image map, an editable region or an element with a click handler in that label,
  which takes the click itself; a handler added with `addEventListener` cannot be seen, a residual):
  this answer is the later
  one, so an overlay a page timer slid in after the page's hit test is refused. A frame's offset is
  its content box's as layout has it, from `DOM.getBoxModel` (at a device scale of 1, a `0.9px` padding
  is 57/64 px in layout,
  where `parseInt` read 0 and a point between pixels passed as whole). When the two answers differ
  (content that takes no pointer events, such as a `::after` or span decoy over a frame, lies over
  the point), when the node on top is a pseudo-element, when a frame element or one above it (up its
  document's flat tree: to the slot it is assigned to, from a shadow root to its host) may move it by
  a fraction (a `transform` that only translates, `translateZ` and 3D matrices among them, a
  `translate` or `perspective`, an identity `scale` or `rotate`, a 3D or hidden-backface layer, a `will-change` for those, `position:
  sticky`, a scroll container scrolled by a fraction or with its padding box at one, a `<details>`,
  `<select>` or `<marquee>`), or hosts a closed shadow root that may slot it through wrappers the
  world cannot read (`DOM.describeNode` asked of every candidate host, in the click check's frame
  query), when a frame on the way has a content quad not the size its style gives (to a layout unit,
  and to the six digits computed style keeps; page zoom does this) or that lies 2^18 px or more out
  (where a `float32` quad no longer holds every layout unit),
  when a command fails (an older extension refuses one), when the scroll does not read as numbers or
  it, or a frame element placing the element's process up any level, changes between the check's two
  reads of it,
  or when the point falls between pixels in a frame's document, any frame element (`<iframe>`,
  `<frame>`, `<object>`, `<embed>`, `<fencedframe>`) whose box holds the point refuses the click,
  failing closed. A test build counts each such fallback by its reason (decoy, between pixels,
  transformed, pseudo-element, failed). The whole-pixel test is exact at page zoom 100% and a device
  scale of 1: layout positions are multiples of 1/64 of a device pixel, exact in an `f64`. Under page zoom or a
  fractional device scale (125%) a whole point can read a hair off whole, and the box rule answers. A frame under opaque content or `visibility: hidden` does not count, so a
  button over an embed clicks, and so does a button under a decorative overlay with no frame at the
  point. The test runs again after the pointer moved, the frame query last, just before the press.
  A click in a frame that the page scales, rotates, skews, mirrors or zooms (on the frame element or
  above it up the flat tree: a `zoom` other than 1, an `offset-path`, a `scale` or `rotate` other
  than the identity, a `transform` whose linear part, read at full precision from the typed value, is
  not the identity, an SVG, the frame element drawn at a size other than its style's, so a closed
  shadow root's scaled wrapper cannot hide a scale that changes the size by about 1/64 px or more
  (below that the closed root sends it to the box rule), a quad that is not an upright rectangle,
  checked even when something else only moves the frame, since only the quads show a mirror or half
  turn in a closed or UA shadow root (review r9 M-1), or a box model that cannot be read, which says
  phantab could not read where the frame is drawn, not that the page turns it) is refused
  before the pointer moves, since where its press lands is not known: `Covered`, in phantab's own words, with the reason
  logged (`Transformed`).
  Known false refusals, kept by design (fail closed): a frame with `pointer-events: none` inside the
  target, same-process ones too, and, under the box rule, a button over a frame, such as an honest
  play button whose icon takes no pointer events over another site's video frame, and so a sign-in
  whose button has such a frame laid over it, which ends in a wall (`no-clear-submit`, nothing
  pressed; before SR-34's frame query it pressed the frame). A rule that passed
  it (both answers name nodes of the target, and the frame is not inside it) would rest on the press
  going where `pointer-events` honoured says, over another site's frame, which is what `#xbehind`
  and `#xclear` measure, not a guarantee, so it is not taken. The sign-in's click is that
  click on the control, once its aim has passed. Neither of the click's waits needs a rendered frame,
  so it ends in a hidden window too. Residual: a property page script sets on a custom
  element (a non-reflected `disabled`) is not seen by the actionability check; a page timer can change
  the page between the second test (or the box rule) and the press; a pinch zoom is not checked (the box model's quads are scaled by it, the
  offset takes only their differences, and the point is not mapped through it); the offset is
  layout's, not paint's: Chrome draws and routes another site's frame at a whole device pixel within
  its transform node, so with a fractional offset its document can get the press under a pixel from
  the point checked (that case goes to the box rule; `#xpad` records where the press lands, and
  `#xwhole` asserts a whole offset gets it at the point checked); a transparent cover that takes
  pointer events, inside the target, over a cross-site frame with `pointer-events: none` passes as the
  target's own, which rests on Chrome sending the press to the cover (review r6 F2: the Mac's
  headless Chrome sends it there, the card taking the press with no fallback; `#xclear` asserts only
  that phantab does not falsely refuse the cover, its control press with the cover gone reported, not
  asserted, since on the Mac's headless Chrome it did not reach the frame; no lane proves whether Chrome
  presses through a cover into a frame beneath, the S5 lanes refusing before any press, so that is a
  residual, bounded by the `Covered` refusal of a frame at the point and not closed); for a cross-site frame, Chrome routes the press by
  the hit-test data of the last frame drawn, while the test reads current layout, so a page that
  changes `display`, `visibility` or `pointer-events` right after each frame can show the test one
  state and the press another (unverified, not checked); between focusing a field and typing, the page can
  move focus into a cross-origin frame, which then gets the keys; whether `Page.createIsolatedWorld`
  works in a sandboxed frame without `allow-scripts` waits on the Chrome lane's run of its test (if
  not, the frame counts in `framesUnread`). *L1: page units for the world (made once per document, made again after a navigation, a
  lost context or a unique id gone, an answer that comes before its event, never the main world on a
  failure) and the covered click (the second test, frames inside the element, the node on top: a
  frame element or a child frame's node refused, other content passed, its document coordinates, asked
  twice at the pressed point, last; two answers that differ, one that fails, a scroll that is not
  numbers or a point between pixels sent to the box rule, each with its reason; a frame placed by its
  box model, a turned or mirrored one refused, and a scaled, far-out, moved-from-above, closed-host
  or unread one sent to the box rule, as is a page that scrolls during the check, and one 10,000 px
  wide placed by its box model; other content on
  top that is not the target's own (a timer-moved overlay) refused, a pseudo-element sent to the box
  rule; when the command fails, the box of every frame element; and in node, the rules of both, a
  decorative overlay with no frame passed, `<object>` and `<embed>` found, a `0.9px` padding kept,
  transforms and zoom found above a frame up the flat tree, through slots and shadow hosts, a
  scale hidden from the computed text found in the typed value, the target's own content through
  shadow roots and labels, and a link, button, nested label, `details`, media with controls, image
  map, editable or handled element in a label not the target's); engine units for
  the
  caps and the frame box; L2: a filled field's value never appears; page tampering, clobbering markup
  (an echo behind `<img name=body>` too), an action that is not a URL and a cross-site action refused;
  a frame in the button, in the light tree or a closed shadow root, a wall with nothing pressed
  (`tests/signin_chrome.rs`); a covered button, frames inside a target, its label and its shadow
  roots, another site's frame in a closed one, a frame with `pointer-events: none` in a card link,
  another site's such frame in a card link and laid over a button (nothing pressed), a `::after` and a
  span decoy over such a frame in a card link (refused by the box rule), a button under a decorative
  overlay with no frame (clicked by the box rule), a button far down a column of another site's frame
  (clicked; a missed scroll would refuse it), a play button over that column (refused, the known false
  refusal), frames in the first view offset by a `0.9px` padding (its button clicked by the box rule,
  between pixels, and where its document got the press recorded) and by a `1px` one (settled by the
  node on top, the press got at the point checked), a frame at `left: 99.5px` in a `translate(0.5px)`
  (clicked by the box rule, transformed), frames slotted into an open and a closed shadow root under
  a translating wrapper, a sticky one and one in a scroller at a fractional corner (clicked by the box
  rule, transformed), frames in a `scale(1.5)` in the open and through a closed shadow root (refused,
  nothing pressed), a `::before` over a card's frame (refused by the box rule, pseudo-element), a
  transparent cover over a card's frame (`#xclear`: the check passes with no fallback and the card
  takes the press; a control press with the cover gone is reported), a link in a label
  laid over its checkbox (refused), the `#xpad` and `#xclear` outcomes written to `sr34-*.txt` in the
  test target's scratch directory (`target/tmp`), each asserting
  which rule answered and why (a `test-seams` counter by reason), the card and a button over a page-sized frame again with the page scrolled both ways, in the main frame and
  in a scrolled frame of the same site and of another, and the world in a sandboxed frame (`tests/chrome.rs`); the parent-frame hit test, through a sign-in whose control is
  in a frame, a nested frame or a cross-site frame, a `<form role=button>` control, and another
  site's frame with `pointer-events: none` over the button (`overframe`, a wall, nothing posted)
  (`tests/signin_chrome.rs`).*
- **SR-35** An action interrupted by a detach is never sent again. A read runs at most once more,
  after re-attach. The client's own resend is a stricter form of the same rule: a call lost on a
  kept connection (perhaps written, then the connection ended before any answer) runs once more on
  a freshly proven connection only when it is one of `status`, `heartbeat`, `pages` and `tabs`,
  which only read or say the client is still there. So an action must not be under way when a password
  manager's menu opens: in a hidden agent window `act` gives a field it fills the focus first, and after a
  step that may have moved the focus (a press, a choice, a page load) waits out the rest of 80 ms, then reads
  the page. The menu cuts that read, which may run again, and not the action (`engine/focus.rs`). The text
  then goes to that field, or one of the same name drawn anew in its place, or where the page moved the
  focus as the field got it; a date, which is set and not typed, goes to its own field alone. Once the
  frame shows another document, or the focus has gone anywhere else while phantab was cut off, or the
  field does not take the focus, nothing is typed. A focus the page's own script moves later is not waited
  for. *L1, L3, L4.*
- **SR-36** At most 6 recoveries per record per minute. Recovery clears foreign frames only in hidden
  agent windows and never touches a visible tab. Chrome's start-up switch
  `--extensions-on-extension-urls` would end these detaches, and phantab neither sets nor suggests it: it
  lets every extension with the debugger permission, phantab's included, into other extensions' pages, a
  password manager's among them. *L4.*
- **SR-60** A JavaScript dialog in a hidden agent window is answered by the extension before Chrome
  draws it: leave and alert accepted, confirm and prompt dismissed. Dialogs in a window the owner can
  see are never answered. An isolated-headless page answers its own. The agent learns each dialog's
  type, page text (cut to 500 characters) and answer in its next `snapshot`, `wait` or `act` result.
  A hidden page the agent closes is closed with `Target.closeTarget`, which runs no `beforeunload`;
  it is never kept as a spare window and blanked, as that navigation would run it.
  Only a tab that could not be closed so (no debugger may attach to it, or the close was refused) or
  is still open 2 s after its close was sent goes with `chrome.windows.remove`, which may raise
  "Leave site?". Its session, if any, is kept for that, and a tab attached only for its close (a
  popup) has the `Page` domain turned on first, so the dialog is answered as above. A window shown to
  the owner while it closed is theirs: no close is sent to its tabs once its record reads shown, it is
  not removed, and the bridge's `closeTab` answers an error saying it was left open (the engine
  ignores `closeTab`'s result today). A window whose record is gone is not taken as shown.
  A tab or target list that cannot be read leaves the window to the fallback. A session kept only for
  the close is detached when the close ends: at once when no fallback follows or the close fails
  (`chrome.windows.remove` fails, the window was shown, or another error), else once the window is
  gone, at most 10 s after the fallback. After a fallback the window takes no second close until it is gone (at most 10 s), so none can
  take or cut that session. A badge click detaches it at once only when its window is not closing
  (SR-22), and an attach that lands after its close ended is detached at once. A window's tabs close
  in parallel and every step is bounded (no close is sent after 4 s), so the close replies within
  about 8 s, under the service's 15 s for an op.
  *L1: extension and engine units; L4: a hidden page's close and navigation do not wait on
  "Leave site?", its close opens no dialog and (macOS) leaves its window minimized throughout, and
  confirm and alert are reported.*
- **SR-61** A page in an agent window opens its popups as tabs of that window, with `opener` and the window
  name kept, and a closed hidden agent page takes its window and those tabs with it. A tab in a hidden agent
  window is muted, and a new one there does not take the agent page's place as the active tab. A link the
  owner clicks in another app, which Chrome opens in its last used window, does not stay in a hidden agent
  window: it moves to the owner's own window, in front, with its sound. Only Chrome's own mark in the tab's
  history (`auto_toplevel`) counts, which nothing a page or an agent's click opens gets, so a page cannot
  reach the owner's screen this way. The mark is read through a debugger session of the extension's own,
  which ends with the first answer, the window's close, a badge click or the service's attach, and after 60
  s at most. A link whose mark is not read by then stays hidden, muted, and goes with the agent's page: one
  whose page redirects by script the instant it loads (now and then), one a badge click or a slow answer cut
  off, and one Chrome lets no extension debug (its Web Store; a local file, when the extension may not read
  files). A shown window has its sound back. The owner's own tabs get neither change. A hidden agent window
  stays hidden when Chrome shows it for a new tab: on Windows the hide is applied again at every show until
  the owner is shown the window, and a destroyed window is forgotten; the hook that does it sees only the
  windows of the Chrome process that owns a kept window, and only while one is kept and that process runs
  (held open, so its id is not reused while hooked). On macOS the extension minimizes it again, for 2 s
  after each new tab, until the window is shown (briefly visible while it animates). *L1: extension (a
  clicked link moves, a tab the page opened stays), page and engine units, `win32.rs` units
  `keeper_scope_and_lifetime` and `an_ended_process_takes_its_windows_and_hook`; L4: a hidden page's popup
  lands in its own window, keeps its opener, shows no window (Windows) or leaves it minimized (macOS), and
  goes with the close, and (Windows) a link clicked in another app comes to the owner's window; L5: a kept
  window's show is undone, a released one stays shown, a popup, a tab and an alert from its page leave it
  hidden, and a killed browser's hook is dropped.* The popup script wraps `window.open` and the
  three-argument `document.open(url, name, features)`, which Blink sends to the native `open` past a
  replaced `window.open`. It runs in the page's own world, and a page can tell it is there (a Proxy's
  `toString` has no name); phantab does not try to hide that it drives a page. Chrome injects it into every
  new main-world context, a new iframe's initial `about:blank` included, so an `open` taken from a fresh
  same-origin iframe is wrapped too. *The real-Chrome lane (`phantab-cdp/tests/chrome.rs`) opens a popup
  each way and checks it is a tab of the page's window.*
- **SR-37** `shutdown` refuses while records remain; the service refuses to stop during a takeover.
  The refusal names how many remain and the first five pageIds, marking an orphaned hand-off, with no
  URL or title. Any holder of the service's token can ask, so it lists other sessions' live pageIds:
  each a random UUIDv4 that every page call checks against its owner (SR-27), so it reaches nothing
  another client owns, except an orphan's, which `adopt` and `browser_resume` take only with the
  owner's confirmation (SR-27's one exception). For an orphan the refusal tells the agent to ask the
  owner first, never to assert `ownerConfirmed` itself (T5).
  MCP clients with no heartbeat for 10 minutes are released (not `cli:` clients). *L3.*
- **SR-77** The sensitive-set check (`guardrails` `light` and `full`, `docs/GUARDRAILS.md`) is a script
  of phantab's own, `page_js/sensitive.js`. It runs in the isolated world like the scripts of SR-34 and,
  like them, reads the document, the control and its form only through the prototypes' own getters and
  methods (`Document.prototype.querySelector`, `elementFromPoint` and `activeElement`,
  `Element.prototype`'s `tagName`, `getAttribute`, `closest`, `matches`, `querySelector` and
  `querySelectorAll`, `HTMLElement.prototype`'s `innerText`, `Node.prototype`'s `textContent`, and an
  input's or button's own `type`, `value` and `form`), so markup that shadows those names on the
  document or on a form (DOM clobbering) cannot make it throw or answer for another element. It
  returns one of three words or `null`, never page text (SR-32). A page that cannot be read at all (a
  frame gone mid-check) still lets the act through, as `docs/GUARDRAILS.md` says: the check is a
  prompt for the owner's word, not a wall, and it does not run under the default `parity`. *The
  real-Chrome lane (`engine_chrome.rs`,
  `markup_that_shadows_dom_properties_cannot_silence_the_sensitive_check`) clicks by selector and by
  point and presses Enter on a page that shadows every one of those names, and is refused each time.*

- **SR-96** `select` on a searchable combobox (`engine/combobox.rs`, `page_js/combobox.js`, hardened
  as SR-34's scripts are) takes one empty, enabled, visible text `<input role=combobox>` that is not a
  password, card or one-time-code field, and reads options only from the one `role=listbox` the field
  names with `aria-controls` or `aria-owns`, whose id no other element has. It types only while that
  field has the focus, and clicks only the one enabled option whose name is exactly the label, refusing
  one that is or holds a link or a form's submit button and checking the option, the list and the focus
  again just before the click. It never presses Enter, Escape or a shortcut. It reports a choice only
  when the field has let go of the typed text and its own part of the page shows the label once more
  than just before the click, so a static hint or another widget's text is no evidence; otherwise it is
  an error. On a refusal it removes, with Backspace while the field has the focus, only a prefix of what
  it typed, never text or chips that were there before. Under `light` and `full` the field and the
  option's point are checked by SR-77 before either is clicked. *Unit tests in `engine/combobox.rs`
  and the real-Chrome lane (`engine_chrome.rs`,
  `select_chooses_in_a_searchable_combobox_only_what_it_can_prove` and
  `a_combobox_option_is_asked_about_as_a_click_on_it_would_be`) cover each case on
  `/forms/combobox`, and that the form is never sent.*

- **SR-88** `screenshot` and `snapshot` save their result to a file only when asked with `path`.
  Writing a file adds little: the MCP client that asks already runs as the owner, with his disk, and
  the service writes as that same user, so it writes nothing the client could not. What is refused:
  a path that is not absolute (it would land in the service's own working folder), a folder that does
  not exist (named in the error), and a file that exists unless `overwrite` is true; a file that
  appears between the check and the write is still not replaced (it is made new). A saved snapshot is
  redacted as its answer is (SR-45). Every screenshot refusal (a page that showed a password or code
  back, a sign-up's new password on the page, SR-82) comes before any argument is read, so it refuses
  every form: `path`, `format`, `fullPage`, `selector`, `width` and `height`. `width` and `height`
  emulate the view for that picture alone through the already-allowed
  `Emulation.setDeviceMetricsOverride`, put back after it, also when it fails. On a page handed to
  the owner its view is his window, so `width`, `height`, `selector` (which scrolls the element into
  view) and `fullPage` (which Chrome captures beyond the view) are refused there before Chrome is
  asked anything; the plain picture of the view is not. No CDP method was added. *L1:
  `engine::files` tests (relative, missing folder, existing file, a file that appears after the
  check), every new form refused on a marked page and its saved snapshot redacted
  (`after_an_echo_every_answer_is_redacted_and_the_tab_refuses_screenshots_until_it_closes`), a held
  page's refusals (`a_held_page_refuses_a_picture_that_moves_its_view`); L3:
  `screenshots_and_snapshots_are_saved_as_files_at_the_size_asked`.*

- **SR-89** The steps that act beyond a click or a keystroke: `upload`, `dialog`, `back`, `forward` and
  `reload` (and `hover`, `drag`, which only move the mouse). An upload sends only files named by an
  absolute path that exists and is a file, checked by the service before the page is touched, into an
  element that is an enabled `<input type=file>` taking that many files (`DOM.setFileInputFiles`): phantab
  never opens or answers a file chooser. The service runs as the owner, so any of his files can be named: with
  `guardrails` `light` or `full` every upload is asked about first (`ownerConfirmed`), whatever the
  site, and so is every `["dialog", "accept"]`, since a confirm's yes may be a deletion or a payment;
  a dismiss is not asked about. A dialog answer is used once, for that page's next dialog, and only on
  a page the owner cannot see: an isolated page, or a hidden agent window, where the extension refuses
  the answer for any other tab and drops it when the window is shown or the tab detaches. `back` and
  `forward` go only to a website (http or https) entry and take the site's lease first, as
  `navigate` does; with guardrails on, a move or reload onto an entry Chrome marks `form_submit` is
  asked about first. A drag is checked at its drop target, and a key combination by its last key, as a
  click and a press are. A `drag` by selector is refused, as a click is, unless each of its elements is
  on top at its own point (the covered check a click by selector makes), in the click's order: both
  checked before the first mouse event, and both again once the pointer has moved to the start and the
  page has had a frame, so an overlay a page slides in as the pointer arrives is seen. That second time
  the drop target is checked first and the start last, one after the other, so a page that holds the
  drop target's check open cannot change the start after it was checked; the button then goes down
  where the pointer is, with no second move. A refusal at either check pressed nothing and says so,
  naming the end. Work a page's handler leaves for later, a timer that fires between the start's last
  check and the press, is not seen at the press point, exactly as for a click. The drop target may
  have been checked earlier than the start by as long as the start's check waited, and nothing the page
  does once the button is down is seen, such as what it lays over the drop point. Both are residual. A
  page handed to the owner refuses every one of these steps. Four CDP methods
  were added to SR-20's list: `DOM.setFileInputFiles`, `Page.getNavigationHistory`,
  `Page.navigateToHistoryEntry` and `Page.reload`. *L1: `engine::steps` tests (relative, missing, a
  folder, a non-text path); the extension's answer used once and refused for other tabs
  (`events.test.mjs`); L3: `upload_sets_a_file_input_and_refuses_what_it_cannot_send`,
  `with_guardrails_on_uploads_and_dialog_accepts_are_asked_about_first`,
  `moving_onto_a_page_a_form_sent_is_asked_about_first`, `a_handed_over_page_refuses_every_new_step`,
  `a_drag_onto_a_covered_list_is_refused_before_any_mouse_event`,
  `a_drag_whose_page_covers_an_end_as_the_pointer_arrives_presses_nothing`,
  `a_drag_checks_its_start_last_so_a_page_holding_the_drop_check_open_gets_no_press`,
  `with_guardrails_on_a_drop_on_a_pay_button_and_shift_enter_in_a_card_form_are_asked_about_first`.*

- **SR-90** Developer tools: the setting `devTools` in `config.json`, off unless its value is the JSON
  boolean `true` (a string, a number or anything else is off), read at service start. Off, nothing new
  is reachable: `phantab mcp` lists none of `browser_evaluate`, `browser_console` and
  `browser_network`; the service refuses `evaluate`, `console` and `network` with an error that names
  the setting; the bridge refuses SR-20's developer-tools commands and drops their events; the welcome
  does not declare `devTools`, so the extension refuses those commands too and forwards none of those
  events. On:
  - `evaluate` runs the agent's function in the page's own world (the main document, or a frame named
    as the snapshot names frames) with the arguments given, awaits a promise, and answers its result as
    JSON. It can do whatever the page's own scripts can: read and change the page, its storage, what
    its fields hold and `document.cookie` (every cookie of the page that is not httpOnly), and call the
    site as the owner. httpOnly cookies stay out of its reach, since no cookie command is listed. It
    counts as a write: refused on a page handed to the owner, as a click is, and it takes the site's
    lease as a step does. Under `guardrails` `light` and `full` every call is asked about first
    (`ownerConfirmed`), since no check can read what a script will do; under `parity` it runs. A
    function that does not answer within its time limit (10 s unless `seconds` asks less) is answered
    with an error. The call races a page timer of that limit, so a promise that never settles answers
    then and is left alone; a script still running then is stopped with `Runtime.terminateExecution`,
    sent only when a trivial second script cannot run beside it. No call is left open on the tab, so
    the answers behind it are not held. Its result is
    cut at 20,000 characters unless saved with `path` (SR-88's rules), and its answer, saved file and
    error pass SR-45's redaction as every answer does.
  - A script and a password phantab filled never share a page, in either order, so SR-39 and SR-80
    hold with the setting on. A script first: from the moment `evaluate` starts a script, in any
    frame, its tab is marked until the tab closes, whatever the tab loads meanwhile (a script that
    then throws or times out ran; one refused before it starts, by the setting, a handed-over page or
    a question to the owner, did not). `browser_sign_in` and `browser_sign_up` refuse on a marked tab
    before any provider is asked, and their fill looks again just before it types, for a script that
    ran while the provider answered; the provider has then been asked, but nothing is typed. A fill
    first: every fill of a sign-in or sign-up first marks the main document it fills, by its
    `performance.timeOrigin` read in phantab's own world, and does not fill when that cannot be read;
    `evaluate` refuses on that document until a reload or a navigation replaces it, as well as while
    a sign-up's new password is in its fields (SR-80). `console` and `network` run no agent code: they
    return what the page and Chrome wrote, and no `browser_act` step puts a script into the page (its
    addresses are `http` and `https` only, and its typing is the agent's own text). The marks live in
    the service's memory, so a restarted service starts with none.
  - `console` and `network` are reads. Each starts recording a page at its first call, which says so
    and that nothing before it was kept; a page never asked about sends no extra event (perf-data-3's
    note). Recording covers the tab's own target (its main document and the frames Chrome runs in the
    same process), not a frame in another process, and ends when the page closes. If phantab replaces
    a page's connection (a recovered page), recording starts again and its next answer says so. Each
    page keeps at most 200 console messages, each cut at 2,000 characters, and 500 requests; beyond
    that the oldest is dropped and counted. Both keep what came since the page's last navigation.
  - The network's headers are cleaned in the service, before any answer or saved file: `Cookie`,
    `Set-Cookie`, `Authorization` and `Proxy-Authorization` are removed in any letter case, from
    requests, responses and redirects alike, and only Chrome's header maps are read (never its raw
    `headersText` or `requestHeadersText`). `...ExtraInfo` events, which carry the raw headers with
    their cookies, are never enabled, never forwarded by the extension and never read by the service.
    `Network.enable` asks for no posted data (`maxPostDataSize: 0`), and no request body is returned,
    so a posted password never reaches the service. A response body is returned as Chrome holds it,
    cut at the size limit or saved with `path`: it is whatever the site sent the owner, which may hold
    a token or a value the site echoes, and only SR-45's redaction applies to it. A URL is returned
    whole, its query string included. A body Chrome no longer holds is an error that says so.
  - What the extension's check is worth: it holds against an agent, a page and a peer that is not the
    service, not against a compromised service. The service declares `devTools` in its own welcome, so a
    service an attacker controls declares it too; and `Runtime.callFunctionOn`, in SR-20's first part,
    already lets such a service run a script in the page's own world with no setting at all. What no
    welcome unlocks is the ban: the cookie commands, the rest of `Network.*`, `Storage.*`, `Fetch.*`,
    `Browser.*`, `Security.*`, `Page.setDownloadBehavior`, and every `...ExtraInfo` event. So httpOnly
    cookies and the raw headers stay out of a compromised service's reach too, while every other
    cookie is in reach of its scripts, as it was before this setting.
  *L1: the setting's values and the refusals while off (`engine::devtools` tests); the list's two parts
  and the bans (`cdp_methods` tests; `ops.test.mjs`: developer-tools commands refused unless the
  welcome declared `devTools`; the bridge's `devtools_commands_are_relayed_only_with_the_setting`); the
  header removal (`cookie_and_authorization_headers_never_leave_the_service`); no `...ExtraInfo` event
  forwarded (`events.test.mjs`) or read; L3: `developer_tools_read_the_console_and_network_and_run_scripts`,
  `evaluate_reads_a_frame_cuts_saves_throws_and_times_out`, `developer_tools_are_off_unless_set`,
  `evaluate_is_a_write_and_is_asked_about_under_guardrails`, `recording_traffic_is_counted`. A script
  and a filled password: L1 `a_script_marks_its_tab_until_it_closes_and_a_fill_marks_its_document`;
  L3 `a_tab_a_script_ran_on_is_never_signed_in_or_up` (the review's case: a script that copies a
  password field, reversed, into the title and the console), `a_document_a_password_was_filled_into_runs_no_script`,
  `a_refused_script_leaves_its_page_open_to_sign_in`.*

- **SR-91** Emulation and performance traces: `browser_emulate` and `browser_trace` are developer
  tools under SR-90's setting. Off, they are not listed, the service refuses `emulate` and `trace`
  naming the setting, and their Chrome commands (SR-20's second part, each by its full name) are
  refused by the bridge and the extension. On:
  - What an agent gains: it can make one page slower (`Emulation.setCPUThrottlingRate`, 1 to 20 times;
    `Network.emulateNetworkConditions`, offline, latency and speed), tell it another position
    (`Emulation.setGeolocationOverride`, ended by `Emulation.clearGeolocationOverride`), another user
    agent (`Emulation.setUserAgentOverride`) or another colour scheme (`Emulation.setEmulatedMedia`),
    and record what the page did while a trace ran (`Tracing.start`, `Tracing.end`, then `IO.read` and
    `IO.close` on the trace's own stream). Each is something the owner could do in DevTools on that
    tab; none reads a cookie or reaches another tab.
  - The location is only what the page is told. Phantab never grants the permission to read it
    (`Browser.*` stays banned), so a site the owner has not allowed to read the location still cannot,
    and one the owner has allowed reads the position the agent set.
  - Emulation is per page and never outlives the agent's hold on it: it is kept on the page's record,
    listed in `browser_pages` and in every answer that describes the page, and ended by a `clear` call,
    by the page's close (a tab that stays open, an owner's or the agent's own kept as a spare for its
    next open, is put back first) and by its release to the
    owner with `browser_show`. A new debugging session on the page (a recovered page) starts with none,
    as Chrome ends a session's emulation with it. Emulation is a write: a page handed to the owner
    refuses it. Network conditions also start the page's network recording (SR-90), since Chrome
    applies them only with its Network domain on.
  - A trace is one at a time across the service. It records the page's own target with only the
    categories phantab names (`devtools.timeline` and its frame and stack parts, `toplevel`,
    `v8.execute`, `blink.console`, `blink.user_timing`, `latencyInfo`, `loading` and the CPU profile),
    with every other category excluded: no `disabled-by-default-devtools.screenshot`, no `netlog`. It
    ends at `stop`, at its time limit (30 s unless asked, at most 120) or once Chrome's 20 MB buffer is
    full, and the answer says which; a stream over 128 MB is refused and its stream still closed. Its page's close,
    a kept spare and the service's end each end it, unsaved, and a start that fails part way (a
    reload past the navigation time limit) ends what it began before it answers the error; a page whose
    trace Chrome left unanswered at that end has it ended again by its next start or its close. With `reload`, it is a write (refused on a
    held page, asked about first as a reload is under `light` and `full`).
  - What the saved file holds: the trace events of everything the page did while it ran, the URLs of
    every request and script (query strings included), their timings, script and function names,
    console timers and user-timing marks, and Chrome's metadata about the machine and browser (system,
    processor, graphics, version). Before it is written, the service drops every `Cookie`, `Set-Cookie`,
    `Authorization` and `Proxy-Authorization` key or header entry in any letter case and Chrome's
    `command_line` (it names the profile folder), then applies SR-45's redaction; the file goes through
    SR-88 (absolute path, no overwrite unless asked). It holds no screenshot.
  - The numbers a stop answers come from the page's own performance entries, read in a world of its
    own, not from the trace; a number the page did not report is missing with the reason, never 0.
  *L1: `engine::measure` tests (settings checked before anything is sent, no secret header and no
  command line in a saved trace, no screenshot or network-log category); `page::tests` (a trace over
  its size refused with its stream closed, a trace that never completes freed at its wait); the lists
  (`cdp_methods` tests; `ops.test.mjs`: a stream read only for the tab's own finished trace;
  `events.test.mjs`: a trace's events cross only while it runs); L3:
  `trace_saves_a_performance_trace_and_the_page_s_own_numbers` (it also greps the file for the
  fixture's cookie and token, which the page did send), `emulation_reaches_the_page_and_clears_on_clear_and_close`,
  `a_cpu_slowdown_lengthens_the_load_and_a_trace_ends_at_its_time_limit`,
  `developer_tools_are_off_unless_set`.*

- **SR-95** Screenshot masks (README § Results can be files). `browser_screenshot` with `mask`, 1 to
  20 CSS selectors of at most 1,000 characters, paints every element they match opaque black in the
  picture's own pixels before it is saved or answered. The page is not changed. What it is, and what
  it is not:
  - It hides what the selectors match, nothing else. It finds no personal data and reads no text or
    value looking for one: a copy of a value that no selector matches is pictured (residual R25). It
    covers pixels only: the snapshot and the developer tools still read what it hides. It is not
    access control.
  - What it reads: in phantab's isolated world (SR-34), the boxes and computed style of the matches
    and their descendants, the view's scale, scroll and size, and whether a Web Animation runs; in the
    main frame and each website frame whose box the picture shows, nothing else. No answer or refusal
    repeats a selector or a page's words: a selector that matches nothing or does not parse is named by
    its index, and the answer counts the matches of each (`masked`). A page handed to the owner
    refuses a mask before anything is read.
  - A masked picture goes to the service as its own method, `screenshot_masked`, and the plain
    `screenshot` refuses any `mask` key, null included. A service that predates masks does not know the
    method, so it refuses before it takes or writes anything; the MCP server says so and never sends the
    plain method instead. A version check alone would not do: a service started between the check and
    the call would take the picture and ignore the mask.
  - It always captures the view, never beyond it, so a box measured in the view is a box in the
    picture: `fullPage` emulates a view as tall as the page at a device scale of 1 for that picture
    alone (refused first past 32,768 pixels a side or 40 million pixels), and `selector` scrolls the
    element into view and cuts it from the painted view (refused when it does not fit). The view is put
    back afterwards, also on a refusal.
  - A box is the union of the match's border box, each descendant's box and text range, and the scroll
    overflow of each that shows its overflow, padded by 2 px plus the largest shadow and outline any of
    them draws (their `::before`, `::after`, `::first-letter` and `::first-line` included, and the
    `::first-letter` and `::first-line` of each element above the match, which draw its text), each
    multiplied by how much the `zoom`, transforms and `scale` on it and above it draw it
    larger (never by less than 1), then placed at the device scale and clipped to its frame. What it
    cannot place for certain refuses: a `filter` or `-webkit-box-reflect` on, above or in a match or
    above a frame; a `::before` or `::after` that is positioned, floated or transformed; a shadow or
    outline drawn at a scale no style shows, so its reach cannot be known: under a 3D transform, in or
    on an `<svg>` (whose viewBox scales what is in it, HTML in a `foreignObject` included; a text
    shadow an SVG icon inherits but never draws does not count), or on a `::before` or `::after` with
    a `zoom` of its own above 1; a list marker drawn outside its item
    that is not a plain bullet or number (its own `::marker` text, a string or custom counter style, an
    image), since that is drawn outside every box (a plain bullet or number there is pictured); a pinch
    zoom; a frame in the
    picture that is not a website (`about:blank`, `srcdoc`, `data:`, the browser's own), is moved or
    turned by a transform, sits at a fraction or under a closed shadow root, or does not answer in 3 s;
    more than 50 frames or 200,000 elements; a picture not the size of the view measured.
  - It measures, captures, then measures again, with a watcher in between (DOM changes in the document
    and its open shadow roots, scroll, resize, load, fonts, animations, and each match's box every
    animation frame). Between the first measurement and the capture the page must draw 2 animation
    frames, within 2 s, or the picture is refused: Chrome can hand back a frame drawn before the layout
    it was measured in (seen in a tab just opened in a hidden window, an earlier surface tiled across
    the view), which no measurement can tell. Only a page whose measurements agree and whose watcher
    saw nothing is painted; a page that changes in 3 tries is refused. A page written to defeat this is
    out of scope (R25).
  - On any refusal nothing is saved or answered: the picture is painted before the file is written,
    the file is written through SR-88 (an existing one is replaced only with `overwrite`, and is left
    as it was when the mask refuses), and the decoded pixels are zeroed when dropped. A masked picture
    is a PNG; JPEG is refused.
  No CDP method was added. Agent pages are emulated at a device scale of 1 (`recover`), so a scale
  other than 1 reaches only an owner's attached tab; the lane tests both. *L1: `engine::mask` tests
  (selector bounds and index-only refusals, boxes painted at the device scale inside their frame, an
  element cut at its place, a picture of another size or too large refused before it is decoded, two
  measurements agreeing only when nothing moved);
  `a_mask_goes_only_by_the_masked_method_and_is_refused_before_anything_is_taken` (`engine/tests.rs`);
  `a_masked_screenshot_is_refused_by_a_service_that_predates_masks_and_never_taken_plain`
  (`tests/mcp.rs`: inline, to a new file and over a kept one, with plain pictures still taken); L3:
  `masks_hide_every_match_and_nothing_else_at_scale_1` and `_at_scale_1_5` (`engine/mask`: canaries in
  repeated inputs, text shadow and outline with an SVG icon inside, a text shadow a zoom and a scale
  draw three times as far, a `::first-letter` shadow, a span and a `::before` its paragraph's
  `::first-line` shadows, overflow, `::after`, an open shadow root, a slot, a same-site and a cross-site frame, a fixed bar and below the fold, beside an unmasked SVG
  chart with a shadowed label, at the view, scrolled, full page and
  one element; every pixel of canary colour gone and the copy beside it kept; an unmasked copy left
  showing; moving, replaced, restyled and sliding elements, a filter, a `srcdoc` frame, a positioned
  `::after`, a turned frame, an outside list marker of its own, a shadow turned in 3D, a shadowed
  canary in a `foreignObject` of an SVG drawn three times as large, a shadowed `::after` with a zoom
  of its own and a page too large each refused inline, to a new file and over a kept
  one, with nothing written, the kept file unchanged and the view put back); L4:
  `masked_through_the_bridge` (`engine_real_extension.rs`: the canaries masked through the real
  extension in its hidden window, the first picture right after the page opens, no canary pixel in
  any).*

### Verification hand-off
- **SR-68** Phantab never solves a verification check. During a check it only reads: the CDP frame
  tree, the challenge frame's box as its parent lays it out, whether that frame's element shows (read
  on the element in the parent document), `VERIFY_STATE` in the main frame and, once the
  check is gone, the page's rejection words and history (SR-102), the page's visual
  viewport in the main frame's isolated world when Chrome refuses its layout metrics, and, while a
  live view streams (SR-101), the window's `innerWidth` and `innerHeight` in that isolated world and, for a
  touch screen, where the text fields are outside the challenge frame. A live
  view whose pictures stopped also has the main frame draw two frames there (SR-101). `VERIFY_STATE`
  also names a site's own "I am human" box (`humanCheck`), which Phantab never ticks or continues. It
  sends no input, focus or script to a challenge frame, and no input to the page at all except the
  owner's, through the viewer or their own window. No solving service, no change to the browser's
  identity. While the owner has a page with no debugger attached (SR-69), the same reads come from the
  extension's `lookQuiet`: one script in the main frame's isolated world that reads the frame
  elements of that document and its shadow roots, never a frame's own document, and writes nothing. Agent writes to the page and its site are refused while the check is live. A check pops up
  at most once per page in 10 minutes and three times per site in an hour; past that nothing pops up.
  A reset inside an open view is no pop-up. Its one script that is no read empties the page it is about to
  reload, so that reload asks no "Leave site?" (SR-102).
  *L1: the rules and limits; L3: no `Input.*` reaches a page between its check and the check's end
  that the owner did not send.*
- **SR-69** A check's end hands back only a hand-off Phantab started. A page the owner held before
  the check stays with them until their own handback. `resume` refuses while a check Phantab started is
  live. A hand-off of a page in the owner's Chrome detaches the debugger from its tab until the
  hand-back attaches it again, so the owner works in an ordinary tab: nothing Phantab adds to a page
  under automation (the debugger, its emulation, a trace) is on it while they do. Every read of the
  page is refused meanwhile. This changes nothing a check could use to pass by itself: the owner still
  does every check. A page with a remote viewer, a passkey request or no ordinary tab (isolated) stays
  attached, and so does a check `lookQuiet` could not see (a challenge frame inside another frame, or
  past the 100 frames it reads), so its "no check" never hands the page back while the owner is still
  on it. A handover keeps such a page with the owner (SR-92): the next service holds it paused and
  handed with no debugger attached, and only the owner's hand-back attaches it. The one other way is Phantab
  Live, which attaches it to show the page there. A Live in sight, on any device, asks for the request
  at its top by itself (`bring`); one in a background tab or on a locked phone asks for nothing. **Open in Chrome**
  lets go of the page again, and it stays an ordinary tab: `bring` refuses it, and only the owner's own press
  (`here`: **Do it here**, or its row) brings it back. The same holds for one they took on this computer's own Live
  page, which opens in Chrome. A page that could not be brought waits for a press too. The page stays the owner's.
  While Live has it, its agent reads as little as before: snapshots, pictures, page waits, the console and the
  network list are refused, and it is told the address of the hand-off, not where the owner went since. That also
  holds for a page the owner took in Live (**Take control**). It does not for one that never left its debugger: a
  check on such a page, or an isolated page its agent handed over, can still be read by that agent. A page
  with a remote viewer never lets go of its debugger, so **Open in Chrome** only brings its window to the front.
  *L1 (`dashboard_brings_a_page_from_chrome_and_leaves_one_the_owner_keeps_there`,
  `a_page_kept_in_chrome_is_still_kept_after_a_handover`);
  L3 (`a_request_opens_by_itself_on_every_live_in_sight`).*
- **SR-70** The remote view listens on loopback only (`remoteViewer.listen` must be a loopback
  address); Phantab opens no network listener of its own. The listener serves `GET /view`,
  `POST /viewer` and the SR-105 allowlist. Everything else, `/rpc`, `/bridge`, `/health` and `/hello` included, is 404, and no
  upgrade is served. It answers only the exact Host of `publicBaseUrl`, refuses any other Origin, and
  with `trustedIdentity` refuses a request whose header does not equal the owner's identity (constant
  time). A bad setting leaves it off. *L1: config checks; L3: each refusal.*
- **SR-71** A link's token is 24 CSPRNG bytes, made at the pop-up, in the link's fragment only, for one
  page. It works only on the remote listener and only while its check is live: a clear, Skip,
  expiry after 15 minutes, a close or a release ends it. It is never written to disk or into `status`.
  *L3: the token works only on its listener, dies with its check, and is in no runtime file.*
- **SR-107** One session at a time has a site's check or sign-in (`engine/site_turn.rs`, README § One check
  or sign-in per site). While a session's page has a live check that stands in front of the site (a wall, a
  passkey, or a check in a form that asks for a sign-in and nothing else) or a `browser_sign_in` on it runs,
  another session's page in the same Chrome profile on the same registrable site starts no hand-off, fetches
  and types no login, and refuses writes while it shows the check. The turn is taken under the engine lock,
  so two that ask at once never both get it. This passes no check and skips none (SR-68): the waiting page
  is opened again, and brings its own check if the site still shows one. It cannot be used to hold others
  for long: a check ends by expiry, a sign-in with its call (2 minutes more after a step that leads to
  another), and either with its page. What the waiting session is told has its own site's name and a fixed
  word, never the other's page id, link, token, address or chat (SR-29, SR-71); that another session is at
  that site is all it learns. A check the owner declined, let expire or that the site rejected is not
  brought again by a page that waited for it, for 10 minutes, unless its agent asks. At expiry Phantab
  closes the page if the agent opened it, it was not the owner's before the check, it is not isolated and
  the check is not a form's, which may hold typed work; an answer that comes before the close keeps it. Its
  id then answers why to its own session only. *L1: `engine/tests/site_turn.rs`, what is held and what never
  is, each way a turn ends, and that no text names the other page.*
- **SR-72** A hand-off's wake token is 24 CSPRNG bytes, made with the link, never the link's. It reads
  only its check's state name and page id, through `check_wait` on the endpoint token's `/rpc` (no
  remote listener takes it), compared in constant time; it opens no view, sends no input and reads no
  page content. It is in the `wake` command line, so it is in the agent's chat and the process table;
  that reveals when a check ended, nothing more. It answers for 17 minutes after its pop-up, then is
  forgotten. It is never written to disk or into `status`. *L1: the token is not the link's, opens no
  viewer on either listener, and an unknown one answers `gone`.*
- **SR-94** A hand-off's watch (`browser_show {pageId, wakeOn: {confirm?, error?}}`, README § Connect
  your agent). The agent declares up front at most 8 phrases of 3 to 100 characters, plain text
  (control characters are refused); a refusal never echoes one, and neither does any result, log or
  error. It is refused with `release` or `verification`, on an isolated page, off http(s), with a bridge
  older than 0.6.9, and on a page that is already the owner's or already watched: a watch is set once,
  as the hand-off starts, and a repeated `browser_show` neither rearms nor extends it.
  - *What is read.* While the owner holds the tab, the extension's `lookFor` runs one script in the
    tab's main frame, in its isolated world, about once a second (look-for.js), with no debugger
    attached. While they have the page in Phantab Live (SR-69), the service runs the same script in an isolated
    world of the same frame through the debugger that is on it there. It first compares `location.origin` with the origin the page was handed over on; on any
    other origin it reads nothing and answers only that. On that origin it reads the main document's
    text nodes, skipping form controls, anything editable (contenteditable, designMode), anything a
    widget role makes a control (a text box, a list's options, a keyboard's keys), templates, scripts,
    hidden and unrendered elements, embedded documents, shadow roots and frames, and answers one
    boolean per phrase, the document's `timeOrigin`, how it was reached and whether the read was
    complete. No page text leaves the page.
  - *What counts as new.* The baseline is read right after the detach. A phrase counts only on the
    armed origin, and only when, in the armed document, a complete read saw it absent earlier, or in a
    document made after the arm that was not reached by reload or back/forward. A document reached by
    reload or back/forward, or made before the arm, counts nothing. A read is complete only when the
    document had loaded, had a body and was read whole (2,000,000 characters); an incomplete read's
    misses are unknown. A phrase fires once successive reads of one document have shown it for 1 s; a
    failed read, an off-origin read or a new document restarts every count; an error wins a tie.
  - *What it answers.* The watch ends once, with one of `confirm`, `error`, `returned`, `closed` or
    `expired` (15 minutes), through `handoff-wait`'s token: 24 CSPRNG bytes, held as SR-72 holds a
    check's, that answers only a hand-off's watch, never a check's, and only its state and page id.
    It does nothing to the page: no attach, resume, retry, click or navigation. The owner's handback
    (`full`) and the sensitive set are unchanged.

  A page can forge a phrase: the answer is a hint, and the agent checks the page before acting on it.
  *L1: the phrase rules, the refusals and the matcher's stale, reload, back/forward, incomplete-read
  and stability cases (engine tests); L3: a real page in headless Chrome wakes `handoff-wait` on a new
  phrase and on nothing in editable content, fields, options, an on-screen keyboard, a template,
  hidden text, a stale banner, its reload, a back/forward return or another origin, with nothing
  attached and the owner keeping the tab (verification.rs).*
- **SR-75** Passkeys (README § When a site wants your passkey). Phantab never answers a passkey request with the owner's own
  authenticator: it counts them in an agent's page and hands the tab to the owner (or, under parity,
  answers with a passkey saved in the vault, SR-93). The counter (`PASSKEY_WATCH`) runs in the page's main
  world, passes every call through unchanged (except in SR-93's direct mode and its relay of a `get`
  request, which the page sees only once a sign-in asks that request again) and keeps four integers
  (asked, waiting, answered, and waiting since the page loaded), never what was asked or answered;
  only those four leave the page, checked as non-negative integers. A page can forge or
  hide them: forging only shows its tab to the owner (as `browser_show` does) or keeps an armed key
  for the rest of its own sign-in (SR-93), and hiding leaves the sign-in as it was before. A passkey
  wall on a page that shows a control signing in another way
  (`otherWay`, signin_find.js) is not handed over: the answer adds `anotherWay: true` and a literal
  `next`, never the page's words (SR-39). Nor is a request that waits after a username or password was
  sent, where no saved passkey can be used and a code field came up in the frame that sent it: the answer is
  `next-step` / `code-or-passkey` with a literal `next`, and no code is fetched or typed for it.
  A page can forge that control or field too; it only keeps its own tab
  from the owner, as a page that never asked for a passkey does. The passkey hand-off is asked, as `browser_show` is, so the pop-up limits
  (SR-68) do not hold it back; it keeps the hand-off's other rules (writes on the site refused, SR-69's
  hand-back, SR-71's link). An owner's tab gets no counter. The Bitwarden source reads only whether a
  login's `fido2Credentials` list is empty, and keeps none of it. *L1: the detector's rules and
  lines; L2: `wall` / `passkey` before anything is fetched or filled; L3: the hand-off pops up with no
  grace, refuses writes and Done while the request waits, and ends at its answer with no input sent.*
- **SR-93** Saved passkeys (README § When a site wants your passkey), under `guardrails: parity` only;
  `light` and `full` keep SR-75's hand-off. On any passkey wall (a request already waiting, or one
  passkey control in the main document), phantab asks the built-in Bitwarden source, the only one
  that declares `passkey-release` (a command provider is never asked, VAULTS.md; only a `test-seams`
  build lets the fake provider release the fixture key, `testReleasesPasskeys`), for
  `want: ["passkey"]` and the top page's URL alone, and loads the answer into a CDP virtual
  authenticator on that tab for one sign-in. Windows Hello, a phone or a hardware key stay the
  owner's (SR-75). Every way the wall stays the owner's adds `passkey`, one word of a fixed list
  (`PASSKEY_WHY`, label.rs; the label drops any other), never the page's words or a vault field
  (SR-39): it names which check stopped the key. Some words state a fact about the login (no passkey, two,
  a passkey and no password, a key of another type or one that counts, which field of the key is not in
  the shape below), never a value from it.
  - *The key.* It comes as a password does (SR-38) and is taken only in one shape: a P-256 PKCS#8 key,
    base64 fields of either alphabet, a host name as its site, and a counter of 0 (a key that counts is the owner's to give: the vault keeps no count, so a site
    would see it go back). A user handle that does not read, or is over the 64 bytes Chrome takes, is left
    out: the key then loads as one saved without a handle does, answers only a request that names it, and is
    held to the same site. It lives in `Secret`s from the seal to the
    command (SR-38), zeroized on drop, and is in no result, log, error or file (SR-39, SR-41). It never
    enters the page: it reaches Chrome only as `WebAuthn.addCredential`'s parameters. The JSON text of
    that one command (and the relay's copy of it) is an ordinary string, not zeroized: freed, not wiped.
  - *Only the matching site.* The key's `rpId` must be the top page's host or a parent of it, checked
    before anything is armed; a key for another site is never loaded, and the wall goes to the owner.
    The page must be secure, and Chrome's frame tree on the same document as when the provider was asked, checked again
    in the queue just before the key loads. Chrome holds the request's origin to the same `rpId` rule.
    The passkey watch must answer in the main frame before the provider is asked (an owner's tab runs
    none), and every step before the key is armed that cannot go on hands the wall to the owner. One
    exception: a page that asked for a password alone, with a Bitwarden login that holds only a passkey
    (`passkey-only-login`), where phantab saw no passkey request and no single button for one, stays the
    agent's to go on from, on an owner's tab too (there phantab cannot look). With saved passkeys off
    (`passkeys-off`) the wall goes to the owner as before, and so does one a command provider answers.
  - *The extension bridge.* The key crosses the relay inside that one `send`, as any CDP params do; the
    extension and the service keep and log no params (SR-41). The five `WebAuthn` commands on the list
    (SR-20) add, use and remove a key: none reads one back (`getCredential`, `getCredentials` stay off),
    so a relay client cannot pull a key out of Chrome. One that adds its own authenticator to an agent's
    tab gains what `Runtime` already gives it there: it can answer that page's passkey requests.
  - *Direct choice.* `passkeyOnly: true` enters this same path after the form refusals (all but an
    unclear submit button, `no-clear-submit`, which it never presses)
    and before asking for any password, including on a mixed login form. A wall ends the
    call without an alternative method or automatic hand-off. Both clients use the separate
    `sign_in_passkey` service method so an older service cannot ignore the choice.
  - *Windows picker.* For a hidden workspace or an isolated headless tab on Windows,
    Phantab requires an empty `WebAuthn` environment with `enableUI: false` before navigation.
    A successful removal leaves the empty environment in place. If a removal fails or an
    authenticator id is lost, the last teardown resets the environment and requests quiet
    mode again. Detach ends the environment. Visible and owner-attached tabs keep native
    behavior. This covers Chrome's native picker while attached, not extensions' own UI,
    new windows outside the session or a disconnected debugger. Hardware credentials
    require an ordinary owner tab. L1 tests cover initial refusal and cleanup. L2 covers
    mixed forms, a missing button, and no password request or POST.
  - *One tab's WebAuthn replaced.* From arm to removal every passkey request in that tab that reaches
    Chrome's own WebAuthn goes to the virtual authenticator (`enableUI: false`: no dialog), not to
    Windows Hello or the owner's key, and it holds one key, for one site. A frame of another site in the
    tab gets nothing it could use. Direct mode (`PASSKEY_DIRECT`) sends the main frame's
    `navigator.credentials` calls to the browser's own methods past a password manager's override; a
    page that turns it on gains nothing, `CredentialsContainer.prototype.get.call` reaches the same.
    Only the main frame goes direct: an iframe's requests still reach the password manager where it
    overrides them. The key comes down (`removeVirtualAuthenticator`; direct mode off and
    `WebAuthn.disable` outside quiet mode once it is the tab's last key) as soon as the page's request settles, the
    page moves on or the observe window ends, whatever the outcome, in a task of its own so a call
    dropped mid-way still finishes it; a step that fails takes down what was set up and hands the wall
    over. A lost link takes the authenticator with it, and the next link to the tab turns direct mode off
    in the document still there. Outside quiet mode, a request after the last key is down reaches the owner's
    authenticators, which answer only with the owner's action.
  - *A request already waiting.* Chrome does not move a request already made to a new authenticator,
    so phantab makes it again. A request the main document made as it loaded (the watch counts those
    apart, per frame) is opened again, where a GET shows the same page: the current history entry was
    not a form's POST, or a redirect brought it (POST, then 302 or 303; a 307 or 308 reads the same and
    is opened again with a GET too, which may show the step before). Any other request the main
    document waits on (made after load, on a page a form's POST showed, or at a URL with a fragment) is
    asked again in place (`reask`): the watch relays each `get` request with its own `publicKey`, the
    call going on with a copy of the page's options whose signal also follows the watch's controller;
    once the key is armed, the engine has the watch abort that call (a password manager's pop-up or
    Chrome's dialog closes) and ask the browser's own `get` again with the page's own options and signal,
    and the page's promise takes that answer. Only where exactly one relayed request waits, never a
    `create`; a request a frame waits on, two at once, or one the watch passed through untouched stays
    the owner's, and no key is armed for it. The engine checks that the watch could ask again (`reask()`,
    a dry run that does nothing) before it asks the provider, so a request it can never ask again
    never takes the key out of the vault. It then asks again in steps, each its own call while the key
    is armed, all on the tab's queue: `abort` gives the first call up, `ready` says it settled, and
    `ask` calls the browser's own `get`, inside that call and nowhere else. No timer or callback of the
    watch calls it. The watch takes `ask` only within 4 s of `abort`, by `performance.now`, which a
    clock change does not move; past that, or with no `ask` by then, the page gets the first call's
    answer if it had one, else a `NotAllowedError` (never the watch's own abort). When `ask`'s answer is
    lost, the engine asks the page `asked` until it answers, which the page does only after running
    any `ask` sent before it, or until 1 s past those 4 s, counted from before `abort` came back: after
    that the page can no longer ask. So once the steps return, nothing the page runs reaches the
    browser's own `get` from the watch: a `browser_show` or `hand_to_owner` that detaches the engine
    later finds nothing waiting to ask. When `ask` asked, when the engine cannot tell (its answers lost
    until the page could no longer ask), or when the page's request was answered meanwhile with a
    credential (the first call's) or the page left its document meanwhile, the key stays armed for the
    rest of the sign-in, and what the page shows next is the answer: the page may be signing in. A page
    the owner took or that ended meanwhile says so instead. Otherwise the key is taken down at once,
    before the queue moves on. Chrome keeps one `WebAuthn`
    environment per tab, so a teardown can turn direct mode or the environment off only when it is
    the tab's last key; a key still up from a sign-in a cancelled call left behind never takes a later
    one's down. One dropped where no teardown can run (no runtime left, as at shutdown) gives its place
    in the tab's count back as it drops, unless shutdown cut off another key's teardown while it held
    the count. While a request is relayed, a password manager's override sees a copy of the page's
    options (its own, inherited and non-enumerable members kept) with a combined signal, not the
    page's own object. The page can call `reask` itself: it only asks the browser's own
    `get` again, which `CredentialsContainer.prototype.get.call` already does. To open it
    again the key is armed with a script on the tab's new documents that turns direct mode on in the
    top frame only (`passkey_direct_on_load`), which does nothing after 2 minutes, and the top page's
    own URL is loaded again with a GET, outside the tab's queue: a form's post is never sent again. The
    reload must land on that URL, its query included; one that fails or redirects elsewhere takes the
    key down and hands the wall over. The script is removed (`Page.removeScriptToEvaluateOnNewDocument`, moved to the base
    list for this) with the key, first, on every exit.
  - *Re-authentication.* A single passkey control on a page already signed in (a step-up before a
    sensitive action) is a passkey wall like any other, and is answered as a password field asked again
    there is refilled: `parity` means the owner's vault answers where the owner's browser would.
  - *User verification.* The authenticator asserts the user was verified with no live check: the
    owner's vault unlock is the verification, possibly long before this sign-in. A site that requires
    verification gets that yes. This is why `light` and `full` leave passkeys to the owner.
  - The counts that say whether the request was answered are the page's main world's, so it can forge
    them; that changes only what its own sign-in reports, and whether a key stays armed for the rest
    of it, which the page can already have by letting the re-ask ask.
  *L1: the protocol's shape, Bitwarden's read of `fido2Credentials`, the `rpId` rule, the allow-list's
  `WebAuthn` commands; L2: on a real tab, a request waiting on an override that never answers is asked
  again past it once a key is armed, an armed key answers past such an override, on the
  next document too, and once removed the environment and direct mode are off, the next document too,
  as they are after a link lost with the key armed;
  L3: a fixture site that checks the assertion against the fixture key signs in, a site it turns down
  and a counting key hand the wall over, a key for another site never loads, passkeys off asks
  nothing, and no form of the key is in a result or a runtime file; a request made as the page loaded signs in after one GET reload, also after a POST's
  303; one made after load (a pressed button), one on a page a POST showed and one made as a page whose
  address has a fragment loaded sign in when asked again, and so does one a stand-in answers itself
  as the re-ask closes it, the page not loaded again and the form not sent again; one a frame made as it loaded and a reload that
  lands elsewhere hand the wall over.*

### Sign-in and credentials
- **SR-38** Credential values live only in `Zeroizing`/`secrecy` types whose `Debug` prints
  `[redacted]` and which implement neither `Display` nor `Serialize`. They are zeroized on drop.
  *L1: `format!("{:?}")` of each type prints no value.*
- **SR-39** No credential byte, raw or URI-, base64- or base64url-encoded, appears in any MCP result,
  CLI output, service or host stdout or stderr, log, tracing event at any level, error, panic message,
  or file under the runtime dir (the guard file included), after any sign-in status. With `devTools`
  on, this holds for a script's answers by SR-90's rule that a script and a filled password never
  share a page. *L3 and L4:
  sentinel password through every status at `RUST_LOG=trace`, all outputs and files scanned; after
  each status no input in any frame holds it.*
- **SR-40** Sign-in answers carry only the whitelisted statuses and reasons. Any Rust error becomes
  `failed`/`error`. No provider text reaches the agent, with one exception: the usernames and item names
  SR-67 lets the built-in Bitwarden source list. *L3: fake provider prints a sentinel status and a
  stack.*
- **SR-41** CDP transport, bridge, host and service log CDP method, id, session, size and timing only.
  No code path passes a CDP params or result body, a header value, or a frame body to a `tracing`
  macro, at any level, in any build. *L1: a lint or grep test over the transport and bridge
  modules; L3: sentinel scan at `RUST_LOG=trace`.*
- **SR-42** The tracing filter caps `hyper`, `h2`, `tungstenite`, `tokio_tungstenite`, `rmcp` and any
  HTTP client crate at `info`, whatever `RUST_LOG` says. `sign_in` answers `failed`/`debug-logging`
  without starting the provider when the effective level of any phantab target is above `info`.
  *L3: service with `RUST_LOG=trace` refuses sign-in; with `RUST_LOG=hyper=trace` no header value is
  printed.*
- **SR-43** The seal is X25519 with a fresh key pair per call, HKDF-SHA256 with an empty salt and info
  `phantab-sign-in-seal-1`, a 32-byte key, AES-256-GCM with a 12-byte IV. The digest must match the request
  as sent, else `refused`. A held `accountKey` that differs gives `refused`. The secret key and AES key
  are zeroized after one unseal. *L1: known-answer vector; L6.*
- **SR-44** The provider runs with no shell, its argv from config plus the public key last (the
  program an absolute path, never looked up on `PATH` or in the current folder: a bare name is
  `provider-failed`, and `install --sign-in-provider` refuses one), an
  environment cleared to a fixed allow-list plus `PHANTAB_RUNTIME`, stderr to null, the request on stdin, stdout capped at 256 KiB, the first line
  only, and `busy` at 45 s. The service is its direct parent. On timeout or exit, the whole process
  tree is killed (Windows job object with kill-on-close; macOS process group). *L3: fake provider
  reports its env; a grandchild is gone after timeout.*
- **SR-45** Sign-in keeps these page guards: HTTPS at every level, GET-with-password blocked,
  pay, sign-up and new-password refused (a button's words are read in English and ten more languages,
  the words that pay among them; each read from the forms sign-in types into or presses and
  the frame they are in, a card frame inside such a form included (a card field anywhere in that
  frame's document; while the frame's place cannot be read the answer is `not-ready`), never from a
  form or frame it does not touch; a sign-in button whose only pay word is "check out" is pressed at
  `parity` alone and refused under `guardrails` `light` and `full` before the provider is asked, and
  one that names a payment is refused in every mode: *L3:
  `sign_in_presses_a_sign_in_button_that_also_checks_out_only_at_parity_and_never_one_that_pays`*),
  `moved` re-check, owner-has-page re-check, the echo sweep,
  and stopped hosts checked before the provider is asked (the stops only under `guardrails: full`, as
  SR-46 says). phantab adds: the report's frame URL and ancestor origins must match Chrome's frame
  tree; the sweep looks for the code too; and a page left unconfirmed stays refused until every frame
  that answers the re-blank holds neither the password nor the code, in an input of any type, and the
  main frame, the sign-in frame and any frame whose value the sweep could not blank have answered (a
  frame other than the main one may instead have gone). Another frame that does not answer is passed
  over. A sign-in that gives up after the fill, a detach during it included, holds the page by the same
  rule (*L3: `a_page_detached_with_the_password_in_it_is_held_until_it_is_blank`,
  `a_page_that_is_gone_from_phantab_after_the_fill_is_held`,
  `a_second_fill_that_finds_the_form_moved_clears_what_the_first_typed`*). When the sweep finds the
  value echoed, the sign-in goes on to its outcome with `echoed: true` and a fixed note, and from then
  on, in every `guardrails` mode and for the service's life, phantab redacts every form of the value
  (`[redacted]`) from every answer and error the agent gets (snapshots, text, URLs, tab titles, act,
  wait and status results), holding only keyed digests of them, never a value (SR-38). A screenshot
  of that tab is refused until the tab closes, a fresh attach to it included. With no key to redact
  by, the page is held as unconfirmed instead. A snapshot's text is redacted before it is cut to a
  part (SR-34), wherever a read-on starts. Not covered: the owner's live view, a value cut by another
  length limit (a control's name at 160 characters, the `tabs` limits) or split across DOM nodes,
  screenshots of another tab the site opens, and a service restart.
  *L1: `engine::read` (a part that starts or ends at each unit of a value); L3: scripted sign-in
  pages, and `signin_echo` (each echo fixture through `phantab serve`, and read-ons that cut the value
  on a long page); L4.*
- **SR-46** Under `guardrails: full` (`docs/GUARDRAILS.md`): at most 2 password sends per account an
  hour and 6 a day. In `parity`, the default, and in `light` the owner has the limits and the stops
  off: phantab neither reads nor writes the guard file, and nothing in phantab slows repeated
  sign-ins (security audit, 2026-11). The guard file is written
  atomically, owner-only and fsynced before the click. A damaged or wrong-version guard gives
  `stopped`. `sign-in-clear` works without the service, and only with a terminal on stdin and the
  host (or `all`) typed back at the console with echo off, as `bitwarden connect` reads the master
  password. That stops a plain non-interactive shell, an agent's included, and a clear run by
  mistake. It does not stop a determined process running as the owner: one can drive a
  pseudo-terminal (`script` on macOS) or send keys to a console on Windows and type the host back, or
  delete or rewrite the guard file, which resets every stop and limit (R20). *L3.*
- **SR-47** Values reach the page only as `Runtime.callFunctionOn` arguments, never inside function
  source. The extension neither logs nor stores them. phantab's own copies are zeroized: the opened
  seal, the values (`Secret`), and the native host's relay buffers after each chunk. The JSON the
  service serializes for that call (serde_json, the bridge frame's `Bytes`, the CDP socket's buffers)
  is not; that gap is residual R5. *L1: bridge buffer type; L4: extension source check.*

### Built-in Bitwarden source
- **SR-62** Only the CLI's session key is stored, never the master password. Windows: DPAPI, user
  scope, `CRYPTPROTECT_UI_FORBIDDEN`, a fixed entropy, in an owner-only folder, written beside and
  renamed in; a blob that does not open is an error. macOS: the login Keychain, opened by its path (the
  home folder from `getpwuid_r` for the real user ID, never `$HOME`) and used alone for the store, the
  read and the delete (never the default keychain or the search list, which a same-user program can
  point at a keychain of its own), always as a new item (every item
  under the name is deleted first, so an item another program planted with its own access list is
  never updated in place), read into a buffer that is zeroed before it is freed; test builds use their
  own service name, and on macOS a scratch keychain of their own, never the login keychain: a guard
  refuses any path that is or may be one of the owner's keychains (R21). The key is stored with its pin (SR-64). The key is checked as
  base64 of at most 512 characters before it is stored or used, is zeroized on drop, prints
  `[redacted]`, and only reaches a `bw` child in `BW_SESSION` (the environment copies are R17).
  `disconnect` removes it and runs `bw lock`; when the config no longer names the source it still
  removes it and skips only the lock. *L1: DPAPI round trip and wrong entropy, key parsing and `Debug`,
  the stored record; macOS: a store over a planted item leaves one new item, the home folder is the user
  database's. L3: `connect`, `status`
  and `disconnect` over the test store.*
- **SR-63** `connect` reads the master password only from an interactive console, with echo off, into
  a zeroized buffer, and passes it only in the environment of one `bw unlock --passwordenv` child:
  never argv, a file, stdout or a log. A wrong password stores nothing, and its error does not repeat
  it. The console's line editing and signal keys are off for the read (unix `ICANON`, `ISIG`,
  `IEXTEN`; Windows line, processed and virtual-terminal input), so Ctrl+C arrives as a key: the
  terminal's settings are restored by a guard on every return, the line ends, and `connect` exits 130
  instead of leaving echo off. A signal from outside the terminal (unix `kill`, a closed window,
  Windows Ctrl+Break) still ends the process without the guard. *L1: the prompt's keys as a pure
  function of the units typed; the Windows mode bits. L3: the fake `bw` reports where the password
  arrived; no other child had the variable; no value in its log or the error.*
- **SR-64** `bw` is the configured absolute path (or `[absolute program, args...]`), never looked up on
  `PATH`, and starts with no shell. `.cmd` and `.bat` are refused, also behind trailing dots or spaces
  (which Windows drops) and a `:` stream name; on Windows the program must name a `.exe`. The session key
  is pinned to the `bw` that `connect` made it with: the configured command and the SHA-256 of the
  program and of its script, stored with the key. Only two shapes are pinned: a native program (Windows
  `MZ`, macOS Mach-O) alone whose file is named `bw` (Windows: `bw.exe`), in any case, or `node` and one
  absolute `.js` script with nothing else; anything else is refused at `connect`, naming them (another
  program alone, which would run `bw`'s arguments as code, `node` with no script, a `#!` or other text
  program, a folder, a relative path, any Node option such as `--eval=`, a second argument). Launchers
  are refused the same on every system (npm's `bw`, `bw.cmd`, `bw.ps1` and macOS `bw` link to `bw.js`, as
  npm and Homebrew make it; Scoop's and Chocolatey's shims; Volta's `node`), naming the exact `bw` to set
  (docs/BITWARDEN.md § Installs). Before any `bw` runs, `connect` shows the resolved paths and SHA-256 it
  will pin, with everything but printable ASCII escaped (as in every refusal), and goes on only when
  `yes` is typed at the terminal; with stdin not a terminal it refuses. That stops a pipe or an agent's
  plain shell, not a same-user process driving a pseudo-terminal or sending keys (R16), which still lacks
  the master password. A run that carries the key starts only while both still match; the pinned files
  stay open until it exits, and it is started by the paths resolved from them (Windows: read back from
  the open handle, past every link and junction; macOS: the configured path canonicalized and checked to
  name the open file by device and inode). On Windows the handles share reading only: the hashed file
  cannot be opened for writing, renamed or deleted meanwhile, nor a folder on its resolved path renamed.
  The hold covers that file, not a link or junction on the configured path (repointable, but not gone
  through) nor a writable mapping made before it was opened. Otherwise nothing starts, sign-in answers
  `locked`, and `status` tells the owner to run `connect` again. `connect` checks the pin again before
  `bw` is given the master password or `login`'s prompts, and starts that `bw` from the files this check
  opened and hashed, not the path resolved before the prompt. A cached hash is trusted only while the
  file's stamp holds (unix inode and change time; Windows volume, file ID and USN). Not pinned: modules
  loaded from elsewhere (`node_modules`), system libraries, and on unix a swap or an in-place rewrite
  between the check and the moment the system opens the file (or Node reads `bw.js`); what this buys
  against same-user code is R16 (docs/BITWARDEN.md § Running bw). *L1: config parsing, the refused shapes
  (`--eval=`, a text program with no `#!`, extra options, `node`, `sh` and `powershell` alone), launchers
  refused with the `bw` to set, escaped paths, pin hashing and a same-length rewrite with its times put
  back, held files and the path read back past a junction on Windows, a repointed link not gone through,
  a key whose pin does not hold starts nothing; L3: another path, a changed program and an unpinned key
  start no `bw`, a `bw` changed during `connect`'s prompt is not given the password, `connect` runs no
  `bw` unless confirmed and refuses without a terminal, and a link repointed (and on macOS the old file
  rewritten) during the prompt sends the password only to the files checked after it.*
- **SR-65** Each `bw` run gets an environment cleared to a short allow-list plus
  `BITWARDENCLI_APPDATA_DIR`, `BW_NOINTERACTION` and, only where needed, `BW_SESSION`. The allow-list
  includes the standard proxy variables (`bw` routes its requests through `http_proxy` or
  `https_proxy`, as it does when the owner runs it; the service has them only if the client that
  started it did, SR-14, and a `proxy` in the Bitwarden config replaces them all) and never
  `NODE_OPTIONS`, `NODE_EXTRA_CA_CERTS` or `NODE_TLS_REJECT_UNAUTHORIZED`, which would load code into
  `bw` or weaken its certificate checks. phantab itself sets `NODE_USE_SYSTEM_CA=1`, so `bw` trusts the
  operating system's certificate store as the owner's Chrome does (a network with TLS inspection or a
  private authority); no value of it passes from the environment; `--nointeraction` (except `connect`'s `login`); stdin null
  (a sign-up's `create` and `edit` read the encoded login from a pipe, written whole and closed,
  SR-83) and stderr null; no window; a job object or process group killed with the call; stdout capped at 4 MiB
  in a zeroized buffer; the call's deadline, then `busy`. The list output is parsed at once and its
  bytes wiped, the parsed list is wiped when the call ends, and only the chosen item's wanted fields
  become `Secret`s. No `bw` text reaches a label or an error. *L1: the allow-list holds the proxies
  and no `NODE_*` name, and the one `NODE_*` variable a child has is phantab's; secrets are kept out of
  the copied environment. L3: the fake's logged
  environment names; huge, malformed, failed and slow output.*
- **SR-66** Ask-first: a page host on an ask-first site, or a chosen login with a URI naming one, gives
  `ask-first`; the page check runs before any `bw`. An approval opens only under the rules in
  `docs/BITWARDEN.md` § Ask first (non-empty words, at most an hour). A policy file that does not read
  gives `refused`. *L1: the clock and approvals; L3: inline sites, the file, an over-long approval, a
  broken file.*
- **SR-67** A login fits only an `https` page, by each saved URI's own setting as Bitwarden's
  clients do (`docs/BITWARDEN.md` § Matching): base domain, the default, is the same registrable domain
  under the Public Suffix List with its private section (so `a.github.io` never fits `b.github.io`);
  host is the same host and port; starts with and exact add the URL rule on the same host and port. An
  `http` entry never fits; an IP address, `localhost` or a public suffix compares host and port only;
  regular-expression and never entries never fit; `google.com` never fits `script.google.com`. Every
  URL of the request must fit one of the login's entries. More than one fit is `ambiguous` with the
  count; an agent's `account` must be a login's exact item name or its whole username (ASCII case
  ignored). Where the page's logins leave none or several to pick from, the answer lists the ones that
  fit every URL of the request: the username, whether a passkey is saved, and the item name only where
  the username does not pick the login out. So an agent can learn which accounts are saved for a site it
  opens (approved by the owner on 2026-12-25: without it, agents tried spellings, or handed over
  sign-ins they could do). Never a password, code, key, note or id, and never that a login for another
  site exists. A held account key must be the chosen login's, else `refused`. A master-password-reprompt item is `refused`. *L1: matching rules,
  the suffix list's private section, IP and `localhost` hosts, `http` pages; L3: base domain against
  host, `http`, pattern and never entries, ambiguity, the account pick by name and by username, what
  the list of logins holds and leaves out, held keys, a form that posts elsewhere.*
- **SR-97** `passwordlessSite` (`signin/passwordless.rs`, T105) is the one way a sign-in types a value
  the vault did not give: the e-mail address in `account`, on a site that signs in with an e-mailed
  code and keeps no password, which the owner authorized and the agent names. The site must be a host
  name with a registrable domain of its own (never a URL or a public suffix such as `co.uk`), or
  `localhost` or an IPv4 address (any port, and names under `localhost`, on that machine); `account`
  must be one address. It applies only after the vault answered `none` for want of a login (plain, or
  `no-login`), only to a form that asks for the username alone (no password or code field), and only
  when the top page, every frame above the form, the form's document and the place it sends to are
  that host or a name under it. Every other rule of the call holds before and after it (HTTPS, SR-34's
  traced action, sign-up, pay and card refusals, the guard file under its own account key,
  `phantab.passwordless:`, the site, `:` and the first 32 hex digits of
  `sha256('phantab-sign-in-passwordless:' + site + '\n' + address)` with the address in lower case,
  the held account of SR-67, SR-90's script check). That key is issued by no vault, and its prefix,
  which no vault's `name:` can be (names have no `.`), says so: while it holds the page it is sent to
  no vault, in the form fill or the passkey path, whatever a later call's arguments; a vault is asked
  with no held key and a login it gives is refused (`refused`, or the passkey wall's `other-account`);
  and a vault key that reads as one is `provider-failed` (on the passkey path, the wall's
  `vault-failed`). The first code-only step while it holds the page, on a form its site covers as
  above, answers `wall` / `emailed-code` without asking a vault and marks the key answered, so a later
  code step, one on another site, and one the address was not typed before, answers as the vault does.
  phantab reads no mail and fills no code it was not given; the agent enters the code only where it
  may read the owner's mail. *L1: the argument's checks, the host cover, the outcomes that fall
  through and the key's marks in `signin/passwordless.rs`; L4: the real-Chrome lane types the address
  on the fixture's e-mail step, answers `emailed-code` once on its code step to a call naming the page
  alone with no vault asked, then asks the vault with no held key; answers another site's code step in
  the same tab as the vault does; refuses a vault key that reads as the address's on the fill path
  (the passkey path's `vault-failed` has no case of its own); and types nothing on another site, a
  password form, a code step it did not reach or without the opt-in.*

### Sign-up
`browser_sign_up` (T90). The sign-in's requirements (SR-38 to SR-47) hold for it where
they apply; these are its own.
- **SR-78** The password is phantab's: 20 characters from `A-Z a-z 0-9 !@$%*-_`, one of each class,
  each an unbiased draw from the OS's random source; cut to the form's `maxlength` and never below 12,
  and narrowed by `minlength` and `passwordrules`; a form it cannot serve is refused before the vault
  is asked. It is saved in the owner's vault and read back before any character reaches the page: only
  a read-back that holds the same password and username, compared in constant time, is filled; a
  failed write or a read-back that differs fills nothing. `regenerate` replaces the saved login's
  password in place (its id unchanged), keeping the rest of the login. Ask-first applies to the
  create. The built-in Bitwarden source and a pinned v2 command provider that declared `create`
  (SR-85, SR-87) create; any other provider answers `no-provider-create` and starts nothing. *L1: the generator's alphabet, classes, lengths and rules; L3: the fake `bw`'s
  create, edit, read-back, failures and ask-first.*
- **SR-79** It fills only the page's origin: every URL above the form and every place it sends to is
  `https`, every ancestor frame is the form's origin, and every action goes to the page's host or a
  host of the same registrable domain (the Public Suffix List with its private section, as a saved
  login is matched, SR-67: `www` may send to `accounts`), never another site, another name on a shared
  suffix (`b.github.io` from `a.github.io`), a name under a shared suffix from the suffix's own host
  (`a.github.io` from `github.io`) or, from an IP address or `localhost`, any other host. A saved password is
  reused only from the login saved for this exact origin and this exact username; a login for the
  parent domain or another username is not reused, more than one is `ambiguous`, and a
  master-password-reprompt login is `refused`. *L1: the URL and site checks; L3: reuse, ambiguity and
  reprompt over the fake; L4: the fixture pages' frames and actions.*
- **SR-80** While the password is on the page, the record holds only its digests and the frames it
  was filled into. A sweep runs after the fill and before and after every snapshot, screenshot, wait
  and act on the page: a copy of the password, raw or in any leak form, in any field but a password
  field is blanked and read again. The frames that matter are the main frame, the frames it was filled
  into and every frame a sweep saw a copy in; one of them that does not answer holds the page until it
  answers clean or goes. The mark clears only when every frame that matters reads without it. *L4: a
  page that copies the password into a text field; the scripted page (`tests/signin_fake_page.rs`): a
  frame that held a copy and then stops answering, a page that puts its copy back after each blank.*
- **SR-81** A copy in a frame's address or text, where no blank reaches it, closes a tab phantab
  opened and forgets the page (`leak-stopped`); a sign-in's echo goes on instead (SR-45), but a new
  password the site has not yet taken is not left showing. A show-password toggle that makes a filled field `text` blanks it in the same
  task, before the page paints it, and the next sweep blanks what is left. Leaving the page blanks the
  fields; a form that sends by GET is refused, and a GET submit of the form is stopped. *L1: every
  leak form, found in a field, an address and a text, with digests only on the record; L4: a copy in
  the page's text, a reveal toggle, a GET form.*
- **SR-82** While the mark holds, a screenshot of the page is refused (`secret-on-page`), after the
  sweep. A snapshot still works: while the new password is on the page it reads no field's value (R8). *L4: a screenshot before and after
  the site's button.*
- **SR-83** No result, error, log, record or file holds the password: the answer is a status and a
  reason from a whitelist (and an `ambiguous` count); the generated password lives in a zeroized
  `Secret` for the call; it reaches `bw` only on a child's stdin, never its command line or
  environment, in a buffer allocated once at its final size and zeroized, and `bw`'s output of the
  item is wiped once read. *L1: the label; L3: the fake's log and argv hold no password; L4: the
  sentinel check on every result.*

### Several sign-in providers
- **SR-84** The provider list fails closed. A list that does not check (a duplicate or bad name, an
  unknown key or source, two Bitwarden sources, caps without a pin, a site that is not an `https`
  origin, a `signInSaveTo` that cannot create) makes every call `provider-failed`, and install refuses
  to write one. A sign-in asks the allowed providers in config order. Only `none`, `locked`, `busy`
  and `provider-failed` fall through; `refused`, `ask-first`, `wall` and `ambiguous` stop the chain,
  so no second vault overrules an owner's no. Matches are never merged across vaults. A sign-up saves
  to exactly one provider that declared `create`, and one that fails is the answer. The agent's
  `vault` names a provider, never a secret, and an unknown one is `provider-failed`. *L1: every status
  pair, the budget, the save target; L3: the chain over two fixture vaults (`tests/signin_chain.rs`).*
- **SR-85** A command provider that declares caps must be pinned. Its program, and any argument that
  is a file it runs, is held open and hashed before every run, then started from the held file. A
  file that is missing or changed answers `provider-failed` and starts nothing. A sign-up's password
  goes only to a pinned provider, on stdin. `phantab vaults status` shows each pin's state, never a
  path. *L1: the pin's parse; L3: a changed and a missing program over the fixture.*
- **SR-86** Account keys are namespaced per provider. A key from any provider but the bare one (the
  `default` entry, else the Bitwarden source) is returned as `<name>:<key>`, and a held key goes back
  only to the provider that issued it. A bare provider's key that reads as another provider's
  namespaced key is `provider-failed`. *L1: key routing; L3: a held key never reaches another vault.*
- **SR-87** Protocol v2 is negotiated by the config, never by the provider. A provider with no caps is
  sent v1 sign-ins only, byte for byte as before. One with caps is sent `"v":2` and only the
  operations its caps allow. A v2 answer with a key the protocol does not name is `provider-failed`,
  whether the key is outside the seal, inside it, among the values or on a plain answer. Sealed
  answers are bound to the SHA-256 of the exact request bytes. *L1: the strict reader; L3: the
  conformance kit (`tests/provider_conformance.rs`), with its canary leak test.*

### Installer
- **SR-48** The binary that the service, MCP server and native host run from sits in a folder that
  only the owner (and SYSTEM/administrators) can write, checked like SR-10 at install and at service
  start. The native host manifest `path` is that binary, absolute. *L1.*
- **SR-49** Quiet debugging adds or removes only `--silent-debugger-extension-api` and
  `--disable-renderer-backgrounding` (hidden pages keep normal priority; it grants nothing and opens
  nothing), and only where
  the configured Chrome starts: HKCU Run values whose command starts with the quoted configured Chrome
  path, and on Windows this user's own `.lnk` shortcuts that target that path or the `chrome_proxy.exe`
  beside it (on, only those on the configured user-data dir), and this user's own open command
  (HKCU `Software\Classes`) for Chrome's `ChromeHTML` and `ChromePDF` types when it, or the machine's it
  is copied from, starts with that path. The machine's (HKLM) is read, never written. A copy is
  marked as phantab's, is made anew from the machine's at each pass, and is deleted when that one is gone
  or names another Chrome, or the flags are off. Passes run at install, uninstall, `restart-quiet` and
  each bridge connect, so when another account removes Chrome the copy names a missing program until
  Chrome is back and connects, or quiet debugging is turned off. Any other command only gains or loses
  the flags. On macOS only the `dev.phantab.chrome` LaunchAgent, never a plist without that label. phantab never changes another account's Chrome: all users' shortcuts (the `ProgramData`
  Start menu, the Public Desktop) are only reported, as are `OneDrive` Desktop shortcuts, whose change
  would sync to the owner's other PCs. Uninstall takes the flags off before any other write, forgets
  the answer only once that succeeded, and then takes them off once more, for a connect in between; a
  shortcut or link type that cannot be written is named and does not stop it.
  It is on only by the owner's answer at an install terminal (the question states the trade-off: every
  debugger extension then attaches silently, and the owner's background tabs keep normal priority) or explicit `install --quiet-debugging on`; an install
  with neither changes nothing. `off`, and uninstall, take it away again. Restarting Chrome to pick the
  flags up is the owner's: `phantab chrome restart-quiet` runs only at a terminal on a typed y (no
  `--yes`, no MCP tool, no automatic restart), refuses while agent pages are open, and quits only the
  browser process on the configured user-data dir, by pid (the Restart Manager's shutdown on Windows,
  `SIGTERM` on macOS, after reading the pid's arguments again), never by image name and never forced.
  The restart keeps the switches the browser ran with. A browser that closes only after the command's
  answer is started again if it does so within 2 minutes, without the flags if they were turned off
  meanwhile; nothing is asked to close a second time, and that wait changes no sign-in entry or shortcut. *L1: the late start,
  and none for a browser that stays open or that the owner opened again; round-trips on a scratch Run
  key, a scratch shortcut folder (install's `--shortcut-dir` too), scratch link types and a scratch LaunchAgents dir, other values,
  shortcuts and plists untouched; shared and synced shortcuts reported and never written; the CLI
  refusals; L5: the quit of the lane's own Chrome only.*
- **SR-50** Client configs are written atomically with the expected-bytes check, keep their original
  mode and owner (macOS) or explicit DACL (Windows), refuse when unrelated config would change, and
  uninstall keeps later edits. *L1: a `0600` config stays `0600`; concurrent edit refused.*
- **SR-51** The extension folder is replaced whole: written to a new folder, then swapped in, so no
  stale file stays. The copy takes plain files and folders only: a symlink or junction in the source
  is refused, never followed, so nothing from outside it is copied in. The first refusal is
  `extension_files::read` in `prepare` (SR-74); the copy only sees the staged files it read, and
  refuses a link as a second check. *L1: a stale file in the old
  folder is gone after install; a link in the source is refused and the installed folder kept.*
- **SR-52** Install refuses `%`, `"`, CR and LF in paths, validates profile and Chrome paths, requires
  the provider command to be a JSON array of strings, and writes no NaN. *L1.*
- **SR-53** `doctor` checks the native host registration, its manifest (`allowed_origins` exactly the
  phantab ID, `path` the installed binary), the installed binary's SHA-256 against the install
  record, the installed extension's files against their record (SR-74) and that `config.json`'s
  `installedSource` names the installed binary, and reports any drift. Install reads the running
  binary once and both hashes and copies those bytes, so the recorded SHA-256 is the installed file's
  even if the source changes meanwhile. *L1, L3; L1: the copy is the bytes read, not the source as it
  is at copy time.*
- **SR-74** Install records the SHA-256 of every file of the extension it installs in
  `<runtime>/extension-files.json`, read from the source before its first write. It writes exactly
  the bytes it hashed, through a stage folder swapped in whole, so the installed folder holds nothing
  the record does not name (each file's bytes are written by install itself, never with `fs::copy` or
  `CopyFileEx`, which carry a file's named NTFS streams along); then it checks the folder against the record, and only then sets
  `extensionFilesRecorded: true` in `config.json`, so a failed install never leaves the marker
  without a record. The record is its own file, not the install record, so the service never reads
  the client config contents that record holds. Every file is recorded, because Chrome serves any
  file in an unpacked extension's folder as a page with the extension's permissions: a typed or
  command-line `chrome-extension://<id>/x.html` is not limited by `web_accessible_resources`. Not
  recorded, because the OS rewrites them on its own: regular files named exactly `.DS_Store` or
  `Icon\r` (Finder) or `desktop.ini` or `Thumbs.db` (Explorer, any case), which are neither copied
  nor compared. That is safe only because what Chrome runs is recorded: `manifest.json` and the code
  it names are, so a skipped file loads as code only if a recorded file changes to name it; none of
  their names has an extension Chrome serves as a page (a named stream on one, `desktop.ini:x.html`,
  which a URL can name, is refused like any other, below): Chrome picks a `chrome-extension://` file's type with
  `net::GetWellKnownMimeTypeFromFile` (`AddMimeTypeHeaders` in `extension_protocols.cc`, built-in
  tables only, never the OS registry), falls back to `application/octet-stream`, and never sniffs
  that scheme (`net::ShouldSniffMimeType` sniffs only http(s), file and filesystem). Chrome's `_metadata` is not skipped: Chrome writes it into
  an unpacked folder only for a manifest's declarativeNetRequest rulesets, and this manifest has none.
  Install refuses, before writing anything, a link (a Windows junction too) or other non-regular file,
  a file over 8 MiB or 64 MiB in all, a tree over 32 folders deep or 4096 entries, a name a record
  cannot hold on both Windows and macOS (`\`, `:`, a character Windows refuses, a trailing dot or
  space, a device name such as `CON`, `CONIN$`, `COM1`, `COM¹` or `CON .js`), and two names that are
  one file where case and Unicode normalization are ignored (`a.js` and `A.js`, NFC and NFD, `Σ`, `σ`
  and `ς`, `ſ` and `s`, `ẞ`, `ß` and `ss`: each character is folded on its own, upper case then lower,
  in NFC, and again until the path stops changing, since `ẞ` lowers to `ß`, which only a second fold
  takes to `ss` as APFS folds both; that is stricter than NTFS for a few pairs and so can only refuse
  a source), so every record it writes reads back. The source's own named NTFS streams (a download's `Zone.Identifier`)
  are not read: install never copies them. Each file, and the record, is opened without following a link and checked as
  opened (`O_NOFOLLOW | O_NONBLOCK` then `fstat` on Unix, so a FIFO swapped in is never waited on;
  `FILE_FLAG_OPEN_REPARSE_POINT` then the handle's metadata on Windows; on macOS `O_NOFOLLOW_ANY`
  in place of `O_NOFOLLOW`, which macOS 15 refuses alongside it, so a link at the end or a folder on
  the path swapped for a link into a stalling mount is refused too).
  The extension folder itself must not be a link (a symlink, a junction): install refuses one and the
  check names it `.`, on every OS. On Windows the folder's path is taken from its own handle
  (`GetFinalPathNameByHandleW`, the `\\?\` form, so no path below it is cut at `MAX_PATH`; on a volume
  the Mount Manager gives no drive name, such as a RAM disk, the NT form under `\\?\GLOBALROOT`, which
  every handle there gives too, so a source on such a volume installs; a runtime there is still
  refused, by the check for its file system (below), and at bridge connect, which finds the installed
  folder with `std::fs::canonicalize`, and that fails on such a volume). Before each
  read and stream list, no folder or file below it on the way may be a link or junction
  (`symlink_metadata`; another reparse point names no other place and passes this look, and in the
  installed folder is refused for its provider, below), and after the open the path its handle is at must be the one the walk named, so a
  folder on the path swapped for a link or junction is refused there too, as `O_NOFOLLOW_ANY` refuses
  one on macOS (one swapped in between the look and the open is followed by that open first, R1).
  A recorded file with a second name (a hard link, which can be outside the folder) is refused on
  every OS as one that "has other hard links", not as changed, by the count its open handle gives
  (`st_nlink`, `nNumberOfLinks`): install writes each file new, so it has one; a source's hard links
  are not looked at, as install copies only their bytes. Nor may any file or folder in the installed
  folder, the folder itself included, be one whose bytes or entries a provider serves: on Windows a
  reparse point that is not a link, whatever its tag ("is a cloud placeholder" for a Cloud Files tag,
  "is a reparse point" for any other: ProjFS, WCI, dedup and the rest), and on macOS one with
  `SF_DATALESS` in its `st_flags` (a File Provider's placeholder, "is a cloud placeholder"). A
  same-user Cloud Files provider needs no admin (`CfRegisterSyncRoot`), and it or a ProjFS one could
  serve the check the recorded bytes and Chrome others, or hold a check for as long as it likes. So
  each is named from the walk's listing (its attributes on Windows, then the tag from a handle opened
  as the entry itself; `lstat` on macOS) before anything reads or walks it, so its provider is never
  asked, and confirmed on every handle the check opens
  (`GetFileInformationByHandleEx(FileAttributeTagInfo)` in phantab-window, SR-58); the check reads
  the handle it opened as the file itself, never one opened again through the filter, so a tag made
  after that look still asks no filter for the bytes. For the whole check its thread's placeholder
  handling is pinned and then put back (phantab-window, SR-58): on Windows
  `RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS)`, looked up in ntdll when first
  needed (Windows 10 1709 has it; on an older Windows this import no longer stops phantab starting,
  and the check refuses the folder saying why), so Windows, which may disguise a placeholder as a
  plain file for some programs, never does for the check. That only exposes placeholders: one is still
  fetched when opened normally, which is why the check opens each file and folder as itself and
  refuses a placeholder before it reads a byte. On macOS
  `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD,
  IOPOL_MATERIALIZE_DATALESS_FILES_OFF)`, so no open or read the check makes asks a File Provider to
  fetch a file or folder. A check that cannot pin it refuses the folder as one it cannot check,
  naming why. Nor, on macOS and Linux, may
  anything there, the folder itself included, be on another file system than the runtime folder
  ("is another file system mounted here"): a same-user macFUSE mount (any user can make one on a
  folder the owner owns once macFUSE is installed, which takes an admin once) over the folder or a
  folder in it sees which process reads it, so it could serve the check the recorded bytes and Chrome
  others. The folder's device (`st_dev`, which the kernel gives from the
  mount, so the mounted file system cannot fake it) must be the runtime folder's, and so must that of
  every entry the walk lists (`lstat`) and every handle the check reads (`fstat`), the record's
  included. A mount over the folder itself is the swap no walk inside it can see, so the folder is
  held to its parent's device, asked of the runtime folder, never of the folder. A mount at or above
  the runtime folder gives it and everything in it one device, so on every OS the runtime folder must
  also be on a file system the check vouches for, read from a handle opened at it as itself, or the
  folder is refused as one the check cannot check before anything in it is read, the error naming the
  file system (and on Windows the device) found and saying to put the runtime on the computer's own
  disk (`PHANTAB_RUNTIME`) and install again; one whose file system cannot be read is refused the same
  way, saying so. On macOS only APFS or HFS+ not mounted through FSKit (`fstatfs`'s `f_fstypename`
  `apfs` or `hfs`, with `MNT_EXT_FSKIT` clear in its `f_flags_ext`). The name is the one the kext or
  FSKit module that mounted the file system gives: macFUSE's kext prefixes `macfuse_`, but an FSKit
  module (macOS 15.4 and later) may call itself `apfs`, so an FSKit mount is refused by the flag the
  kernel keeps on every one, whatever it calls itself: `MNTK_FSKIT`, set by `vfs_setfskit`, a private
  kernel export (xnu `config/Private.exports`), so neither a module nor a third-party kext can set or
  clear it, and reported by `vfs_getextflags` as `MNT_EXT_FSKIT` `0x2` in `f_flags_ext` (xnu
  `bsd/sys/mount.h`), which is read in the same `fstatfs` as the name. A network home (`smbfs`,
  `afpfs`, `nfs`, `webdav`), FAT, exFAT and every other one is refused by its name; the default
  runtime, `~/Library/Application Support/phantab`, is on the
  startup disk's APFS Data volume, and HFS+ is only an external disk's. On Linux anything but FUSE
  (`f_type` `FUSE_SUPER_MAGIC`, `fuseblk` included). overlayfs passes, and when the runtime folder is
  on one, a file on another device whose own file system is overlayfs too is not refused as a mount,
  as overlayfs gives a file its layer's device when the layers are on different file systems and
  `xino` is off; a FUSE mount there is still refused. On Windows NTFS or ReFS
  (`GetVolumeInformationByHandleW`) on a partition of a local disk: the handle's NT path
  (`GetFinalPathNameByHandleW(VOLUME_NAME_NT)`) must be on `\Device\HarddiskVolume<n>`. A kernel
  driver names the device, so a user-mode file system cannot: a WinFsp or Dokan volume
  (`\Device\Volume{GUID}`, which may call itself NTFS), a share (`\Device\Mup`), a RAM disk or
  VeraCrypt volume whose driver names its own device (ImDisk's `\Device\ImDisk0`,
  `\Device\VeraCryptVolume<L>`), a shadow copy and anything else is refused; an honest
  `%LOCALAPPDATA%` was NTFS on `\Device\HarddiskVolume5` (`FILE_DEVICE_DISK`) when probed. Taking a
  device or a file system asks a file system mounted there once for its attributes, so a stalling SMB,
  WebDAV or macFUSE mount can hold a check (R1), never pass one. On Windows a mount inside the folder
  is a mount point, a link, and is refused as one. A
  record that is itself a placeholder or on another file system is named as `../extension-files.json`
  with why, not as unreadable, and a recorded file found to be one only on the handle its read opened
  is named with why, not as changed. Install writes plain files in the runtime folder and the runtime folders are
  in no synced folder, so an honest install has none of these; a runtime compressed with
  `compact /exe` (WOF) is refused too. A source may be one (a OneDrive
  folder): install reads it as its filter serves it and writes plain files. A path whose case fold
  has not settled in 8 passes (two settle every character Unicode has today) is refused as a
  collision, before any write. The check stops reading once the files it read pass 64 MiB in all, like install, so it reads
  at most 64 MiB plus the one file of at most 8 MiB that crosses it, and names every recorded file
  past the cap. The profile check (SR-19: at
  bridge connect, in the background while Chrome has yet to record the bridge, and again before every
  agent call that needs the browser) refuses the bridge with a final error, so with no retry, when a recorded file differs, is gone, has a second name or is no
  longer a regular file of at most 8 MiB, when a file or folder there is a placeholder or on another
  file system, when the folder holds anything else but those OS files (a file, a link, a FIFO, a
  name a record cannot hold, and on Windows a named NTFS stream on any file or folder there, the
  folder itself and the skipped OS files included: Chrome serves
  `chrome-extension://<id>/background.js:x.html` or `desktop.ini:x.html` from the stream, and no
  folder listing shows one; each list is read from the handle the read confirmed, with
  `GetFileInformationByHandleEx(FileStreamInfo)` in phantab-window (SR-58), and only a file system
  that has no named streams (FAT, exFAT) skips it),
  when the record is not one install writes or is over 1 MiB, or when the record is missing but `config.json` says install wrote one; the error names the paths, recorded
  files first, since a planted name is text its planter chose: each in double quotes, with a `"`
  inside it escaped and every character that shows nothing or changes the text around it escaped by
  Unicode property (general category Cc, Cf, Zl, Zp, Co or Cn, a space other than the ASCII one,
  `Default_Ignorable_Code_Point` or `Bidi_Control`: the controls, the bidi marks, the tag characters
  an LLM reads as text, U+2028, U+180E, the fillers), and so is every character a person could read
  as a quote or as the cut (every `Quotation_Mark` but the ASCII `'`, the primes drawn as `"`, `…`,
  and U+2800, a blank Braille cell) and a combining mark at the start of a name or after an escape;
  a Windows drive or UNC path is shown without its `\\?\` prefix (`\\?\C:\` as `C:\`, `\\?\UNC\` as
  `\\`) and a device path (`\\?\GLOBALROOT\...`, `\\?\Volume{...}\`) whole, each cut to 120 characters
  around a `…`, at most ten, then how many more; it says to
  run `phantab install` again from the release's extension, then reload the extension. `doctor`
  reports the same. A reinstall from the installed folder itself (no `--extension-dir`) refuses a
  changed folder or a deleted record rather than recording it. *L1: doctor names a changed file, an
  added one and a deleted record, the bridge and the engine refuse them before any retry, a
  same-folder reinstall refuses them, a record install would not write is refused, only the OS files
  are not recorded, a FIFO and a junction are refused without being followed or waited on, a named
  stream on any file or folder, a skipped OS file's included, is refused, a folder that is itself a
  link and a link on a file's path are refused (on Windows both before and after the open), a
  recorded file with a second name is refused on every OS as having other hard links, a reparse tag
  that is not a link on a recorded file, a folder, a skipped OS file or the folder itself is refused
  on Windows (an app exec link or dedup tag, or on a folder a made-up one, set with no data as any
  user can; a dataless cloud tag would make the cloud filter fail every later open of the file, so the
  Cloud Files, ProjFS and WCI kinds are checked from the tag), a tagged file's strict read and a
  tagged folder's stream list are refused from their own handles and a tagged record is named as
  such (on Windows), `SF_DATALESS` reads as a cloud placeholder on macOS, a file, a folder and the
  folder itself on another device than the runtime folder are refused as another file system mounted
  there on macOS and Linux (with a stand-in device, as a real mount needs macFUSE or a disk image),
  and named as such when only the handle shows it, the device is asked of the runtime folder, not
  the installed folder (a stand-in device for the runtime folder), a runtime folder on a file system
  the check does not vouch for is refused before anything is read with an error naming it (stand-in
  file systems: macFUSE and SMB on macOS, FUSE on Linux, a WinFsp or Dokan volume calling itself NTFS,
  a share and FAT32 on Windows), which file systems each OS vouches for, the temp folder's is one (APFS
  on macOS, NTFS or ReFS on a disk partition on Windows, not FUSE on Linux), on Linux an overlay
  layer's device is not a mount and a FUSE one is, the placeholder call is found in ntdll,
  a recorded file's refusal is named before planted ones, the check's thread has its placeholder
  mode exposed (Windows) and its dataless-file policy off (macOS) while pinned and put back after, a path whose fold does not settle within the cap is refused, a folder past
  `MAX_PATH` named by a plain path is checked, a stream list longer than its first buffer is read
  whole, the NT form is chosen when a volume gives no drive path (the choice; and on a drive that has
  one, that the form opens, reads and compares), the check stops at its cap, a planted name holding a
  newline, a tag character, U+2028 and U+180E is shown quoted and escaped in the bridge, doctor and
  install errors, `shown` escapes the rest (the other controls and invisible characters by property,
  the lookalike quotes, `…`, U+2800, a leading combining mark) and drops a drive or UNC path's `\\?\`
  prefix, the check after the copy refuses a folder that differs, a failed install leaves no marker,
  and a file install cannot record, two names that are one file included, refuses the install with
  nothing written.* phantab status: this detects a swap; it does not prevent one (R1). An install from
  before SR-74 has no record and no `extensionFilesRecorded`: the bridge accepts it and `doctor`
  reports it until install runs again, and a same-folder reinstall then trusts the folder as it is.

### Update and supply chain
- **SR-54** Only `phantab update` downloads code, and only when the owner, or a scheduler of theirs,
  runs it; the service, the MCP server and the native host never do. It takes the latest
  published release or, with `--min-age`, the highest stable upgrade old enough by GitHub's clock
  since publication and both platform asset uploads. It rechecks the selected release ID, tag,
  timestamps, asset IDs and digests after download. Blocked launches never trigger a search for
  older builds. Both modes use only published releases (never drafts or pre-releases) of the configured repository (`updateRepository`
  in `config.json`, `owner/name`; the project's by default), and installs its platform bundle only when
  the zip matches both GitHub's digest of the asset and the `.sha256` beside it, `gh attestation verify`
  finds a build provenance attestation made by that repository's `release.yml` from the release's tag on
  a GitHub-hosted runner, and every unzipped file matches the bundle's `SHA256SUMS.txt`, with nothing
  extra and no link. It installs with the bundle's own `phantab install` and the flags the last install
  recorded (the runtime and each client file still there), which writes the new binary beside the old,
  verifies its size and SHA-256, renames a busy one aside on Windows (`phantab.exe.old-<pid>-<nanos>`)
  and renames the new one in. The attestation's signer is matched exactly, as the certificate identity
  `https://github.com/<repo>/.github/workflows/release.yml@refs/tags/<tag>` (before gh 2.102,
  `--signer-workflow` matched only a prefix; the identity is compared with its case). Before installing it keeps a rollback copy of the installed binary and
  extension, refusing to when either is not what install wrote (the binary's recorded hash, the
  extension's record of files, SR-53, SR-74): the rollback installs from that copy, where install's own
  check of the installed folder never looks. It writes a journal: a failed install is put back at once
  with the same flags, one interrupted is put back at the next run, and so is a release whose build
  installs another version than its tag (`release.sh` also refuses to build a tag that is not
  `v<Cargo.toml's version>`). A release that fails three times here is skipped until a newer one is
  published; only the release's checks and its install count (a digest, the sums, the bundle's shape, an
  install that fails for whatever reason), never `gh`, the attestation lookup, the record or the rollback copy, which may be the
  machine's or the network's and change nothing. When the rollback fails too, the journal stays and
  every later run stops at it, naming the way out (a reinstall by hand, then deleting the journal); a
  journal with no install flags is refused. Only then is the running service asked to hand over
  (ARCHITECTURE, Handover): it passes its pages to the next service, which starts from the new file, or
  refuses while anything lives only in its memory, and the update reports `pending` until a later run
  completes it. One update runs at a time (a file lock; a second reports `skipped`). A client whose
  protocol differs from the service's refuses with the drain-and-restart message. *L1: `tests/update.rs`
  (a fake `gh` and release installer: current, newer and the exact attestation flags, a bad digest, a
  missing attestation, a bundle off its sums, a zip holding more than its folder, a draft or
  pre-release, a changed install not kept, a build that is not its tag, a failed install rolled back, a
  failed rollback, an interrupted one recovered, a journal with no flags, quarantine, the lock, no `gh`,
  a real service's handover), `update::release::tests` (the sums, a link in the bundle, the digests),
  `update::tests` (a refused handover is pending; a service this build cannot talk to is refused, not
  absent); `tests/install.rs` (replace on temp dirs, Windows rename-aside); L3: old service plus new
  client.*
  phantab status: as above. A refused handover is tested only against a stand-in service, not a real
  one holding a page, and no L3 old-service lane exists. The update tests' installer is a stand-in that
  writes no binary, so replacing the running updater during an update and its rollback is covered only
  by `tests/install.rs`'s rename-aside. Only releases built by `release.yml` after the attestation step
  was added are attested: an earlier release, or one uploaded by hand, is refused, and installs from it
  stay manual. The busy binary renamed aside is removed at the next install, not the next start. Who can
  push a tag can make an attested release: R24.
- **SR-55** `cargo deny check` (advisories, licences, bans, sources) runs before every merge and before
  every release, in `scripts/check.sh`. Advisories: `yanked = "deny"`,
  `unmaintained = "all"`, `unsound = "all"`; vulnerabilities always fail. Each `ignore` entry carries a
  reason and a review date. Only crates.io; no git dependencies; no wildcards. *L1
  (`scripts/check.sh`; `scripts/release.sh`, which refuses to build).*
  phantab status: `deny.toml` is set, and `cargo deny check` passes (cargo-deny 0.20.2) with one exception: RUSTSEC-2026-0543 (chrono is unmaintained; not a vulnerability), ignored because rmcp requires chrono (its timestamps, and schemars' `chrono04` schema impls that rmcp's `server` feature turns on), phantab calls none of it, and no rmcp release is without it; review by 2027-02-17. The same id is ignored for cargo-audit in `.cargo/audit.toml` (SR-56). The `ci` workflow runs it through `scripts/check.sh` on a Windows and a macOS runner at every push to a PR and to main, but there is no longer a weekly scheduled advisory re-check: a RUSTSEC entry published after the last change is caught only at the next push, or when someone runs `scripts/check.sh` or `scripts/release.sh`. `release.sh` refuses to build while it fails or cargo-deny is not installed; `check.sh` reports a missing cargo-deny as INCOMPLETE (exit 2), not a pass.
- **SR-56** Releases build with `--locked` and the pinned toolchain. `cargo audit --deny warnings`
  runs before the release build as a second source. The extension's packages install with `npm ci
  --ignore-scripts`, so no package's install script runs (none has one). `npm audit
  --audit-level=high`, dev packages included, fails the release: every package is a dev one, and the
  TypeScript compiler writes the shipped JS. The workflows name every action they run by full
  commit, never by a tag that can be moved (`tests/install.rs`,
  `workflows_name_every_action_by_its_commit`). *L1 (`scripts/release.sh`, which refuses to build; also
  `scripts/check.sh`).*
  phantab status: `scripts/release.sh` refuses to build while either audit fails or cargo-audit is not installed, and `scripts/check.sh` runs both (a missing cargo-audit is a skip there, reported INCOMPLETE, exit 2). The `ci` workflow runs both through `scripts/check.sh` on a Windows and a macOS runner at every push to a PR and to main; as for SR-55, there is no weekly scheduled re-check. Both pass (cargo-audit 0.22.2, the version the Windows jobs of `ci.yml` and `release.yml` install by a pinned digest: bump it there and here together), cargo-audit with one exception in `.cargo/audit.toml`: RUSTSEC-2026-0543 (chrono is unmaintained), for the reason SR-55 gives; review by 2027-02-17. `release.sh` also refuses build settings from outside the repo (`RUSTFLAGS`, `CARGO_PROFILE_RELEASE_*`, a `[build]` or `[profile]` in a cargo config) and records `rustc -vV` and the linker's version in its build-info.
- **SR-57** The shipped extension holds only first-party compiled code, PNG icons, the manifest and
  the reload and first-task pages (`reload.html` and `guide.html`, with their local scripts and styles): no third-party runtime package.
  *L1: `dist/` file list, PNG dimensions and import check.*
- **SR-58** `unsafe` appears only in `phantab-window`'s OS modules, each block with `// SAFETY:`;
  every other crate root has `#![forbid(unsafe_code)]`. *L1 (`scripts/check.sh`): a check that fails
  on `unsafe` elsewhere.*
  On Windows the binary's first act is `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, so a
  DLL loaded later by name (by Windows or a crate) comes from System32, never from the binary's folder
  or the working folder. It cannot reach the DLLs in the import table, loaded before `main`: of those,
  `USERENV`, `ktmw32`, `crypt32` and `bcryptprimitives` are not KnownDLLs and are found in the
  binary's folder first. Run from the installed copy, that folder is the owner-only `bin` (SR-10), so
  only the user's own processes could plant one there. Still exposed: `phantab install` run from the
  folder it was downloaded or extracted to (a `Downloads` folder holding a planted `crypt32.dll`, or a
  temporary extract folder), where a planted copy of one of those four loads first. Their own imports
  are not exposed on Windows 11: the static ones are KnownDLLs, `ntdll` and API sets, and the rest
  (`crypt32`'s `MSASN1`, `CRYPTSP` and `profapi`) are delay-loaded, so they load at first use, after
  the call, from System32. A Windows build that moved one of those into an import table would expose
  it too. The link-time fix, `/DEPENDENTLOADFLAG`, needs a load configuration directory, which the GNU
  toolchain's `ld` does not emit. *L1: the call is accepted and the process still starts programs
  after it (Windows has no call that reads the setting back).*
- **SR-59** Release builds use `panic = "abort"`. They leave overflow checks off: with the abort, an
  overflow in arithmetic a page can reach would end the service (see `Cargo.toml`); such sums saturate
  instead. No `catch_unwind` keeps the service running after a
  panic. The panic hook prints the location only, never the payload. The service turns core dumps off
  at start on macOS (`RLIMIT_CORE = 0`), and so does `phantab bitwarden` before it reads the master
  password or the session key; the `bw` children inherit the limit. *L1: hook output for a payload
  sentinel; L1: release profile; L3: the fake `bw` reports the core limit it inherited from
  `phantab bitwarden status` started under a raised one.*
- **SR-73** A binary built with the `test-seams` feature (every `cargo test` build, through the self
  dev-dependency) refuses `phantab install` and says why; uninstall still runs. `scripts/check.sh`
  fails when the release build's features (`cargo tree`, no dev-dependencies) include `test-seams`,
  and `scripts/release.sh` refuses a binary holding the refusal's words, which only that feature
  compiles in. *L1 (`tests/install.rs`: a test build refuses, holds the words, and release.sh gates on
  them; `scripts/check.sh`; `scripts/release.sh`).*
- **SR-98** The service's `status` lists the agent (MCP) processes it hears from (`service/pieces.rs`)
  by build, pid, start, client app, front and last switch only, never by client id: a client id names
  a session's pages (SR-26), and `status` answers every token holder, so the list must not hand one
  agent another's id (T24). What a heartbeat sends is checked, and what fails is listed as null: a
  version of 1 to 32 of `0-9 A-Z a-z . + -`, a pid that fits 32 bits, a client app name of 1 to 64 of
  `0-9 A-Z a-z . + - _` and space (from MCP's `clientInfo`, in `initialize` or a request's `_meta`,
  which the agent's client chooses), a front protocol from 1 to 1000, and a switch reason only from a
  fixed list of codes, never a back's own words. The list keeps at most 64 processes and drops one
  unheard for 75 s, and `browser_status` leaves it out of the agent's answer. *L1: `service/pieces.rs`
  and `service/mod.rs`
  tests, the status names no client id and odd fields are null; `mcp.rs` test, the agent's status has
  no list; L3: `tests/update.rs`, health names a chat by client app and never by id.*
- **SR-99** `browser_save_authenticator` (`signin/authenticator.rs`) keeps a site's authenticator key and
  never answers it (T106).
  - **Where the key comes from.** An `otpauth://totp` link in the page's own document, else a QR code in
    phantab's own picture of the tab. A key written as plain text is not taken, nor is one the agent
    passes: the tool has no argument for it. Two different keys are `several-keys`, never a choice. An
    `https` page only (loopback in tests).
  - **What the agent sees.** Fixed words. The key, in each form a page writes it, joins the tab's echo
    digests (SR-45) before the vault is asked, so later answers are redacted and screenshots of the tab
    refused whatever the save answers. A snapshot writes an `otpauth:` link as its scheme alone, before
    the call too (`engine/read.rs`). The picture, the decoded links and the key are wiped after use.
  - **Scripts.** A document an agent's script ran on is refused, and one a key was read from runs no
    script after it (SR-90). Scripts, the page's address and its mark are checked again after the key is
    read, so a page loaded anew at the same address meanwhile is marked too.
  - **The decoder is contained.** The picture is decoded in a child of phantab (`read-qr`), fed on
    stdin, with nothing of the service's environment, for at most 15 s and 64 million pixels; a crash or
    a hang is "no code seen". It runs outside the engine's turn, so it holds up no other page, and one
    picture is decoded at a time. A page over 16 million CSS pixels is pictured only as the window shows
    it.
  - **The save.** The login is the one a sign-in there would fill, with the same matching, ask-first,
    reprompt and guard-file refusals (SR-66, SR-67). A vault that cannot save a key and that a sign-in
    asks first ends the call, so the key is never put in a login a sign-in would not use. Another key
    already there is `key-exists`; with `replace` it moves to a hidden field of the same login. The
    login goes to `bw` on stdin, and `saved` is answered only after a read-back holds the key.
  - **Left over.** Before the call phantab cannot tell the key from the rest of the page: one the site
    prints as text is in an earlier snapshot, and its QR code in an earlier screenshot. A QR code or
    link that another user put on the site's own page counts as the site's. A key the site never
    accepted stays in the login, and later sign-ins fill codes the site refuses, until the owner removes
    it or saves another. Wiping memory is best effort: the browser and the CLI hold copies of their own.
    A frame's picture is part of the tab's picture, so an advertisement could show a QR code with a key
    of its own: beside the site's it is `several-keys`; alone, the login gets a key the site does not
    take, the site's setup does not finish, and an earlier key is still in the login. The tool cannot
    tell whether the owner agreed to set two-factor up again: the step that starts it on the site is a
    sensitive one (SR-77), and the tool's text says to ask. Password and code key in one vault is the
    owner's choice, as in Bitwarden's own apps.
  *L1: `signin/setup_key.rs`, `signin/authenticator.rs`, `qr.rs`, `engine/tests.rs`, `mcp.rs`. L3:
  `signin_bitwarden.rs` (saved and read back, replaced only when asked and kept, refusals),
  `signin_fake_page.rs` (the key is never answered, a page that moved or ran a script saves nothing).
  L4: `authenticator_chrome.rs`.*

- **SR-100** An installed `phantab mcp` is a front (`mcp_front.rs`) that switches its chat to each new
  install by itself (ARCHITECTURE § Processes and threads), and a switch moves no more than the chat
  already had (T107).
  - **What the front starts.** Only the installed binary, `<runtime>/bin/phantab`, resolved once at the
    front's start, as `mcp --back` with the front's own arguments, the chat's client id and the front's
    protocol (`PHANTAB_MCP_FRONT`). No message names a path, and a back's stdio are pipes the front owns.
    A back with no front, or of a protocol outside `MIN_FRONT_PROTOCOL` to `FRONT_PROTOCOL`, exits with
    the reason. A build that is not the installed one (a dev or test build) serves in its own process,
    as before.
  - **What the front reads.** Each line's envelope (`jsonrpc`, `id`, `method`, whether it is an
    answer), each client call whole to check it, a cancel's request id and how the client opened its
    chat: the `initialize` exchange, or the protocol, app and capabilities in a call's `_meta`. It
    answers `subscriptions/listen` itself, with nothing but whether tools can change; it passes every
    other body on as it came and logs nothing of a page. Its own methods (`phantab/*`,
    `notifications/phantab/*`) and its own request ids (which begin with a NUL) never cross from the
    client to a back or from a back to the client: the client's are refused (`Method not found`,
    `This request id is reserved.`), a cancel or answer of the client's that names one of the front's
    ids is dropped, and only the current back may ask for a switch or call the client. It drops a
    leading byte-order mark, as the back does, and refuses any line it cannot read as one JSON object
    (`Parse error`, id null) without passing it on, so no line reads one way to the front and another
    to the back. A client line must be one rmcp takes as a message (`"jsonrpc": "2.0"`, no call that is
    an answer too), a call's id a string or an integer (rmcp reads 1.0 as 1), and the call one the
    front's rmcp reads whole; any other is refused (`Invalid Request`) and not passed on, so each call
    the back gets is one it answers by its id, and none stays in flight to hold a switch back.
  - **When a back asks to switch.** Only when the installed build differs from its own, the running
    service already is that build, and a switch to it has not failed in the last 10 minutes. The front
    warms the new back up beside the old one: the same opening, `initialize` or `server/discover`
    (protocol, server name and version checked) and every tool the old back had (`tool-missing`
    otherwise), within 10 s. It moves the chat only when no call is in flight (a call the client
    cancelled is not), holding the client's lines meanwhile, and gives up (`timeout`) if no such
    instant comes within 5 minutes; a failed step keeps the old back and reports a reason from SR-98's
    fixed list. An answer to a switch's call that comes after the switch has ended is dropped.
  - **What moves.** `phantab/carry` gives the old back's map of short page ids to whole ones and the
    last page shown; `phantab/adopt` takes it once, before any tool call, with at most 10000 ids, each
    whole id of at most 200 bytes beginning with its short one, none shown two ways, and `last` one of
    them. The map only names pages: the service still answers only the client id's own (SR-26), and the
    new back runs under the same client id, so a forged map reaches no page the chat could not.
  - **Faults.** A back that dies has each call in flight to it answered as an error whose outcome is
    unknown, never as done; the front restarts it at most 3 times in 10 minutes, then exits, answering
    each call that waited as not run. The client's lines wait until a restarted back has given, within
    10 s, the protocol and server name the client was told; one that does not, or answers late, is
    ended in turn, and one
    that does gets the lines and tells the client to list the tools again. The front
    ends with its client's stdin and gives its backs 5 s to end before they are killed.
  - **Left over.** Whoever can write the installed binary chooses what the next back runs, as they
    choose what the next chat runs (R1).
  *L1: `mcp_front.rs` (routing, warm-up faults, reserved methods and ids, the flip waits for the call
  in flight, a cancelled call and the idle deadline, byte-order marks and unreadable lines, late
  answers, odd ids, restarts checked against the client's opening before any line reaches them, the
  same for a client with no `initialize`), `mcp.rs` (switch gating, carry and adopt). L3:
  `tests/switch.rs` (a chat follows each install and a rollback, with `initialize` and without, a
  failed switch keeps the chat and says why, a back ends with its front, a back needs a front, a build
  not installed serves alone).*

- **SR-101** The live view's `stream` (`engine/cast.rs`) shows the hand-off's page as it changes,
  and only that (T108).
  - **What it shows.** One request on `/viewer`, with the view's token checked as every other
    (SR-8), answered with each new picture of the hand-off's own tab: Chrome's screencast at view
    size (the extension's `liveCast`, JPEG quality 60, 1280 px at most), and a sharp still of a
    check's box once it holds still for 150 ms. The extension sends a cast tab's pictures whatever the
    welcome's event list says (`phantab_cdp::CAST_FRAME`) and acks none itself; the bridge hands each
    to that tab's own sink, newest wins, never to the events every page reads, so a picture takes no
    place in their queue and a slow view holds one picture, not a backlog. A picture carries what the
    polled frame carries: the address as `report_url` gives it, the check's state, and the agent's
    note under SR-8's rules. A picture's bytes are never in a `Debug` or a log.
  - **How long.** The stream ends when the link dies (the check ends, the hand-off returns, the
    token goes; checked every 150 ms, and again before each picture goes, even while the reader makes
    no room), when the reader goes or makes no room for 10 s, or when the page goes. The last view of
    a tab ends its cast, and the extension puts a hidden tab back on its tiny keep-alive screencast
    or stops it; a detach ends the cast too. After two seconds without a picture the cast is
    restarted and the page is asked to draw two frames (`Page::draw_again`: a constant function in
    phantab's isolated world that changes nothing in the page). Neither it nor the read of the window's
    size is a user gesture, as phantab's other calls are, the reads for a check included: with one, a
    page may open a pop-up. Without the frames Chrome can send the picture from before the last change
    every time. The picture a page that holds still then sends is not sent on. It brings a fresh still,
    sent only if it differs from the last, until two in a row are the same.
  - **What it costs.** A start is a viewer action (SR-8: 20 a second, then 429), at most 4 views
    stream one tab at once (a 5th ends the oldest, so a phone that reloads is never locked out by the
    streams it left behind), the service paces its acks to about 30 pictures a
    second, and a picture or header over 16 MiB is not sent. The page reads (the window's size and the
    check's box every 500 ms, the still) take the page's slot as the polled frame's do. During a check
    the stream only reads and asks for frames (SR-68). An isolated page, or an extension from before `liveCast`, cannot
    stream: the view polls `frame` instead, as before. A picture's size is in device independent
    pixels, which Chrome's page zoom sets apart from the CSS pixels taps land in: the header sizes it
    by the window instead.
  - **Where the text fields are.** A view on a touch screen asks for them (`fields`), because a phone opens its
    keyboard only while the tap is under way (`engine/fields.rs`). Every 500 ms, or 150 ms just after the owner's
    input, `fields.js` runs in phantab's isolated world of the page and of up to 16 of its frames, and less
    often on a page slow to answer. It tells each field's place, its labels' places, the kind of keyboard it wants,
    whether it is a payment card's or a newsletter's or the footer's (`aside`) and which has the focus, and whether a password or a code is asked for anywhere or the title or main
    heading is a sign-in step's:
    120 fields at most, never what a field holds, its name or its label's text. It writes nothing, and it is no
    user gesture. The whole read ends after 2 s. A frame that has not answered in 0.4 s, or 0.8 s when it was late
    before, is left out for a while, longer each time up to 8 s, so that it seldom holds up the page around it; the page then counts as one that
    may ask for a password. A check's own frame is not read, only whether its element has the focus (SR-68). The page's answer is a hint: it
    decides which keyboard opens and where, and moves a touch that ended just above or below a field (8 CSS pixels
    at most) into it, as the keyboard then says. No other press, and no letter, goes by it.
  - **Still there.** A page that holds still sends an empty packet every 2 s (`{"kind":"alive"}`), which says
    only that the connection lives.
  *L1: `tests/bridge.rs` (`live_cast_frames_go_to_their_sink_and_not_the_broadcast`: a tab's
  pictures reach its sink only, newest wins, none in the broadcast, no bytes in `Debug`, a stale end
  leaves a newer cast), `engine/cast.rs` (the wire form, the check's crop), `extension/test`
  (`liveCast` bounds, its stop restores the keep-alive, a detach ends it, the viewer's stream reader,
  its crop and tap mapping, its fallbacks). L3: `verification.rs`
  (`the_phone_view_streams_live_frames`; `a_stalled_phone_view_ends_with_its_link`: a reader that
  stops reading still loses its view and the cast when the check ends, and reading again gets only
  pictures from while the check was live).*

- **SR-102** A check the site rejects is set up again on the same link, by a reload and never by a press
  (`engine/verify.rs`, T109). While a wall or widget check is the owner's and its link is open (never a
  passkey's), Phantab looks for a rejection once the check is gone: the main document, never a challenge
  frame's, shows a retry control with one of a few phrases in it or in a short block around it
  ("couldn't verify", "try again" and the like; `page_js/rejected.js`). A check whose frame is still up
  is no rejection, whatever the page says, and neither is a page with a solved one: a provider's
  response field that is filled, or a ticked "I am human" box. A page a form sent is never reset, since
  a reload would send the form again, and neither is one whose history cannot be read. Chrome calls a
  form's answer `reload` once someone reloaded it, and still sends the form with the next reload, so a page
  that the owner or the agent reloaded is not reset either; one that this hand-off's own reset brought is.
  A `#` link pressed on a form's answer adds an entry of its own for the same document, so the entries
  before the current one count too, back to another address.
  The hand-off then goes `resetting`, live, with its link and the owner's window as they were; 2
  seconds later, unless the check came back by itself (the owner pressed the site's own retry) or the
  page stops reading as a rejection, Phantab reloads the page, a navigation the agent may make itself,
  and sends it no input (SR-68). A page on its way elsewhere, as after the owner's press on it, gets 15
  seconds to arrive first, and the reload names the document it is for, so Chrome drops it if the page
  has moved on; the new page is not emptied either. The reload asks no "Leave site?"
  (`page_js/quiet_unload.js` empties that document right before it, which drops the page's handlers and
  frames): the box would open on the computer, where Phantab answers none (SR-60), and hold the page.
  Should one open all the same, the hand-off ends `cleared`, not reported as passed, and the window
  stays up for someone there to answer it. It is no new pop-up and spends none of SR-68's pop-up
  limits. A hand-off resets at most 3 times; the next rejection ends it `rejected`, 1.5 seconds after
  the view is told, and the link dies (SR-71). A reloaded page that shows no check ends it `cleared`,
  so a page that merely reads "try again" is reloaded once at most; the report never says the site took
  the check, and says it may have rejected it when the page still reads as a rejection or the reload
  has not arrived. It resets whether the owner is in the view or at the computer: an open link is
  enough. `resets` counts the reloads. The hand-off's 15 minutes, Skip, Done and the close end it as
  before, during a reload too. Agent writes stay refused throughout.
  *L1: `engine/verify.rs` and `engine/tests.rs`
  (`a_reset_keeps_the_check_live_and_its_report_counts_it`,
  `a_page_that_only_reads_as_rejected_is_reloaded_once`,
  `a_rejected_page_that_comes_back_is_not_reloaded`, `the_owners_answer_during_a_reset_ends_it`,
  `a_rejection_a_form_brought_is_not_reloaded`, `only_phantabs_own_reload_is_reset_again`,
  `a_fragment_does_not_hide_the_form_that_brought_the_page`,
  `a_rejected_page_on_its_way_elsewhere_is_not_reloaded`,
  `a_page_that_sets_off_at_the_last_look_is_left_to_arrive`,
  `a_reload_chrome_refused_is_not_counted`, `a_page_that_moved_on_is_neither_emptied_nor_reloaded`,
  `a_reset_held_by_a_dialog_ends_the_hand_off`). L3: `verification.rs`
  (`a_rejection_is_a_phrase_beside_a_retry_control`;
  `a_reset_asks_nothing_and_cancels_nothing_the_owner_started`;
  `a_rejected_widget_is_set_up_again_on_the_same_link`: three rejections come back live on the same link
  within 5 seconds each, the fourth ends `rejected`, with no input from Phantab).*
- **SR-103** Local dashboard. Only the authenticated operator RPC opens the dashboard through
  the usual profile's bridge. It returns no URL or key. The page under `/view/live` inherits
  the viewer's Host, Origin, no-store, no-referrer and agent attachment exclusions. The local launch exchange
  is unavailable remotely and through MCP. The page strips the launch
  fragment and exchanges it once within 60 seconds. The new session lasts eight hours at most,
  ends at service restart or the next exchange and lives in memory only. Both keys are 24 random
  bytes and compared in constant time. Neither key authorizes viewer input or service RPCs.
  The same-user process boundary remains R1. Where the shared address works from this computer, the tab opens
  there instead, as a device (SR-105).
  - The list uses agent-owned records, cached origins and optional plain text agent notes.
    Personal tabs, full URLs, client names, viewer keys and page content are excluded.
    A selection rechecks the session, request serial and record generation in the window
    queue. Shared windows and passkeys use Chrome. Only a pending isolated request with a
    local viewer, or a tab the debugger is already attached to, opens in the dashboard. Any other page is
    `elsewhere`: a passkey is finished in Chrome, a page handed over in Chrome can be brought here (SR-69).
    Nothing may embed the page.
  - The one page shows the list and the open request; there is no second page to load or to leave. An open
    request has a separate random 24-byte alias, held in the page's memory and never in an address. The page
    renews its 20-second lease as it reads the list. `wait` is the list for a page with nothing on it: it
    answers when there is something, or after 10 seconds, and checks the session again at each look. The list
    names Phantab's version, so that a page left open across an update loads the new one. An alias cannot list requests, and one made for a device
    works only beside that device's cookie. Before body read and again in the
    view's turn the service checks the alias, session lifetime and exact still-pending request. Closing or
    replacing the session revokes it. A session holds at most 4; one more ends its oldest. Closing one leaves
    the handoff pending.
  - The page opens the oldest request by itself, or the oldest that can open here when the one before it is a
    passkey, was put in Chrome or could not be brought. That moves no window and sends the page no input. A page that is an
    ordinary Chrome tab gets its debugger back for it, only while a Live is in sight (SR-69).
  - A sign-in typed on a phone hands itself back. It takes all of: the owner typed into a password or code field of a
    form that looks like a sign-in's (no payment card's, no checkout or payment address, at most two fields in sight
    besides codes and the ones no page waits for: search boxes, newsletters, the footer's, places to write several
    lines), the agent handed the page over and the owner did not take it (`taken`; after a restart Phantab cannot
    tell, and counts it as taken), the page has since gone to another host or path, not just another query, whose
    words are neither a sign-in step's nor a checkout's or payment's, no field a page waits for is in sight, its
    title and main heading do not name a sign-in step (in English), no password, code or check is left anywhere on it, every
    frame included, and it stayed so for 5 seconds. A plain
    question further down the page is not seen. Then the page counts down 6 seconds in sight. Any touch or key once the sign-in went through stops it for
    good (one in a box for a number does not, which may be a code's, nor what follows on that page to send it), and the touch that stops a countdown does nothing else. What cannot be told, such as a frame that did not
    answer, counts against it. It is the owner's **Done** and gives the agent nothing more than that does. A page not
    in front never does it.
  - The owner never waits for the agents. A picture or a touch waits only for calls on its own page
    (`Turn::View`). Work that moves a window or a debugger (`take`, `focus`, `here`, `bring`, a check shown or given back) also
    waits for other such work and for a page being opened, which hides the next window to appear
    (`Turn::Owner`).
  - A second hidden check with the same owner, profile, origin and explicit initiative
    may wait in the visible list. Its own watcher still handles expiry, outcome and the
    normal reveal if the dashboard stops refreshing. No new agent input or shared answers.
  - L1 exercises scope, expiry, repeated and concurrent requests, stale input, held pointers,
    window fallback and an owner's click beside another agent's slow navigation. L3 checks listener
    isolation, tab focus and inline handback in Chrome.

- **SR-104** Working now. A local or remote dashboard session may watch a recently active,
  agent-created hidden shared workspace tab with a live bridge. Ordinary viewer keys and
  request aliases cannot do this. Page IDs for this view are opaque and bound to the owner,
  record, origin, generation, tab and watch epoch. Personal, paused, abandoned and detached pages are
  excluded. A signing-in, signing-up or pending verification page is listed by origin only, with no
  picture, and can be neither watched nor taken. Each preview
  rechecks eligibility and session on frame delivery and on a 250 ms timer. Page content
  can include private data. The operator and the local machine remain trusted.
  - Per device, up to eight views, small or expanded, share the SR-101 cast machinery; one more ends the
    oldest. The page itself plays four at once, or two beside an open request. The
    bridge buffer keeps the latest picture, with one queued packet per preview. A slow
    reader can lose frames. After two seconds without a picture the cast is asked for again, and the
    page, if it is still eligible, for two frames (SR-101), the only call a preview makes in a page;
    then ever less often, down to every 30 seconds, until the page changes or the agent acts;
    everything is rechecked before a picture goes out. Cancellation drops its subscription.
    A preview cannot dispatch input. Only a separate take request in the operation queue can
    run the ordinary show action after rechecking the exact page.
  - L1 tests stale IDs, privacy transitions and conflicting subscriptions. L3 verifies
    pixels, cancellation and the scope of an explicit takeover with two Chrome tabs.

- **SR-105** Live on another device. The address is all the owner needs: the network's own sign-in says who
  they are. Every request needs the exact Host and the configured identity header; Live's POSTs also the exact
  Origin, which a page of another site cannot send. Without a configured identity there is no remote Live.
  - Each browser gets a random HttpOnly, SameSite=Strict, host-only cookie of 24 bytes, over HTTPS also Secure
    with the `__Host-` prefix. It tells one browser from another, for touch, views and open requests. It is no
    credential: one the service does not know is accepted or replaced, nothing of it is stored, and it opens nothing
    without the header.
  - What this trusts, knowingly: whoever can make the proxy name the owner, and whoever can reach the loopback
    listener itself. The first is every program and every account on every device signed in to the network as the
    owner, not only browsers: the proxy names the device's owner whoever asks, and a program writes its own Origin.
    A lost device is removed there. The second is any program on this computer, which writes the header itself.
    One of the owner's own could always ask the service for a link (R1); one of another account could not, and
    now can open Live. So neither this computer nor a device signed in as the owner may be shared with someone not
    trusted while the remote view is on.
  - Over HTTP the private network must encrypt the route (Tailscale does). A machine that takes over the name on
    another network can show a page of its own there, and gets nothing of the owner's to use here.
  - `phantab watch` opens the shared address only when it is `http://` and `GET /view` there, asked from this
    computer, returns this build's own page through the owner's proxy. That proves the route, not who holds the name.
  - Any browser on this computer that goes through the proxy is the owner to Live, so the agents' pages
    are kept off Live's origin and off the local one (SR-103), whatever the path, in the owner's Chrome and in
    isolated browsers alike. The local listener takes only a key of its own making, never one shaped as a device's.
    `browser_open` and a navigation to it are refused, and its
    tabs are not listed or attached. A page that gets there by a link, a redirect or a script ends the moment
    Chrome names a document or script context of that origin: its commands fail, what a call was reading is
    withheld, the debugger lets go, and the agent no longer has the page. This also holds while the owner has
    the page; one handed over without a debugger ends when it is given back. A tab nobody can see is closed;
    any other stays open, as the owner's. A popup a page opens there is not listed and cannot be attached,
    and its opener cannot read it, being of another origin; it can count as an open Live page while it is there. No answer from the
    remote listener may be framed. Not covered: agents of another computer's Phantab, and other programs that drive a
    browser on one of the owner's devices.
  - `X-Forwarded-For` holding an address of this computer only decides which words and buttons the page shows
    (**Open in Chrome** makes sense only there). It grants and refuses nothing.
  - The optional legacy HTTP socket has no Live routes. It checks the previous Host,
    supplied Origin and proxy identity and issues a non-cacheable 302 for exact GET /view
    only. Location uses the configured HTTPS origin alone. The browser inherits any
    fragment locally. Use a trusted private transport for that first hop since a network
    attacker able to rewrite HTTP could substitute a destination. L1 checks the config,
    daemon tests isolate the sockets and the optional Chrome test follows the redirect.
  - The remote allowlist under `/view/live/` is connect, resume, list, wait, preview, expand,
    take, select, focus, here and close. No launch exchange or arbitrary dispatch. A check link
    grants only SR-71. An open request's alias works only beside the cookie it was made for.
    Any number of devices may watch a request; one at a time may touch it. A touch claims it for 4
    seconds, or up to 20 while its finger is down, and another device's input is refused meanwhile. A
    device is told apart by its session or cookie, the browsers behind one check link by the link and a
    random in-memory identifier. A press left down by a device that went away is released before the next
    touch. Concurrent previews may share one cast only for the same work generation.
  - L1 checks the plain address and that agents cannot open it. The daemon tests and L3 check a missing,
    wrong or repeated identity, Host and Origin and a missing cookie; L3 also checks concurrent
    devices, late handback, and agents' pages redirected to Live.
- **SR-106** Only `store-upload.yml` on `main`, in the `chrome-web-store` environment, can get a token for the
  Chrome Web Store account. No key exists: Google checks GitHub's signed statement of the repository's
  number, the workflow and the environment, and the token lasts 15 minutes. The job runs no pull request
  code and nothing from npm. It sends the latest release's own `extension.zip`, attested by `release.yml`
  at that tag, with the Store's manifest. It refuses other permissions than the ones listed in
  `scripts/store-upload.mjs`, another manifest than the pinned one but for its version, and another
  bridge protocol. *L1 (`scripts/store-upload.test.mjs`).*

## Residual risks

These remain after every requirement holds. The README must say them in plain words.

- **R1 Same-user programs.** A program running as the owner can read service memory, the endpoint
  file, client configs and the start environment; rewrite HKCU registrations, the Run key and client
  configs; and forge a parent process. phantab detects drift (SR-53) but cannot stop it.
  The installed extension's record (SR-74) is detection only. Such a program can rewrite the record
  with the files, or the binary that checks them; can delete the record and drop
  `extensionFilesRecorded` from `config.json`, which the service reads at start, then restart the
  service; can swap a file, let Chrome load it, and put it back before the next check; and a swapped
  extension acts in the browser without the bridge at all, so the refusal stops phantab's agents from
  using it, not the code itself. It makes a careless swap visible: a swap that edits or adds to the
  extension's files (a planted page opened as `chrome-extension://<id>/x.html` included, or on Windows
  one in a named stream on any file or folder there, `chrome-extension://<id>/background.js:x.html`
  or `desktop.ini:x.html`), or also deletes the record, is refused. A skipped OS file itself
  (`desktop.ini`, `.DS_Store`, no page extension) is never a page:
  Chrome types it with `net::GetWellKnownMimeTypeFromFile` as `application/octet-stream` and
  `net::ShouldSniffMimeType` never sniffs `chrome-extension://` (Chromium's source, not a live test).
  That Chrome serves a stream page was read from its source (`ExtensionURLToRelativeFilePath` has no
  `:` check; `base::NormalizeFilePath` keeps the stream name), not tried live; the check refuses a
  stream on any file or folder there either way. On Windows a folder on a file's path swapped for a
  link between the check's look at each folder and its open is followed by that one open before the
  handle's path refuses it, so a link into a stalling share can hold one check for as long as the
  share stalls (macOS's `O_NOFOLLOW_ANY` fails the open itself); the next walk names the link. A
  placeholder (a Cloud Files, ProjFS or File Provider one, whose provider could serve the check one set
  of bytes and Chrome another, or stall the check) is refused before it is read, so it can only do
  what any swap can: be made between two checks and undone before the next (on macOS one made between
  the walk's `lstat` and the open is refused, or fails its read, without its provider being asked, as
  the check's thread never fetches a dataless file). A file system mounted over the folder or a folder
  in it on macOS or Linux is refused too, and so, on every OS, is a runtime folder on any file system
  but a local disk's (APFS or HFS+ not mounted through FSKit on macOS, NTFS or ReFS on a disk
  partition on Windows, anything but FUSE on Linux), but taking a device or file system asks it once
  for its attributes, so a stalling one can hold one check, never pass one. On macOS a disk image
  formatted APFS or HFS+, which a user attaches without an admin (`hdiutil attach`, a `ram://` RAM
  disk or a VeraCrypt volume too), passes as the whole runtime folder: probed on a Mac, one
  attached as the runtime folder read intact (`apfs, local, nodev, nosuid, noowners, nobrowse`), and
  one attached over the extension folder was refused as another file system mounted here. That is
  accepted: the kernel's own APFS or HFS+ serves the image, one view of it to every reader, so Chrome
  reads the bytes the check hashed, unlike FUSE or FSKit, whose user-space server can answer each
  reader differently; it is this residual's ordinary swap, made by attaching rather than writing. On
  Windows attaching a VHD takes an admin, so the macOS side lets through nothing more than a same-user
  write could. On Linux an overlayfs whose layer is itself on FUSE passes,
  as the overlay is what the runtime folder shows; that takes a mount namespace Chrome must run in
  too. The rule refuses some honest setups as well: a runtime on a network home or a redirected
  `%LOCALAPPDATA%` on a share, FAT or exFAT; on Windows a RAM disk or VeraCrypt volume whose driver
  names its own device (both pass on macOS when formatted APFS or HFS+); on macOS an external HFS+
  disk, should a later macOS mount HFS+ through FSKit; and on Linux one on a FUSE home (a `sshfs` or
  `gocryptfs` one); each is told to move the runtime with `PHANTAB_RUNTIME`. A source's placeholder
  can stall an install's read. A hard link to a recorded file made and removed between
  two checks is not seen.
  The link to the extension is in the same class. The service takes as the extension whichever peer
  holds the token and opens `/bridge` while no link is live, and sends it every operation, a
  sign-in's values included (R5). Only a program running as the owner can read the token, and such a
  program can already read the service's memory, so this adds no boundary; it is named here because
  the profile check (SR-19) and the file record (SR-74) say what is installed, not who is on the
  link (security audit, 2026-11).
- **R2 Prompt injection inside the agent's own pages.** A page can steer an agent that already holds
  a page on a signed-in site. phantab bounds the damage (own pages only, origin lease, no replay,
  HTTPS-only sign-in, pay refused, no password reads) but cannot tell a real instruction from page
  text. The agent's own judgement and the owner's handoff remain the defence.
- **R3 Agent-asserted consent.** `ownerConfirmed` on `adopt` and on shared-tab `resume` is set by the
  agent. An injected agent can claim it. Changing it needs a new owner gesture and a new MCP surface,
  which would break existing clients, so it is not planned for now.
- **R4 Client id is not authentication.** Every client holding the token can claim any client id.
  Session ids are hard to guess but not secret. Ownership separates honest sessions, not hostile ones.
- **R5 Credentials in plain bytes on the way to the page.** Values cross native messaging and the
  loopback socket inside the bridge, and live as JS strings in the extension and the renderer, which
  cannot be zeroized. In the service, the call's serialized JSON (serde_json, the bridge frame's
  `Bytes`, the CDP socket's buffers) is not zeroized either (SR-47). A site's own scripts can read
  their own field.
- **R6 Shared-domain logins.** A login saved for a shared domain matches pages under it, if the
  manager matches that way. The built-in Bitwarden source does, by default (SR-67,
  a deliberate choice): a login saved for `site.test` fills every subdomain of it, including a
  subdomain someone else has taken over (a dangling DNS record) and a host serving other people's
  content whose shared suffix is not on the Public Suffix List. Saving the entry as host (1) limits
  it to one host. See T74.
- **R7 Other extensions.** An extension with debugger or all-sites access can do anything phantab can
  in the profile. Quiet debugging hides its debugger use too (SR-49). An extension drawing into an
  open shadow root is read as page content.
- **R8 Third-party frames and field values are read.** Snapshots read website frames, a payment frame included, and so do selector actions, which find their element in the main document first, then in each website frame. Displayed text is read, and so is whether a box or radio is ticked and which option a select shows. With `guardrails: parity` (the default), a snapshot also shows what each text field and editable area holds (`value=`, cut at 200 characters), so whatever a page or the owner typed there reaches the agent. It never shows a password field's value, nor any field whose `autocomplete` marks it as a password, card or one-time code, nor one whose name or id marks it as a secret: `pwd`, `cvv`, `cvc` or a card number's spelling anywhere in it, or `pass` anywhere in it unless the word of the name it sits in is a whole ordinary word, or holds `passenger` or `passport` (`passengerName`, `passportNumber`, `bypassRoute` and a lower-case `passengername` are shown; `passAgain`, `passagain`, `passEdit` and `lobbyPass` are hidden, though their letters spell `passage`, `passed` and `bypass`), or `otp`, `ssn`, `secret` or `cc` with a number as a word of it (`otpCode`, `OTPcode`, `user_ssn`, `client_secret`; `footprint`, `businessName` and `secretary` are shown, and so is a lower-case name with `otp` or `ssn` run into its middle, `myssnhere`), nor any field of a form that holds a new password, a card field, a code field or two password fields, in any mode. No value is shown while a sign-in's echo is marked (SR-45), while a sign-up's new password is on the page (SR-82), nor while a sign-in is under way on it. With `guardrails: light` or `full`, no value is read. *L1: `page_written_fields_are_cut`; L3: `framed_forms_are_filled_by_selector_and_show_their_values_at_parity`, `a_field_named_like_a_secret_is_hidden_and_one_that_only_holds_its_letters_is_shown`, `with_guardrails_on_no_value_is_shown_and_framed_controls_are_checked`.*
- **R9 Viewer fragment.** The viewer token sits in the `/view` URL fragment until the page strips it. An extension with access to that tab can read it first.
- **R10 Provider parent check.** A provider that checks its parent process must expect
  `phantab serve`; one written for another parent fails closed, and sign-in answers `refused`.
- **R11 Windows crash reporting.** If an administrator turned on WER LocalDumps, a crash dump of the
  service, or of `phantab bitwarden connect`, can hold a token or a credential (the master password
  during `connect`).
- **R12 Machine load.** A busy machine stalls hidden pages and can turn calls into timeouts, far less so in a Chrome started with quiet debugging's flags (SR-49). Timeouts say an action may have landed; they cannot say whether it did.
- **R13 The isolated-headless Chrome's debugging port. Fixed 2026-11-05.** phantab's launch until then started that Chrome with `--remote-debugging-port=0`. That port
  has no authentication, so any local process, another user's included, that found it could drive the
  page and read what was typed into it during a live-view takeover (security review, 2026-11-04). Now
  `Browser::launch` starts it with `--remote-debugging-pipe` and speaks CDP over two anonymous pipes
  (JSON plus a NUL byte, each way). No port is opened and no `DevToolsActivePort` is written. L2
  (`a_launched_browser_opens_no_devtools_port`) checks the OS socket table for the Chrome pid. On
  Windows the pipe handles are inherited, and their values are passed with
  `--remote-debugging-io-pipes=<read>,<write>`. On macOS a `/bin/sh` `exec` puts them on fds 3 and 4.
  On Windows, any process the service starts while the two handles are inheritable inherits them too;
  one that outlived Chrome would hold its pipe open, so a crash would go unseen until it exited. Every
  spawn in the service at runtime (a launch, a sign-in provider, the owner's Chrome when a closed
  profile is opened) holds `phantab_cdp::spawn_guard`, so none lands in that moment (review of R13,
  2026-11-05; the owner's Chrome was added by the audit of 2026-11-13, with
  `the_owners_chrome_is_started_under_the_spawn_guard`). The shared Chrome was
  never affected, since it is reached through the extension. A port is still used where a caller asks
  for one: `connect`, and lanes 4 and 6, which start their own test Chrome.
- **R14 Local denial of service on the loopback service.** The HTTP service caps bodies, and a
  connection's headers must arrive within 30 s (`service::HEADER_READ_TIMEOUT`, set on both listeners;
  it is also hyper's default once a timer is set, checked against hyper 1.12, 2026-11-05). On a connection that has carried a valid `/rpc` token, a request's headers
  may take up to 120 s to arrive instead (`service::KEPT_IDLE`), so a client can keep it idle between
  calls; every other connection keeps 30 s, the remote view's always (it never carries the token).
  *L1: `only_a_valid_token_earns_the_kept_wait` runs the real server in paused time, and
  `a_kept_connection_still_checks_every_request` shows that on a kept connection a missing or wrong
  token is still refused and a stalled body is still cut at 10 s.* A body the
  service reads must arrive within 10 s, and `/viewer` reads none for a key that views no handoff on
  the listener it came in on. Both hold on the local listener and on the remote view's (L3,
  2026-11-05). The number of connections is not capped, and a viewer token's `frame`
  requests are not rate-limited. A cap would hand the same local process a way to lock real clients
  out. A local process can tie the service up; it gains no access.
- **R15 A runtime folder that was open before phantab restricted it.** Narrowed 2026-11-05 to folders
  that already existed. A runtime folder, or its `bin`, that phantab creates (install, service start, or
  the client starting the service) is owner-only from the create call on: Windows `CreateDirectoryW`
  gets the protected DACL of SR-10, so nothing is inherited; macOS `mkdir` gets mode `0700`. No other
  account ever had a way in, so nothing can be planted and no handle opened. Still open: a folder that
  already existed when `install --runtime <dir>` names it, under a folder other accounts can write to,
  is restricted afterwards. phantab then walks it and refuses any entry another account owns, any
  link, and (macOS) any file with a second name, a hard link another account may make even to this
  user's own files, so a planted file such as a `config.json` naming a sign-in provider is refused; but a handle
  another account opened while it was open keeps its access, and no restrict can take that back. The
  parent folders phantab creates on the way get what they inherit; they hold nothing of phantab's
  (security review, 2026-11-04). The default runtime, under the user's own profile, is not affected.
- **R16 Same-user reads of the Bitwarden session.** DPAPI user scope opens for any program running as
  the owner, and such a program can run `bw` with the key and phantab's data folder: the whole vault,
  until `disconnect` or `bw lock`. On macOS the Keychain asks before a program other than the one that
  stored the item reads it. The pin (SR-64) does not change this: a program that can open the store
  can write a record pinned to its own `bw`. On Windows the pin is therefore no boundary against
  same-user code at all: it stops only a swap made through `config.json` or the files alone, and
  `connect`'s confirmation shows the owner which `bw` they pin. Such a program can also answer that
  confirmation itself, by driving a pseudo-terminal (`script` on macOS, a ConPTY on Windows) or sending
  keys to a console; it still needs the master password, which only the owner types. On macOS it
  holds against a swap made before the check, and fully only once phantab is signed with the hardened
  runtime (sec-creds-2(b), open): until then `DYLD_INSERT_LIBRARIES` loads same-user code into phantab
  past any pin. The modules `bw.js` loads (`node_modules`) are never pinned. Part of R1.
- **R17 Vault data in plain memory during a call.** `bw` decrypts the vault in its own (Node) process.
  `bw list items` prints every candidate login for the base domain, passwords included; phantab wipes
  its copy of those bytes and of the parsed JSON, but serde_json's and the OS pipe's intermediate
  buffers are not wiped. phantab hands the session key from its zeroized owner straight to the
  command, with no copy of its own; `std::process::Command`'s copy and the environment block it builds
  are not wiped: in the service, every `bw` call leaves one on the heap until it is reused. Accepted
  (a deliberate choice): Bitwarden's own CLI holds `BW_SESSION` in its environment the same way.
  Phase 2 (`docs/BITWARDEN.md`) would decrypt only the chosen item.
- **R18 The master password in a child's environment.** During `connect`, a same-user process can read
  the `bw unlock` child's environment. phantab passes the password from its zeroized buffer with no
  copy of its own; `std::process::Command`'s copy and the block it builds are not wiped; `connect` is
  a short-lived process. Part of R1.
- **R19 A posted link, while its check is live.** The agent posts a verification link in its chat.
  Anyone who can read that chat and reach the owner's route within the check's life (at most 15
  minutes) can drive that one page through the viewer. The route's identity check (SR-70) closes this
  for anyone not signed in as the owner.
- **R20 Same-user resets of the sign-in guard.** The stops and send limits of SR-46 live in the guard
  file, which the owner's account can write. `sign-in-clear` asks for the host typed back at a
  console, which a plain non-interactive shell cannot do; but a process running as the owner, an
  agent's included, can answer that prompt through a pseudo-terminal or sent keys, or delete or
  rewrite the file, and with it every stop and limit (security review, 2026-11-05). Holding the guard state in the service, with the
  file as its record, is a follow-up. Part of R1.
  The built-in source's ask-first approvals (SR-66) are the same: plain entries in `sign-in-policy.json`, which
  a program running as the owner, an agent with file access included, can write for itself (security
  audit, 2026-11).
- **R21 A same-user swap under a macOS test build.** A test build's Keychain calls use a scratch
  keychain, and the guard (SR-62) is the only thing that keeps them off the owner's: while they are
  logged in their login keychain is unlocked, and securityd then accepts any password, so the scratch
  keychain's own password stops nothing. The guard checks the path, not the file opened; a same-user
  process that swaps the path for a link to the login keychain between the check and the call is not
  stopped, and nothing can pin the file (the open is lazy, and the Security framework rewrites a
  keychain by a temporary file and a rename). It reaches only the test-only service names
  (`dev.phantab.test.*`), never `dev.phantab.bitwarden`, and needs a racer during a test run. Part of
  R1.
- **R22 A script in the owner's page (`devTools` on).** `browser_evaluate` gives an agent what the
  page's own scripts have: every cookie that is not httpOnly, through `document.cookie`, the page's
  storage, what the owner's fields hold, and the site's API as the owner. A response body
  `browser_network` returns is whatever the site sent, tokens included. With the setting on, an
  injected agent can read or use all of that; only the agent's own guardrails hold it back, and
  phantab's `light` and `full`, which ask before each script. The setting is off by default (SR-90).
  The passwords phantab itself fills stay out of a script's reach, by SR-90's rule that the two never
  share a page. What stays out of sight: a script can change what a site keeps for its other pages
  (its storage, or a worker the site itself serves), which phantab does not see, so a fresh page of
  the same site is no guarantee against a site that runs what it finds in its own storage. Phantab
  cannot tell which tab opened which, so a window a marked page opened, attached later with
  `browser_attach`, is not marked. And the marks are in the service's memory: a restarted service
  forgets which tabs a script ran on.
- **R23 What a trace shows (`devTools` on).** A saved trace holds the URLs, query strings included,
  timings and script names of everything the page loaded and ran while it was recording, and Chrome's
  description of the machine. A URL can carry a token a site puts in it; SR-45's redaction catches the
  patterns it knows, not every one. The file is written where the agent asks (SR-88), so it is as
  private as that folder. No header, cookie or screenshot is in it (SR-91).
- **R24 A release from anyone who can push a tag.** The build attestation names the workflow file's
  path at the release's tag, not what that file says. Anyone with push access to the repository, or a
  stolen token allowed to write contents and workflows, can push a `v*` tag whose `release.yml` was
  changed, get a valid attestation from it, and publish the draft. With `phantab update` on a schedule,
  such a release reaches every install that follows the repository within a day, not at the next manual
  update. What narrows it is on GitHub, not in phantab: few people with push access, a ruleset that lets
  only admins and the dedicated publisher create `v*` tags, and reviewing changes to what builds
  them (SR-54, T101). Only admins may move or delete them. The [automatic release procedure](AUTOMATIC-RELEASES.md)
  restricts the key to the main environment, requires owner review for workflow and script changes,
  verifies the version PR tree and both CI jobs, then checks the tagged run, exact signer and
  source digest, asset hashes and draft before publication. Completion events and approval comments
  pass through a read-only job first. It checks the source and returns only a fixed signal to the
  publisher. Neither job checks out the triggering PR or executes its code or artifacts. Both use
  the protected main revision and independently validate the event. A compromised maintainer or app key
  remains a release authority. GitHub does not atomically bind asset verification to publication.
  Keep writers few, pause on conflicts and revoke a compromised key immediately. See
  `scripts/release-policy.test.mjs` for negative cases. Forks need their own controls.
- **R25 What a screenshot mask leaves showing.** A mask hides the boxes of what its selectors match
  (SR-95). The same value elsewhere on the page, in a closed shadow root, in a frame that is not in
  the picture's area, or drawn by a page that changes what it draws between phantab's measurements
  and Chrome's capture in a way the watcher does not see (a canvas, a page written to defeat it) can
  be pictured, and so can a frame Chrome hands back from before the page drew its current layout
  despite the frames SR-95 waits for (a Chrome bug). Choosing selectors that match every place a value shows is the caller's part; a page
  built against the checks is outside what a mask promises.
- **R26 Which accounts a site has.** An agent that opens a site can learn the usernames the built-in
  Bitwarden source holds for it, and which have a passkey (SR-67). An injected agent can pass them on, as
  it can anything on a page the owner is signed in to. It gets no password, code or key, and must open
  each site to ask about it.

## Out of scope

- Administrators, SYSTEM, root, the kernel and physical access.
- Bugs in Chrome itself, including sandbox escapes and `chrome.debugger` permission checks.
- The provider's own vault and its unlock flow. phantab bounds only what it accepts from it. For the
  built-in Bitwarden source: the `bw` program itself, Bitwarden's servers and the vault's encryption.
- The security of the websites the agent visits.
- Network attackers. phantab opens no network listener beyond loopback; page traffic is Chrome's.
  The route the owner puts in front of the remote view (for example Tailscale) is theirs;
  phantab checks what it forwards (SR-70).
- A same-user process killing the service or its windows (denial of service).
- The agent's model and its harness, apart from what crosses the MCP boundary.
