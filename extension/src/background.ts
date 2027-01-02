// phantab bridge: relays the local phantab service's requests to
// chrome.debugger/tabs/windows in this profile. The native host (the phantab binary
// in host mode) pipes these messages to the service; nothing here is reachable
// from web pages.
import { CDP_METHODS, DEVTOOLS_EVENTS, DEVTOOLS_METHODS } from './cdp-methods.js';
import { lookQuiet } from './look-quiet.js';
import { lookFor } from './look-for.js';

const HOST = 'dev.phantab.bridge';
const PROTOCOL = 1; // the service's bridge protocol (docs/ARCHITECTURE.md, Names and constants)
// The version this code was built as: manifest.json's, a test checks they match. Chrome can keep running
// an older copy of this worker after the files change, even across its restarts: getManifest() then names
// a newer version than the code that runs (Chrome 158 ran the code of 0.6.2 under a manifest of 0.6.5).
// The hello names this too, and the service compares it, never getManifest(), so stale code shows itself.
const CODE_VERSION = '0.6.30';
const instance = crypto.randomUUID();
// tabId -> a token for that attach. cleanup detaches only the attachments that existed when it began: a
// tab Chrome detached meanwhile and the next service attached again has a new token, and is the new one's.
const attached = new Map<number, number>();
let attaches = 0;
// A session of the extension's own, never the service's (SR-22), on a tab in a hidden window. Most are kept
// for that window's close: a tab attached just to close it (a popup), a dropped service's tab in a window its
// cleanup closes, and an agent's tab the badge took away while its window was closing. The other is a new
// tab's, while clickedOutside reads how it was opened. `windowId` is that window, once known. The badge counts
// it, the service cannot use it (ownTab), and it ends with its tab or with the window's close (letGo). The
// object is its token.
interface Hold { windowId?: number }
const temporary = new Map<number, Hold>();
const casting = new Set<number>(); // hidden agent tabs kept rendering by keepRendering
// Tabs a live view watches (liveCast, SR-101): their screencast runs at view size, and its frames go to the
// service, which acks each one it takes. Every way a tab stops being the service's ends it, as `casting`.
const liveCasting = new Set<number>();
// keepRendering's screencast: tiny, every 60th frame, each frame acked here and never forwarded.
const KEEP_RENDERING = { format: 'jpeg', quality: 1, maxWidth: 32, maxHeight: 32, everyNthFrame: 60 } as const;
// Starts the tab's screencast in place of any it has. Chrome 153 and later refuse a start over a running one
// ("Screencast is already active"), and a started one sends a picture at once, though the page holds still.
// Both go in one turn: with a wait between them another op's stop or start would land there.
const startCast = (tabId: number, params: object) => Promise.all([
  chrome.debugger.sendCommand({ tabId }, 'Page.stopScreencast'),
  chrome.debugger.sendCommand({ tabId }, 'Page.startScreencast', params),
]);
// That screencast makes Chrome draw a hidden page at the screen's full rate: an animated one took about 30%
// of a core for as long as it was open (Windows, 144 Hz), though nobody saw a frame. So it runs only while
// the page is used, and stops REST_AFTER after the last command to it was answered. Focus emulation stays on,
// so a resting page still reads `visible`, gets no visibilitychange and keeps its timers; it only draws one
// to eight frames a second. That takes a Chrome that knows the window is hidden, which the service sees to
// (`tell_due` in crates/phantab-window/src/win32.rs). A screenshot of a page that does not draw hangs, so the
// next command to the tab starts the screencast again first (`use`). A call that waits on the page without
// sending it anything says so meanwhile (`used`), and a trace keeps the page drawing: it records that.
const REST_AFTER = 3000;
// Chrome may never answer a command whose child session ended under it, so one stops counting as use after
// this long. The service gives up on a command after 30 s.
const COMMAND_MAX = 60000;
const resting = new Set<number>(); // tabs of `casting` whose screencast is stopped
interface Use { running: number; timer?: ReturnType<typeof setTimeout> }
const uses = new Map<number, Use>(); // the tabs of `casting`: their unanswered commands, else their rest timer
function restLater(tabId: number): void {
  const u = uses.get(tabId);
  if (!u) return;
  clearTimeout(u.timer);
  if (u.running > 0 || recording.get(tabId)?.has('trace')) return;
  u.timer = setTimeout(() => {
    // A live view's screencast is not this one; its end asks again (liveCastStop).
    // One already resting is stopped once more: a wake counts as failed when only its stop did.
    if (uses.get(tabId) !== u || liveCasting.has(tabId)) return;
    resting.add(tabId);
    chrome.debugger.sendCommand({ tabId }, 'Page.stopScreencast').catch(() => {});
  }, REST_AFTER);
}
// The tab is kept rendering from now on (keepRendering), or no longer (every way it stops being the service's).
function keepCasting(tabId: number): void {
  casting.add(tabId); resting.delete(tabId);
  if (!uses.has(tabId)) uses.set(tabId, { running: 0 });
  restLater(tabId);
}
function endCasting(tabId: number): void {
  clearTimeout(uses.get(tabId)?.timer);
  uses.delete(tabId); casting.delete(tabId); resting.delete(tabId);
}
// Sends a command to the tab, awake until it is answered. The screencast's start goes out in the same turn,
// before the command, and is not waited for: Chrome takes a tab's commands in order, so no call is slower.
async function use<T>(tabId: number, command: () => Promise<T>): Promise<T> {
  const u = uses.get(tabId);
  if (!u) return command();
  clearTimeout(u.timer);
  u.running++;
  // A start that failed leaves the tab resting, so the next command tries again.
  if (resting.delete(tabId) && !liveCasting.has(tabId)) startCast(tabId, KEEP_RENDERING).catch(() => { if (uses.get(tabId) === u) resting.add(tabId); });
  let counted = true;
  const over = () => {
    if (!counted) return;
    counted = false;
    clearTimeout(limit);
    u.running--;
    if (uses.get(tabId) === u) restLater(tabId);
  };
  const limit = setTimeout(over, COMMAND_MAX);
  try { return await command(); } finally { over(); }
}
// A service handing its pages to the next one (docs/ARCHITECTURE.md, Handover). Until `handoverUntil`
// (Date.now() ms, at most HANDOVER_MAX after the `handover` op) a dropped link is not cleaned up: the tabs
// it held stay attached and their hidden windows stay open, for the next service to adopt (`handedOver`).
// That service's `handoverDone`, or the deadline, ends it: what no service took back is cleaned up then.
// chrome.storage.local keeps the deadline and the tabs, so a worker that restarts meanwhile waits too.
const HANDOVER_MAX = 60000;
let handoverUntil = 0;
let handoverTimer: ReturnType<typeof setTimeout> | null = null;
const handedOver = new Set<number>();
// The tabs the current link attached or adopted: what a handover's end keeps.
const fresh = new Set<number>();
// Tabs the service detached to hand them to the owner (`detach` with `handed`, THREAT-MODEL SR-69): only
// these can be read by lookQuiet. A tab leaves the set when it is attached again or closed.
const handed = new Set<number>();

interface ForeignFrame { id: string; url: string | null; at: number }
// Chrome detaches every debugger from a tab that shows another extension's page
// (a password manager's autofill menu) and reports only target_closed; the
// last such frame per tab is kept so the detach can name it.
const foreign = new Map<number, ForeignFrame>();
let port: chrome.runtime.Port | null = null, timer: ReturnType<typeof setTimeout> | null = null, delay = 1000;
// When the current port was welcomed (Date.now()), else null. A welcomed link that stayed up STABLE_LINK
// was working: when it drops (a service restart, say) one retry comes after FAST_RETRY, then the usual
// backoff from `delay` (perf-ops-6). One that drops sooner keeps the 1 s, 2 s, ... backoff, so a link
// that keeps dropping is never retried more often than before.
let welcomedAt: number | null = null;

// The packaged guide can ask only whether this worker has a welcomed local connection.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (message === 'bridge-status' && sender.id === chrome.runtime.id &&
      sender.url === chrome.runtime.getURL('guide.html')) reply(port !== null && welcomedAt !== null);
});
const STABLE_LINK = 10000, FAST_RETRY = 100;
// The CDP events the service reads, from its welcome (perf-data-3: phantab_cdp::EVENTS). Only these are
// forwarded; null (no welcome yet, or a service that predates the list) forwards every event. Only a
// port's first welcome sets it: a later one on the same connection changes nothing.
let forwarded: ReadonlySet<string> | null = null;
const welcomed = new WeakSet<chrome.runtime.Port>();
// THREAT-MODEL SR-90: whether this port's first welcome declared `devTools`. Without it the developer-tools
// commands are refused and their events never forwarded. `recording` holds each tab whose console
// (`Log.enable`) or network (`Network.enable`) recording the service started on its own target; only
// those tabs' developer-tools events cross, so a page never asked about sends what it sent before.
// SR-91: a trace (`Tracing.start`) is a recording too, ended by its `Tracing.tracingComplete`, whose
// stream handle `streams` keeps: `IO.read` and `IO.close` reach only that stream, on that tab.
let devTools = false;
type Recorded = 'console' | 'network' | 'trace';
const recording = new Map<number, Set<Recorded>>();
const streams = new Map<number, string>();
const recordedBy: Record<string, Recorded> = { 'Log.enable': 'console', 'Network.enable': 'network', 'Tracing.start': 'trace' };
/** The recording a developer-tools event belongs to: the trace's, the network's, or the console's. */
const recordingOf = (method: string): Recorded =>
  method.startsWith('Tracing.') ? 'trace' : method.startsWith('Network.') ? 'network' : 'console';
function stopRecording(tabId?: number): void {
  if (tabId === undefined) { recording.clear(); streams.clear(); } else { recording.delete(tabId); streams.delete(tabId); }
}
// The Chrome profile folder this copy was installed for, from the profile.json phantab install writes beside
// an extra profile's copy (`runtime/extension-profiles/<folder>/extension/`); the usual profile's copy has none. The
// hello names it, and the service checks that this profile lists exactly that folder (THREAT-MODEL SR-76).
// Nothing connects before it is read (`started`): a hello without it would claim the usual profile.
let profile: string | undefined;
let started = false;
async function readProfile(): Promise<void> {
  const found = await fetch(chrome.runtime.getURL('profile.json'))
    .then(r => (r.ok ? r.json() as Promise<unknown> : null))
    .catch(() => null) as { profile?: unknown } | null;
  if (typeof found?.profile === 'string' && found.profile) profile = found.profile;
}

/** The guard `clearForeignFrames` leaves in each frame's isolated world. */
interface ForeignFrameGuard {
  removed: string[];
  /** Frames found but not out yet: see `clearForeignFrames`. */
  leaving: Map<Element, Promise<void>>;
  scan(el: Element): void;
  watch(root: Node): void;
  stop(): void;
}
declare global {
  var phantabForeignFrames: ForeignFrameGuard | undefined;
}

/** Arguments of a bridge op. The service is the only sender and shapes them per op. */
interface Args {
  tabId: number;
  windowId: number;
  sessionId?: string;
  method: string;
  params?: Record<string, unknown>;
  url?: string;
  ms?: number; // handover
  quality?: number; // liveCast
  maxWidth?: number;
  maxHeight?: number;
  frame?: number; // liveCastAck: the screencast frame's sessionId
  left?: number;
  top?: number;
  width?: number;
  height?: number;
  shown?: boolean;
  state?: string;
  accept?: boolean;
  promptText?: string;
  handed?: boolean;
  window?: boolean;
  origin?: unknown; // lookFor, checked there
  phrases?: unknown;
}
interface ServiceMessage { welcome?: unknown; events?: unknown; devTools?: unknown; refused?: unknown; id?: unknown; op?: string; args?: Args }
/** The CDP event params this worker reads itself; everything else is passed through untouched. */
interface CdpParams {
  stack?: { callFrames?: { url?: string }[] };
  url?: string;
  sessionId?: number;
  type?: string;
  stream?: string;
}
type AgentWindows = Record<string, boolean>;

// Agent windows this extension created: {windowId: shown}. Session storage
// survives worker restarts but not a browser restart.
// Kept in memory too, so a dialog in a hidden window is answered without a storage read (answerHiddenDialog).
// One storage read fills both this and minimizedKnown.
let known: AgentWindows | null = null;
// The agent's answer for a hidden tab's next dialog (answerNextDialog): used once, by the next dialog
// answerHiddenDialog answers in that tab, then the usual answers again. Dropped when the tab detaches or
// its window is shown, as the owner answers dialogs there.
const nextAnswers = new Map<number, { accept: boolean; promptText?: string }>();
let minimizedKnown: number[] | null = null;
async function loadSession(): Promise<void> {
  if (known && minimizedKnown) return;
  const stored = await chrome.storage.session.get(['windows', 'minimized']);
  known ??= (stored.windows as AgentWindows | undefined) || {};
  minimizedKnown ??= (stored.minimized as number[] | undefined) || [];
}
async function agentWindows(): Promise<AgentWindows> {
  await loadSession();
  return { ...known! };
}
async function saveAgentWindows(windows: AgentWindows): Promise<void> {
  known = { ...windows };
  await chrome.storage.session.set({ windows });
}
async function setAgentWindow(id: number, shown?: boolean): Promise<void> {
  const windows = await agentWindows();
  if (shown === undefined) delete windows[id]; else windows[id] = shown;
  await saveAgentWindows(windows);
}
// Agent windows the service hid by minimizing them (macOS, docs/MAC.md), in session storage like `windows`.
// Chrome restores the window a new tab lands in (a popup, a link to a new tab), which would put a hidden
// agent window on the owner's screen; such a window is minimized again (keepMinimized). Windows hides its
// agent windows through the OS and never minimizes them, so nothing there is recorded.
async function minimizedWindows(): Promise<Set<number>> {
  await loadSession();
  return new Set(minimizedKnown!);
}
async function setMinimized(id: number, on: boolean): Promise<void> {
  const ids = await minimizedWindows();
  if (ids.has(id) === on) return;
  if (on) ids.add(id); else ids.delete(id);
  minimizedKnown = [...ids];
  await chrome.storage.session.set({ minimized: minimizedKnown });
}
// For 2 s after a minimized agent window is made, a tab lands in it or a dialog in it is answered, minimizes
// it again whenever it reads otherwise, each time waiting until the minimize has settled. Stops at once if
// the service shows the window. One watch per window: a second call only extends the running one.
// The watch ends only on a read of minimized: on the 3-core macOS ci runner (lane 4) a hidden window did not
// stay minimized after a "Leave site?", likely a restore that landed after the watch or a minimize Chrome
// dropped (inferred: the run logged no window states). So a minimize that has not settled is asked for
// again, for at most 8 s past the end.
const watching = new Map<number, number>(); // windowId -> when its watch ends
async function keepMinimized(windowId: number): Promise<void> {
  const end = Date.now() + 2000;
  if (watching.has(windowId)) { watching.set(windowId, Math.max(end, watching.get(windowId)!)); return; }
  watching.set(windowId, end);
  try {
    while ((await minimizedWindows()).has(windowId)) {
      const { state } = await chrome.windows.get(windowId);
      // Checked again with no await before the update, so a show that came in meanwhile is never undone.
      if (!minimizedKnown!.includes(windowId)) return;
      if (state !== 'minimized') {
        await chrome.windows.update(windowId, { state: 'minimized' });
        if (await settledState(windowId, 'minimized') !== 'minimized' && Date.now() >= watching.get(windowId)! + 8000) return;
        continue; // read again: the watch ends only on a read of minimized
      }
      if (Date.now() >= watching.get(windowId)!) return;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
  } finally {
    watching.delete(windowId);
  }
}
// A dropped service forgets its pages: detach (or the next attach fails with
// "Another debugger is already attached") and close the hidden windows it left, through closeHiddenWindow.
// cleanup never detaches a tab of a hidden window it closes, not even after the wait: that close owns its
// tabs, Chrome ends their sessions when the tabs close, and the close detaches any left when it ends (letGo). A session cut short left the close's fallback,
// chrome.windows.remove, to raise a "Leave site?" that nobody answered (lane 4), and a stalled CDP (macOS
// minimize, docs/MAC.md) can hold a close past any wait here. chrome.windows.remove can answer before its
// dialog opens, so a detach even after the close returned could be too early. For the same reason a
// hidden window's record stays until the window is gone (windows.onRemoved), so answerHiddenDialog still
// answers there; those tabs are held for the close (Hold), no longer the service's. The other tabs are
// detached first, before any wait, so a service that reconnects within it can attach them again. Worker
// start (connect) waits at most 2 s for the closes; one still running goes on by itself, bounded by
// closeHiddenWindow's own deadlines. Only the attachments that existed when cleanup began are touched
// (their tokens), so a service that connects meanwhile keeps its own.
async function cleanup(keep: ReadonlySet<number> = new Set()): Promise<void> {
  const stale = new Map(attached);
  let hidden = Object.entries(await agentWindows()).filter(([, shown]) => !shown).map(([id]) => Number(id));
  const owned = new Map<number, number>(); // tab -> its hidden window
  if (hidden.length) for (const t of await chrome.tabs.query({})) if (hidden.includes(t.windowId)) owned.set(t.id!, t.windowId);
  // A handover's end keeps what the next service took back: its tabs and the hidden windows they are in.
  const kept = new Set([...keep].map(t => owned.get(t)).filter((w): w is number => w !== undefined));
  hidden = hidden.filter(id => !kept.has(id));
  for (const [tabId, token] of stale) {
    if (keep.has(tabId)) continue;
    if (attached.get(tabId) !== token) continue; // no longer this attach: the next service's
    attached.delete(tabId);
    endCasting(tabId); liveCasting.delete(tabId);
    const windowId = owned.get(tabId);
    if (windowId !== undefined) temporary.set(tabId, { windowId }); // its window's close owns it
    else chrome.debugger.detach({ tabId }).catch(() => {});
  }
  showWorking();
  if (hidden.length) await within(Promise.allSettled(hidden.map(id => closeHiddenWindow(id))), 2000);
  const gone: number[] = [];
  for (const id of hidden) if (!await chrome.windows.get(id).then(() => true, () => false)) gone.push(id);
  // Read again: a service that connected during the wait may have recorded windows of its own.
  const windows = await agentWindows();
  for (const id of gone) delete windows[id];
  await saveAgentWindows(windows);
}
// What `p` gives within `ms`, else `late`. A rejection of `p` within it still rejects.
async function timed<T>(p: Promise<T>, ms: number, late: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([p, new Promise<T>(resolve => { timer = setTimeout(resolve, Math.max(0, ms), late); })]);
  } finally {
    clearTimeout(timer);
  }
}
// Whether `p` settled within `ms`. A rejection of `p` within it still rejects.
const within = (p: Promise<unknown>, ms: number): Promise<boolean> => timed(p.then(() => true), ms, false);

// Hidden agent windows make no sound: media a page plays there would come from nowhere the owner can see.
// A shown window has its sound back. Muting is not visible to the page.
async function hush(tabId: number, muted: boolean): Promise<void> { await chrome.tabs.update(tabId, { muted }); }
function post(message: object): void { try { port?.postMessage(message); } catch {} }
// The owner's sign that agents are working, with or without Chrome's debugging bar (extension/README.md).
function showWorking(): void {
  const working = attached.size + temporary.size > 0;
  chrome.action.setBadgeText({ text: working ? 'PT' : '' }).catch(() => {});
  chrome.action.setTitle({ title: working ? 'phantab: agents working, click to stop' : 'phantab bridge: no agent working' }).catch(() => {});
}
function retry(fast = false): void {
  if (port || timer) return;
  // Stays under the 30 s idle termination; chrome.alarms is the backstop when a timer dies with the worker.
  timer = setTimeout(() => { timer = null; connect(); }, fast ? FAST_RETRY : delay);
  if (!fast) delay = Math.min(delay * 2, 20000);
}
function connect(): void {
  if (port || !started) return;
  clearTimeout(timer ?? undefined); timer = null;
  let p: chrome.runtime.Port;
  try { p = chrome.runtime.connectNative(HOST); } catch { retry(); return; }
  port = p; forwarded = null; welcomedAt = null; devTools = false; stopRecording(); fresh.clear();
  p.onMessage.addListener((message: ServiceMessage) => receive(p, message));
  p.onDisconnect.addListener(() => {
    // Reading lastError marks it checked, so Chrome logs no "Unchecked runtime.lastError" for a host that is missing or exits.
    void chrome.runtime.lastError;
    if (port !== p) return;
    const stable = welcomedAt !== null && Date.now() - welcomedAt >= STABLE_LINK;
    port = null; forwarded = null; welcomedAt = null; devTools = false; stopRecording();
    if (handoverUntil > Date.now()) { keepForHandover().catch(() => {}); retry(true); return; }
    cleanup().catch(() => {}); retry(stable);
  });
  p.postMessage({ hello: { version: chrome.runtime.getManifest().version, code: CODE_VERSION, protocol: PROTOCOL, instance, ...(profile ? { profile } : {}) } });
}

// The link dropped inside a handover: every tab it held waits for the next service.
async function keepForHandover(): Promise<void> {
  for (const tabId of attached.keys()) handedOver.add(tabId);
  await chrome.storage.local.set({ handover: { until: handoverUntil, tabs: [...handedOver] } });
  armHandover();
}
function armHandover(): void {
  clearTimeout(handoverTimer ?? undefined);
  handoverTimer = setTimeout(() => { handoverTimer = null; endHandover().catch(() => {}); }, Math.max(0, handoverUntil - Date.now()));
}
// A handover is over (`handoverDone`, or its deadline): the tabs the current link did not take back are
// cleaned up as after any dropped link, and those a restarted worker no longer listed are detached too.
async function endHandover(): Promise<void> {
  clearTimeout(handoverTimer ?? undefined); handoverTimer = null;
  if (!handoverUntil) return;
  const keep = port ? new Set(fresh) : new Set<number>();
  const left = [...handedOver].filter(t => !keep.has(t) && !attached.has(t));
  handoverUntil = 0; handedOver.clear();
  await chrome.storage.local.remove('handover');
  for (const tabId of left) chrome.debugger.detach({ tabId }).catch(() => {});
  await cleanup(keep);
}
// A fresh worker inside a handover waits for it; else the windows an earlier worker recorded are orphans.
async function startCleanup(): Promise<void> {
  const saved = (await chrome.storage.local.get('handover')).handover as { until?: unknown; tabs?: unknown } | undefined;
  if (saved && typeof saved.until === 'number' && saved.until > Date.now()) {
    handoverUntil = Math.min(saved.until, Date.now() + HANDOVER_MAX);
    if (Array.isArray(saved.tabs)) for (const t of saved.tabs) if (Number.isInteger(t)) handedOver.add(t as number);
    armHandover();
    return;
  }
  if (saved) await chrome.storage.local.remove('handover');
  await cleanup();
}
async function normalWindow(): Promise<number | undefined> {
  const agents = await agentWindows();
  const usable = (w: chrome.windows.Window | null | undefined): w is chrome.windows.Window =>
    !!w && w.type === 'normal' && !w.incognito && !(String(w.id) in agents);
  const last = await chrome.windows.getLastFocused({ windowTypes: ['normal'] }).catch(() => null);
  if (usable(last)) return last.id;
  // Chrome's last focused can be a hidden agent window (clickedOutside): then the owner's own last one.
  const all = (await chrome.windows.getAll({ windowTypes: ['normal'] })).filter(usable);
  const { ownerWindow } = await chrome.storage.session.get('ownerWindow');
  return (all.find(w => w.id === ownerWindow) ?? all.find(w => w.state !== 'minimized') ?? all[0])?.id;
}
// The owner's window they used last, in session storage like `windows`: what normalWindow falls back on.
chrome.windows.onFocusChanged.addListener(id => { rememberOwnerWindow(id).catch(() => {}); });
async function rememberOwnerWindow(id: number): Promise<void> {
  if (id === chrome.windows.WINDOW_ID_NONE || String(id) in await agentWindows()) return;
  const w = await chrome.windows.get(id);
  if (w.type === 'normal' && !w.incognito) await chrome.storage.session.set({ ownerWindow: id });
}
const WINDOW_STATES = new Set<string>(['normal', 'maximized', 'minimized']);
// A state change finishes after chrome.windows.update resolves (macOS animates it), so the state is read
// back until it matches: at most 2 s, every 50 ms. The last state read is the answer either way.
async function settledState(windowId: number, want: string): Promise<string | undefined> {
  const deadline = Date.now() + 2000;
  for (;;) {
    const { state } = await chrome.windows.get(windowId);
    if (state === want || Date.now() >= deadline) return state;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
}
// chrome.windows.remove runs each page's beforeunload, and on macOS Chrome restores a minimized window to
// draw its "Leave site?" (docs/MAC.md). CDP's Target.closeTarget closes a page without running it (macOS
// control, Chrome 156: the window stayed minimized and no dialog opened). Chrome takes it from an extension
// only for the tab it is sent to ("Not allowed" for another tab's target), so a tab this extension is not
// attached to, such as a popup, is attached for its close (`temporary`), with the Page domain on. The
// window's tabs are closed in parallel. A tab no debugger may attach to, one whose close was refused, or
// one still there 2 s after its close was sent goes with the window through chrome.windows.remove, which
// may still ask, unless the window was shown meanwhile: then it is the owner's, and is left open (no close
// is sent to it either once its record reads shown). Every
// session is kept through that fallback, so answerHiddenDialog answers there (the service turned the Page
// domain on in the agent's tab); the tab's close ends it. The sessions held for the close (Hold) are
// detached when it ends: at once when no fallback follows or it fails, else once the window is gone, at
// most 10 s later. A
// close that has not replied in 2 s (CDP stalls around a macOS minimize) counts as sent: the page may
// still go by itself. Every step is bounded: a Page.enable and a close's reply are each waited for 2 s at
// most and no close is sent after 4 s, the tabs then get 2 s to go, and chrome.windows.remove 2 s more:
// about 8 s in all, under the service's 15 s for an op (bridge.rs). A tab list or target list that cannot
// be read leaves the window to the fallback.
// One close per window: a second caller (a cleanup after another, closeTab during one) gets the first's
// close. After a fallback the window stays claimed until it is gone, at most 10 s: chrome.windows.remove
// resolves before its "Leave site?" is answered, and a second close then would find the popup's session
// taken and could only raise a dialog of its own.
const closingWindows = new Map<number, Promise<void>>();
interface Claim { over: boolean } // whether a window's close has ended
function closeHiddenWindow(windowId: number): Promise<void> {
  const running = closingWindows.get(windowId);
  if (running) return running;
  const claim: Claim = { over: false };
  const close = closeQuietly(windowId, claim);
  const done = close.then(() => {});
  closingWindows.set(windowId, done);
  const release = () => {
    claim.over = true;
    if (closingWindows.get(windowId) === done) closingWindows.delete(windowId);
    letGo(windowId);
  };
  close.then(fellBack => fellBack ? windowGone(windowId, 10000) : undefined).finally(release).catch(() => {});
  return done;
}
const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const windowOpen = (windowId: number) => chrome.windows.get(windowId).then(() => true, () => false);
async function windowGone(windowId: number, ms: number): Promise<void> {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline && await windowOpen(windowId)) await pause(50);
}
// Whether the fallback, chrome.windows.remove, ran: the window may then still be asking.
async function closeQuietly(windowId: number, claim: Claim): Promise<boolean> {
  const sentBy = Date.now() + 4000;
  const targets = await timed(chrome.debugger.getTargets().catch(() => []), sentBy - Date.now(), []);
  const tabs = await timed(chrome.tabs.query({ windowId }).catch(() => []), sentBy - Date.now(), []);
  const sent = await Promise.all(tabs.map(({ id: tabId }) => {
    const targetId = targets.find(t => t.tabId === tabId)?.id;
    return tabId !== undefined && targetId !== undefined ? closeTarget(tabId, targetId, windowId, sentBy, claim) : false;
  }));
  const closing = new Set(tabs.filter((_, i) => sent[i]).map(t => t.id));
  const deadline = Date.now() + 2000;
  // The close finishes after the reply. The window goes by itself with its last tab. Without the deadline a
  // close that replied but never landed would hold this loop for good. Tabs that could not be read count
  // as left. A clicked link on its way out (given) is waited for too: the remove below would take it along.
  const read = () => timed<chrome.tabs.Tab[] | undefined>(chrome.tabs.query({ windowId }).catch(() => undefined), deadline - Date.now(), undefined);
  let left = await read();
  while (left?.some(t => closing.has(t.id) || given.has(t.id!)) && Date.now() < deadline) {
    await pause(20);
    left = await read();
  }
  if (left?.length === 0) return false;
  // Only a recorded show is the owner's: a record already gone means the window went, and the remove says so.
  if ((await agentWindows())[windowId] === true) throw Error(`Window ${windowId} was shown while it closed: left open for the owner.`);
  try {
    await within(chrome.windows.remove(windowId), 2000);
  } catch (e) {
    if (await windowOpen(windowId)) throw e;
    return false; // gone: no "Leave site?" can follow
  }
  return true;
}
// Sends tabId's Target.closeTarget by `by`, attaching first if no session is open: whether it was sent and
// not refused. An attach that lands after the window's close ended is cut at once.
async function closeTarget(tabId: number, targetId: string, windowId: number, by: number, claim: Claim): Promise<boolean> {
  let sent = false, refused = false;
  const run = (async () => {
    if (!attached.has(tabId) && !temporary.has(tabId)) {
      const hold: Hold = { windowId };
      const attaching = chrome.debugger.attach({ tabId }, '1.3').then(() => {
        if (claim.over) { chrome.debugger.detach({ tabId }).catch(() => {}); return; }
        temporary.set(tabId, hold);
        showWorking();
      });
      attaching.catch(() => {});
      if (!await within(attaching, by - Date.now())) return;
      // Page.javascriptDialogOpening comes only with the Page domain on, so a "Leave site?" the fallback
      // raises here is answered like any other (answerHiddenDialog). A failed or stalled enable does not
      // hold the close: that only loses the answer to a dialog the close may never raise.
      await within(chrome.debugger.sendCommand({ tabId }, 'Page.enable').catch(() => {}), Math.min(2000, by - Date.now()));
    }
    // Given up on: nothing is sent after `by`, nor to a window shown or a tab given meanwhile, which is the
    // owner's. Read with no await before the send, so a show that came in is never undone. A missing record
    // is not shown.
    if (Date.now() >= by || known?.[windowId] === true || given.has(tabId)) return;
    sent = true;
    // CDP's `success` is deprecated and always true: a refusal is an error.
    const closed = chrome.debugger.sendCommand({ tabId }, 'Target.closeTarget', { targetId }).catch(() => { refused = true; });
    await within(closed, Math.min(2000, by - Date.now()));
  })();
  await within(run.catch(() => {}), by - Date.now());
  return sent && !refused;
}
// Detaches the sessions held for a window's close, once it has ended.
function letGo(windowId: number): void {
  for (const [tabId, hold] of temporary) {
    if (hold.windowId !== windowId) continue;
    temporary.delete(tabId);
    chrome.debugger.detach({ tabId }).catch(() => {});
  }
  showWorking();
}
// A tab held for a window's close is not the service's (SR-22), and is refused like a detached one.
function ownTab(tabId: number): void {
  if (temporary.has(tabId)) throw Error(`Debugger is not attached to the tab with id: ${tabId}.`);
}
const tabInfo = (t: chrome.tabs.Tab) => ({ tabId: t.id, windowId: t.windowId, title: t.title, url: t.url });
const ops: Record<string, (args: Args) => unknown> = {
  ping: () => ({}),
  async attach({ tabId }) {
    await endReading(tabId);
    // A tab handed over is still attached, by this extension, in the old service's session: its domains
    // are enabled (Runtime.enable would announce no context) and its scripts registered. The next service
    // gets a fresh session. An extension's own detach fires no onDetach, so nothing is reported.
    if (handedOver.delete(tabId)) {
      await chrome.debugger.detach({ tabId }).catch(() => {});
      await chrome.debugger.attach({ tabId }, '1.3');
    } else {
      try { await chrome.debugger.attach({ tabId }, '1.3'); } catch (e) {
        // A worker that restarted inside a handover forgot which tabs it held; Chrome detaches only this extension's own.
        if (!(handoverUntil > Date.now() && /already attached/i.test((e as Error | undefined)?.message || ''))) throw e;
        await chrome.debugger.detach({ tabId }).catch(() => { throw e; });
        await chrome.debugger.attach({ tabId }, '1.3');
      }
    }
    attached.set(tabId, ++attaches); fresh.add(tabId); handed.delete(tabId); foreign.delete(tabId); stopRecording(tabId); showWorking(); return {};
  },
  // The service is about to hand its pages to the next one: its link's drop within `ms` is not cleaned up.
  async handover({ ms }) {
    handoverUntil = Date.now() + Math.min(Math.max(Number(ms) || 0, 0), HANDOVER_MAX);
    await chrome.storage.local.set({ handover: { until: handoverUntil, tabs: [] } });
    return {};
  },
  // The next service has taken back what it could; the rest is cleaned up now.
  async handoverDone() { await endHandover(); return {}; },
  async detach({ tabId, handed: toOwner }) { ownTab(tabId); attached.delete(tabId); endCasting(tabId); liveCasting.delete(tabId); stopRecording(tabId); if (toOwner) handed.add(tabId); showWorking(); await chrome.debugger.detach({ tabId }); return {}; },
  // A handed tab's check, read with no debugger attached: what src/look-quiet.js says it reads.
  async lookQuiet({ tabId }) {
    if (!handed.has(tabId)) throw Error(`Tab ${tabId} was not handed to its owner; it is read through the debugger.`);
    const [frame] = await chrome.scripting.executeScript({ target: { tabId }, func: lookQuiet });
    return frame?.result ?? null;
  },
  // A handed tab's wake phrases (`browser_show {wakeOn}`, THREAT-MODEL SR-94): what src/look-for.js says it
  // reads, only on the origin the hand-off was armed on. The service sends no code, only the origin and
  // the phrases, checked again here as it checks them.
  async lookFor({ tabId, origin, phrases }) {
    if (!handed.has(tabId)) throw Error(`Tab ${tabId} was not handed to its owner; it is read through the debugger.`);
    if (typeof origin !== 'string' || !/^https?:\/\//.test(origin) || new URL(origin).origin !== origin) throw Error('lookFor: origin must be an http(s) origin.');
    if (!Array.isArray(phrases) || phrases.length < 1 || phrases.length > 8) throw Error('lookFor: 1 to 8 phrases.');
    for (const p of phrases) if (typeof p !== 'string' || [...p].length < 3 || [...p].length > 100 || /[\u0000-\u001f\u007f]/.test(p)) throw Error('lookFor: each phrase is 3 to 100 characters with no control characters.');
    const [frame] = await chrome.scripting.executeScript({ target: { tabId }, func: lookFor, args: [origin, phrases] });
    return frame?.result ?? null;
  },
  // Only the methods phantab-cdp needs (SR-20): never cookies, storage, network or browser-wide commands.
  // The developer-tools part (SR-90) only on a connection whose welcome declared `devTools`.
  send: async ({ tabId, sessionId, method, params }) => {
    ownTab(tabId);
    const dev = typeof method === 'string' && DEVTOOLS_METHODS.has(method);
    if (typeof method !== 'string' || (!CDP_METHODS.has(method) && !dev)) throw Error('CDP method not allowed: ' + method);
    if (dev && !devTools) throw Error('CDP method not allowed: ' + method + ' (a developer tool; the service did not turn on devTools)');
    // phantab's isolated world never asks for universal access (Chrome's spelling), which would let it read
    // any origin with the owner's cookies.
    const universal = params?.grantUniveralAccess;
    if (universal != null && universal !== false) throw Error('CDP method not allowed: ' + method + ' with grantUniveralAccess');
    // SR-91: a stream read or close only for the tab's own finished trace.
    if (method === 'IO.read' || method === 'IO.close') {
      if (sessionId || !streams.has(tabId) || params?.handle !== streams.get(tabId)) throw Error('CDP method not allowed: ' + method + " (not this tab's trace)");
      if (method === 'IO.close') streams.delete(tabId);
    }
    // A recording starts on the tab's own target only, and is marked before the command so no event it
    // causes is dropped; a failed start unmarks it again.
    const starts = sessionId ? undefined : recordedBy[method];
    if (starts) { if (!recording.has(tabId)) recording.set(tabId, new Set()); recording.get(tabId)!.add(starts); }
    try { return await use(tabId, () => chrome.debugger.sendCommand(sessionId ? { tabId, sessionId } : { tabId }, method, params)); }
    catch (e) { if (starts) { recording.get(tabId)?.delete(starts); restLater(tabId); } throw e; }
  },
  // A window hidden before its first paint stops rendering, and screenshots then hang. A running screencast
  // (tiny, every 60th frame, each acked below) keeps it producing frames while hidden and used (REST_AFTER).
  async keepRendering({ tabId }) {
    ownTab(tabId);
    // A live view's screencast already keeps it rendering; its end puts this one back (liveCastStop).
    // Counted before the wait, so that a live view that ends meanwhile puts it back too.
    keepCasting(tabId);
    try { if (!liveCasting.has(tabId)) await startCast(tabId, KEEP_RENDERING); }
    catch (e) { endCasting(tabId); throw e; }
    return {};
  },
  // A call is waiting on the page and sends it nothing meanwhile: that is use too (REST_AFTER).
  async used({ tabId }) { ownTab(tabId); return use(tabId, async () => ({})); },
  // SR-101: the live view's pictures. The tab's screencast restarts at the view's size, every frame, and its
  // frames go to the service, which acks each one it takes (liveCastAck), so Chrome sends no faster than the
  // service reads. Only the page's own picture: no input, and only for a tab this service attached.
  async liveCast({ tabId, quality, maxWidth, maxHeight }) {
    ownTab(tabId);
    const size = (n: unknown) => Number.isInteger(n) && (n as number) >= 32 && (n as number) <= 4096;
    if (!Number.isInteger(quality) || quality! < 1 || quality! > 100 || !size(maxWidth) || !size(maxHeight)) throw Error('liveCast takes a quality of 1 to 100 and a maxWidth and maxHeight of 32 to 4096.');
    liveCasting.add(tabId);
    try { await startCast(tabId, { format: 'jpeg', quality, maxWidth, maxHeight, everyNthFrame: 1 }); }
    catch (e) {
      liveCasting.delete(tabId);
      // The stop ended the one that keeps a hidden tab rendering.
      if (casting.has(tabId)) { keepCasting(tabId); await startCast(tabId, KEEP_RENDERING).catch(() => {}); }
      throw e;
    }
    return {};
  },
  async liveCastAck({ tabId, frame }) {
    ownTab(tabId);
    if (!Number.isInteger(frame)) throw Error("liveCastAck takes the frame's sessionId as frame.");
    if (liveCasting.has(tabId)) await chrome.debugger.sendCommand({ tabId }, 'Page.screencastFrameAck', { sessionId: frame });
    return {};
  },
  // The view closed: a hidden tab goes back to the tiny screencast that keeps it rendering, any other stops.
  async liveCastStop({ tabId }) {
    ownTab(tabId);
    if (!liveCasting.delete(tabId)) return {};
    if (casting.has(tabId)) { keepCasting(tabId); await startCast(tabId, KEEP_RENDERING); }
    else await chrome.debugger.sendCommand({ tabId }, 'Page.stopScreencast');
    return {};
  },
  // On Windows, never state: 'minimized': Windows restores that to normal, on screen, and the window hook
  // needs a known place and size. On macOS minimized is how a window stays hidden (docs/MAC.md), so the
  // service asks for it there. Chrome refuses bounds together with minimized, and they are not set later
  // either: the viewport is emulated, show maximizes, and changing the bounds of a minimized window is not
  // known to keep it minimized on every platform, which would put it on the owner's screen.
  // A minimized window cannot be created minimized from an extension (macOS lane 4 and a control, Chrome
  // 156; `windows_api.cc`, `widget.cc`): with `focused: false` Chrome shows it through ShowInactive, which
  // drops the minimized state, and unset, `focused` defaults to true and the activation cancels the
  // asynchronous miniaturize. Either way it lands normal, on screen. So it is created inactive, which
  // takes no focus from the owner, then minimized, and the reply waits until it reads minimized. It shows
  // for about a second first (docs/MAC.md). CDP's createTarget minimizes in the same task, before the
  // first frame, but an extension cannot send it.
  async createWindow({ url, left, top, width, height, state }) {
    if (state !== undefined && state !== 'minimized') throw Error(`createWindow takes no state ${JSON.stringify(state)}; only 'minimized'.`);
    const w = (await chrome.windows.create(state === 'minimized' ? { url, focused: false } : { url, focused: false, left, top, width, height }))!;
    // macOS lane 4: the third agent window of a run read normal soon after it was made, before its page
    // did anything. So a minimize that does not settle is asked for again, and the window is watched for a
    // late restore (keepMinimized).
    if (state === 'minimized') {
      for (let tries = 0; tries < 3; tries++) {
        await chrome.windows.update(w.id!, { state });
        if (await settledState(w.id!, state) === state) break;
      }
      await setMinimized(w.id!, true);
      keepMinimized(w.id!).catch(() => {});
    }
    await setAgentWindow(w.id!, false);
    await hush(w.tabs![0]!.id!, true).catch(() => {});
    return { windowId: w.id, tabId: w.tabs![0]!.id };
  },
  // Owner-facing tabs open in one of the owner's own windows, never a hidden agent window.
  async createTab({ url }) {
    const windowId = await normalWindow();
    if (windowId === undefined) { const w = (await chrome.windows.create({ url, focused: true }))!; return { windowId: w.id, tabId: w.tabs![0]!.id }; }
    const t = await chrome.tabs.create({ windowId, url, active: true });
    await chrome.windows.update(windowId, { focused: true });
    return { windowId, tabId: t.id };
  },
  tabs: async () => (await chrome.tabs.query({})).map(tabInfo),
  tab: async ({ tabId }) => tabInfo(await chrome.tabs.get(tabId)),
  // A hidden window goes with its page, so a tab the page opened there (a popup, popupsAsTabs) is not
  // left running where nobody can see or close it, and with no "Leave site?" (closeHiddenWindow). A window
  // the owner was shown keeps its other tabs, and its page may still ask the owner.
  async closeTab({ tabId }) {
    const { windowId } = await chrome.tabs.get(tabId);
    if ((await agentWindows())[windowId] === false) await closeHiddenWindow(windowId);
    else await chrome.tabs.remove(tabId);
    return {};
  },
  // `window: false` leaves the window's focus alone: on Windows the service already put the shown agent
  // window above the owner's others, and focusing it here would take the owner's typing whenever they work
  // in another Chrome window.
  async focus({ tabId, window = true }) {
    const t = (await chrome.tabs.update(tabId, { active: true }))!;
    if (window) await chrome.windows.update(t.windowId, { focused: true });
    return {};
  },
  // Show and hide on macOS, where agent windows are minimized rather than hidden by the OS (docs/MAC.md).
  // The owner's own windows are never touched. Shown-tracking stays with markShown, which the service
  // calls next.
  async windowState({ windowId, state }) {
    if (!WINDOW_STATES.has(state ?? '')) throw Error(`Unknown window state: ${state}`);
    if (!(String(windowId) in await agentWindows())) throw Error(`Window ${windowId} is not an agent window; its state is left alone.`);
    const want = state as `${chrome.windows.WindowState}`;
    // Recorded before the change, so keepMinimized never fights a show.
    await setMinimized(windowId, want === 'minimized');
    if (want === 'minimized') {
      await chrome.windows.update(windowId, { state: want });
    } else {
      // Chrome refuses to maximize a minimized or fullscreen window ("restore it to normal state first"),
      // and the restore is asynchronous, so the maximize waits until the window really is normal.
      if (want === 'maximized' && ['minimized', 'fullscreen'].includes((await chrome.windows.get(windowId)).state ?? '')) {
        await chrome.windows.update(windowId, { state: 'normal' });
        await settledState(windowId, 'normal');
      }
      await chrome.windows.update(windowId, { state: want, focused: true });
    }
    return { state: await settledState(windowId, want) };
  },
  async markShown({ windowId, shown }) {
    if (!(String(windowId) in await agentWindows())) return {};
    await setAgentWindow(windowId, !!shown);
    if (shown) for (const t of await chrome.tabs.query({ windowId })) nextAnswers.delete(t.id!);
    if (shown) await setMinimized(windowId, false);
    for (const t of await chrome.tabs.query({ windowId })) hush(t.id!, !shown).catch(() => {});
    // The owner's own autofill menu works again in a window handed to them.
    // Chrome serialises func into each frame: it must close over nothing. Own property only, as in
    // clearForeignFrames: <div id=phantabForeignFrames> is otherwise what the name reads.
    if (shown) for (const t of await chrome.tabs.query({ windowId })) chrome.scripting.executeScript({ target: { tabId: t.id!, allFrames: true }, func: () => { if (Object.hasOwn(globalThis, 'phantabForeignFrames')) globalThis.phantabForeignFrames!.stop(); } }).catch(() => {});
    return {};
  },
  // The answer for the next dialog in a hidden agent window's tab (`["dialog", ...]` steps). Dialogs the
  // owner can see are his to answer, so any other tab is refused.
  async answerNextDialog({ tabId, accept, promptText }) {
    const t = await chrome.tabs.get(tabId);
    if ((await agentWindows())[t.windowId] !== false) throw Error(`Tab ${tabId} is not in a hidden agent window; its dialogs are the owner's to answer.`);
    nextAnswers.set(tabId, typeof promptText === 'string' ? { accept: !!accept, promptText } : { accept: !!accept });
    return {};
  },
  // Removes other extensions' frames, never their host elements, and only where the owner
  // cannot see them. A password manager takes its elements out on blur and puts them back on
  // focus, so a one-time sweep misses them: a guard stays for the document's life and empties
  // each element as it is taken out. A frame added while the guard watches is removed too, but
  // it has already started loading by then, so that one still detaches the agent once.
  // executeScript across frames turns a throw into a null result with no error, which reads
  // as "nothing found"; the script reports its own failure so the caller can name it.
  // A frame goes only once the page has heard that Chrome moved it to the other extension's process: its
  // element has let go of its first, empty document, or, where a sandbox hides that, it has loaded. Chrome waits
  // half a second for the page to confirm that move. A page busy for longer that then removes the element
  // first never tells Chrome, which keeps the frame, and with it refuses every debugger, until the page ends.
  async clearForeignFrames({ tabId }) {
    const t = await chrome.tabs.get(tabId);
    if ((await agentWindows())[t.windowId] !== false) throw Error(`Tab ${tabId} is not in a hidden agent window; its frames are left alone.`);
    // Chrome serialises func into each frame: it must close over nothing, so `own` arrives as an argument.
    const results = await chrome.scripting.executeScript({ target: { tabId, allFrames: true }, args: [chrome.runtime.id], func: async (own: string) => {
      try {
        // Through the prototypes, never an element's or the document's own properties: a <form>'s
        // fields shadow those (<input name=children>), and so does <img name=documentElement>.
        const get = (proto: object, key: string) => Object.getOwnPropertyDescriptor(proto, key)!.get!;
        // The guard is the global's own property, never a lookup by name: until the first pass sets it,
        // the name reaches the window's named properties, and <div id=phantabForeignFrames> is that.
        const kept = Object.hasOwn(globalThis, 'phantabForeignFrames') ? globalThis.phantabForeignFrames : undefined;
        const guard: ForeignFrameGuard = kept || (globalThis.phantabForeignFrames = (() => {
          const childrenOf = get(Element.prototype, 'children'), tagOf = get(Element.prototype, 'tagName'), typeOf = get(Node.prototype, 'nodeType');
          const observed = new WeakSet<Node>();
          let stopped = false;
          const sourceOf = (el: Element): string => {
            const src = (el as HTMLIFrameElement).src || (el as HTMLObjectElement).data || '';
            return src.startsWith('chrome-extension://') && !src.startsWith(`chrome-extension://${own}/`) ? src.split(/[?#]/)[0]! : '';
          };
          const out = (el: Element): void => { const src = sourceOf(el); if (stopped || !src) return; guard.removed.push(src); el.remove(); };
          // A sandboxed frame is another origin's from the start, and so is every frame of a page that is itself
          // sandboxed: it never shows the page a document.
          const sealed = (el: Element): boolean => { const box = el.getAttribute('sandbox'); return self.origin === 'null' || box !== null && !/allow-same-origin/i.test(box); };
          const moved = (el: Element): boolean => !el.isConnected || !(el as HTMLIFrameElement).contentDocument && !sealed(el);
          // Waits for the frame to load, 10 ms at most, and says whether it did. Chrome runs a hidden page's
          // timers once a second; the load comes at once.
          const turn = (el: Element): Promise<boolean> => new Promise(done => {
            const over = (e?: Event): void => { clearTimeout(timer); el.removeEventListener('load', over); done(!!e); };
            const timer = setTimeout(() => over(), 10);
            el.addEventListener('load', over);
          });
          // A frame that never loads goes after a second. One turn counts for half of it at most: after a busy
          // spell the clock has run out before the page has heard anything.
          const leave = async (el: Element): Promise<void> => {
            for (let left = 1000; left > 0 && !stopped && !moved(el);) {
              const from = Date.now();
              if (await turn(el) && sealed(el)) break;
              left -= Math.min(Math.max(Date.now() - from, 10), 500);
            }
            guard.leaving.delete(el); out(el);
          };
          const scan = (el: Element): void => {
            // The API throws on anything but an HTMLElement; a page's first <svg> would end the scan.
            const shadow = el instanceof HTMLElement ? chrome.dom.openOrClosedShadowRoot(el) : null;
            if (shadow) { watch(shadow); for (const child of [...shadow.children]) scan(child); }
            if (/^(IFRAME|FRAME|EMBED|OBJECT)$/.test(tagOf.call(el) as string)) {
              if (sourceOf(el)) {
                if (moved(el)) out(el);
                else if (!guard.leaving.has(el)) guard.leaving.set(el, leave(el));
                return;
              }
            }
            for (const child of [...childrenOf.call(el) as HTMLCollection]) scan(child);
          };
          const observer = new MutationObserver(records => { for (const r of records) {
            if (r.type === 'attributes') { scan(r.target as Element); continue; }
            for (const n of [...r.addedNodes, ...r.removedNodes]) if (typeOf.call(n) === 1) scan(n as Element);
          } });
          const watch = (root: Node): void => { if (observed.has(root)) return; observed.add(root); observer.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'data'] }); };
          return { removed: [], leaving: new Map(), scan, watch, stop() { stopped = true; observer.disconnect(); delete globalThis.phantabForeignFrames; } };
        })());
        guard.watch(document); guard.scan(get(Document.prototype, 'documentElement').call(document) as Element);
        // A page left meanwhile runs no more timers, and Chrome would wait for its answer.
        if (guard.leaving.size) await Promise.race([Promise.all(guard.leaving.values()), new Promise(done => addEventListener('pagehide', done, { once: true }))]);
        const removed = guard.removed; guard.removed = []; return { removed };
      } catch (e) { return { removed: [] as string[], error: `${location.origin}: ${(e as Error).message}` }; }
    } });
    const found = results.map(r => r.result).filter(r => !!r);
    return { removed: found.flatMap(r => r.removed), errors: found.flatMap(r => 'error' in r && r.error ? [r.error] : []) };
  },
};
/** A welcome's `events`: a non-empty list of method names, or null (forward everything) for anything else. */
function eventList(events: unknown): ReadonlySet<string> | null {
  return Array.isArray(events) && events.length > 0 && events.every(e => typeof e === 'string') ? new Set(events as string[]) : null;
}
async function receive(p: chrome.runtime.Port, message: ServiceMessage): Promise<void> {
  if (message.welcome) {
    delay = 1000;
    if (port === p) welcomedAt = Date.now();
    if (port === p && !welcomed.has(p)) { welcomed.add(p); forwarded = eventList(message.events); devTools = message.devTools === true; }
    return;
  }
  if (message.refused) { console.warn('phantab service refused this bridge:', message.refused); delay = 20000; return; }
  const { id, op, args } = message;
  try {
    const run = op !== undefined && Object.hasOwn(ops, op) ? ops[op] : undefined;
    if (!run) throw Error('Unknown bridge operation: ' + op);
    const result = await run(args || ({} as Args));
    if (port === p) p.postMessage({ id, result: result ?? {} });
  } catch (e) { if (port === p) p.postMessage({ id, error: (e as Error | undefined)?.message || String(e) }); }
}

const extensionHost = (url: string | undefined): string | null => { const m = /^chrome-extension:\/\/([^/]+)\//.exec(url || ''); return m && m[1] !== chrome.runtime.id ? m[1]! : null; };
function watchForeign(tabId: number, method: string, params: CdpParams): void {
  if (method === 'Page.frameAttached') {
    // A dynamic web-accessible URL hides the extension ID; the inserting content script's stack still names it.
    const id = (params.stack?.callFrames || []).map(f => extensionHost(f.url)).find(Boolean);
    if (id) foreign.set(tabId, { id, url: null, at: 0 });
  } else if (method === 'Page.frameRequestedNavigation' || method === 'Page.frameStartedNavigating') {
    const host = extensionHost(params.url); if (!host) return;
    const known = foreign.get(tabId);
    foreign.set(tabId, { id: known?.id || host, url: params.url!.split(/[?#]/)[0]!, at: Date.now() });
  }
}
// Chrome draws a hidden window's "Leave site?" as a window of its own, on the owner's screen with nothing
// behind it, and the close or navigation that raised it waits until someone answers. So a dialog in a hidden
// agent window is answered here, before it is drawn: answered by the service instead, one hop further, it
// stayed on screen for about 15 ms. Leave and alert are accepted, confirm and prompt dismissed; the service
// reports each one to the agent. Dialogs the owner can see (his windows, a shown agent window) are his.
// On macOS Chrome also restores a minimized window to show a dialog (macOS lane 4, window server: on
// screen about 1.5 s), so a minimized agent window is watched and minimized again (keepMinimized). The
// restore itself is not prevented. When the agent closes a hidden page there is normally no "Leave site?"
// to answer: closeHiddenWindow closes it without running beforeunload (docs/MAC.md). Its fallback may
// raise one, and keeps the tab's session and the window's record so it is answered here.
async function answerHiddenDialog(source: chrome.debugger.DebuggerSession, type: string | undefined): Promise<void> {
  const windowId = (await chrome.tabs.get(source.tabId!)).windowId;
  if ((await agentWindows())[windowId] !== false) return;
  const minimized = (await minimizedWindows()).has(windowId);
  const kept = minimized ? keepMinimized(windowId) : Promise.resolve();
  const target = source.sessionId ? { tabId: source.tabId, sessionId: source.sessionId } : { tabId: source.tabId };
  const next = nextAnswers.get(source.tabId!);
  nextAnswers.delete(source.tabId!);
  const answer = next ?? { accept: type === 'beforeunload' || type === 'alert' };
  await chrome.debugger.sendCommand(target, 'Page.handleJavaScriptDialog', answer);
  // CDP stalls around a minimize animation (docs/MAC.md), so the answer can come late, and the restore Chrome
  // makes to draw the dialog after it: the watch runs 2 s from the answer too.
  const after = minimized ? keepMinimized(windowId) : Promise.resolve();
  await Promise.all([kept, after]);
}
chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId!;
  watchForeign(tabId, method, (params || {}) as CdpParams);
  if (method === 'Page.javascriptDialogOpening') answerHiddenDialog(source, (params as CdpParams).type).catch(() => {});
  if (temporary.has(tabId)) return; // not the service's
  // A live view's frame goes to the service whatever the event list says; the service acks it.
  if (method === 'Page.screencastFrame' && liveCasting.has(tabId)) {
    post({ event: 'cdp', tabId, method, params });
    return;
  }
  if (method === 'Page.screencastFrame' && casting.has(tabId)) {
    chrome.debugger.sendCommand({ tabId }, 'Page.screencastFrameAck', { sessionId: (params as CdpParams).sessionId }).catch(() => {});
    return;
  }
  // SR-90: an ...ExtraInfo event carries a request's raw headers, cookies included: never forwarded.
  if (method.endsWith('ExtraInfo')) return;
  // A developer-tools event only for a tab the service is recording, on its own target, with devTools on.
  if (DEVTOOLS_EVENTS.has(method)) {
    if (devTools && !source.sessionId && recording.get(tabId)?.has(recordingOf(method))) {
      // A finished trace stops its recording, and leaves its stream for IO.read (SR-91).
      if (method === 'Tracing.tracingComplete') {
        recording.get(tabId)!.delete('trace');
        restLater(tabId);
        const stream = (params as CdpParams | undefined)?.stream;
        if (typeof stream === 'string') streams.set(tabId, stream);
      }
      post({ event: 'cdp', tabId, method, params });
    }
    return;
  }
  if (forwarded && !forwarded.has(method)) return; // read by nobody: animations, workers, ...
  post({ event: 'cdp', tabId, sessionId: source.sessionId, method, params });
});
chrome.debugger.onDetach.addListener((source, reason) => {
  const tabId = source.tabId!, at = Date.now();
  const held = temporary.delete(tabId);
  attached.delete(tabId); endCasting(tabId); liveCasting.delete(tabId); nextAnswers.delete(tabId); handedOver.delete(tabId); stopRecording(tabId); showWorking();
  if (held) { foreign.delete(tabId); return; } // not the service's: nothing to report
  // A closing tab detaches first; its removal usually follows within a few ms.
  setTimeout(async () => {
    const tabOpen = await chrome.tabs.get(tabId).then(() => true, () => false);
    const f = foreign.get(tabId); foreign.delete(tabId);
    post({ event: 'detach', tabId, reason, tabOpen, foreign: f?.url && at - f.at <= 1000 ? { id: f.id, url: f.url } : null });
  }, 200);
});
// What the Cancel on Chrome's bar does: the agents lose control at once. An extension's own detach fires no
// onDetach, so the event is posted here. A session in a window whose hidden close is running is held for
// that close (Hold) so the close stays quiet, and ends with it; every other one is detached now.
chrome.action.onClicked.addListener(() => {
  for (const tabId of [...attached.keys()]) {
    attached.delete(tabId); endCasting(tabId); liveCasting.delete(tabId); foreign.delete(tabId); stopRecording(tabId);
    post({ event: 'detach', tabId, reason: 'canceled_by_user' });
    const hold: Hold = {};
    temporary.set(tabId, hold);
    keepForClose(tabId, hold).catch(() => {});
  }
  for (const [tabId, hold] of temporary) {
    if (hold.windowId === undefined || closingWindows.has(hold.windowId)) continue;
    temporary.delete(tabId);
    chrome.debugger.detach({ tabId }).catch(() => {});
  }
  showWorking();
});
async function keepForClose(tabId: number, hold: Hold): Promise<void> {
  const windowId = await chrome.tabs.get(tabId).then(t => t.windowId, () => undefined);
  if (temporary.get(tabId) !== hold) return; // ended meanwhile
  if (windowId !== undefined && closingWindows.has(windowId)) { hold.windowId = windowId; return; }
  temporary.delete(tabId);
  chrome.debugger.detach({ tabId }).catch(() => {});
  showWorking();
}
// A tab a hidden page opens (a link to a new tab, or a popup, which phantab-cdp's popupsAsTabs turns into
// a tab) lands in the hidden window, silent like the rest of it. The agent's tab is made active again:
// a background tab stops producing frames, and a screenshot then waits for one that never comes.
chrome.tabs.onCreated.addListener(tab => { quietNewTab(tab).catch(() => {}); });
// On macOS, Chrome restores the minimized window too, so it is minimized again (keepMinimized).
async function quietNewTab(tab: chrome.tabs.Tab): Promise<void> {
  if (tab.id === undefined || (await agentWindows())[tab.windowId] !== false) return;
  // Only a tab the browser itself opened has a pendingUrl here; one its page opened has none.
  const clicked = tab.pendingUrl ? clickedOutside(tab.id, tab.windowId).catch(() => false) : Promise.resolve(false);
  const kept = (await minimizedWindows()).has(tab.windowId) ? keepMinimized(tab.windowId) : Promise.resolve();
  await hush(tab.id, true).catch(() => {});
  if (tab.active && tab.openerTabId !== undefined && attached.has(tab.openerTabId)) await chrome.tabs.update(tab.openerTabId, { active: true }).catch(() => {});
  if (await clicked) await giveToOwner(tab.id, tab.windowId);
  await kept;
}
// THREAT-MODEL SR-61. Chrome opens a link the owner clicks in another app (their mail, a chat) in its last
// used window, and that is a hidden agent window once its page has opened a tab or popup: the link then
// opened where the owner could not see it, and closed with the agent's page. Such a tab goes to the owner's
// own window, in front, as it would have (giveToOwner). Chrome marks it `auto_toplevel` in the tab's history
// (seen in Chrome 156), and marks `link` whatever a page or an agent's click opens, scripted and Ctrl clicks
// included, so a hidden page cannot put a tab on the owner's screen this way. The mark comes with the page's
// first answer, and a page that redirects by script at once overwrites it, so the session opens before that
// answer and reads every few ms. Local pages that answered and redirected within about 50 ms were missed 1 in
// 24 times and stayed hidden. The session is a `temporary` one: the window's close or a badge click ends it.
async function clickedOutside(tabId: number, windowId: number): Promise<boolean> {
  const hold: Hold = { windowId };
  await chrome.debugger.attach({ tabId }, '1.3');
  temporary.set(tabId, hold); reading.add(tabId); showWorking();
  const waiting = async () => temporary.get(tabId) === hold && (await agentWindows())[windowId] === false;
  let opened: string | undefined;
  for (const end = Date.now() + 60000; !opened && Date.now() < end && await waiting(); await pause(5)) {
    opened = await openedBy(tabId).catch(() => undefined); // a page changing over answers nothing
  }
  await endReading(tabId);
  return opened === 'auto_toplevel';
}
// Clicked links on their way to the owner's window, or in it: a close of the hidden one leaves them alone.
const given = new Set<number>();
async function giveToOwner(tabId: number, windowId: number): Promise<void> {
  given.add(tabId);
  let to: number | undefined;
  // Chrome refuses each step while the owner drags a tab, so the one that failed is tried again.
  for (const end = Date.now() + 10000; Date.now() < end; await pause(200)) {
    try {
      if (to === undefined) {
        // Shown to the owner meanwhile: it is where they look.
        if ((await agentWindows())[windowId] !== false) break;
        to = await normalWindow();
        if (to === undefined) to = (await chrome.windows.create({ tabId, focused: true }))!.id!;
        else await chrome.tabs.move(tabId, { windowId: to, index: -1 }).catch(e => { to = undefined; throw e; });
        await hush(tabId, false);
      }
      await chrome.tabs.update(tabId, { active: true });
      await chrome.windows.update(to, { focused: true });
      return;
    } catch { if (!await chrome.tabs.get(tabId).then(() => true, () => false)) break; } // closed: nothing to give
  }
  if (to === undefined) given.delete(tabId);
}
const reading = new Set<number>(); // the tabs clickedOutside holds a session on
async function endReading(tabId: number): Promise<void> {
  if (!reading.delete(tabId)) return;
  const windowId = temporary.get(tabId)?.windowId;
  if (windowId === undefined || closingWindows.has(windowId)) return; // ended, or its window's close needs it
  temporary.delete(tabId); showWorking();
  await chrome.debugger.detach({ tabId }).catch(() => {});
}
/** How the tab's first page was opened, CDP's transition type; undefined until that page has answered. */
async function openedBy(tabId: number): Promise<string | undefined> {
  const history = await chrome.debugger.sendCommand({ tabId }, 'Page.getNavigationHistory') as { entries?: { url?: string; transitionType?: string }[] } | undefined;
  const first = history?.entries?.[0];
  return first?.url ? first.transitionType : undefined;
}
chrome.tabs.onRemoved.addListener(tabId => { foreign.delete(tabId); handedOver.delete(tabId); handed.delete(tabId); stopRecording(tabId); post({ event: 'removed', tabId }); });
chrome.windows.onRemoved.addListener(windowId => { setAgentWindow(windowId).then(() => setMinimized(windowId, false)).catch(() => {}); });
chrome.runtime.onStartup.addListener(connect);
chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name !== 'reconnect') return;
  if (handoverUntil && Date.now() >= handoverUntil) endHandover().catch(() => {}); // its timer died with a worker
  connect();
});
void chrome.alarms.create('reconnect', { periodInMinutes: 0.5 });
void Promise.all([startCleanup().catch(() => {}), readProfile()]).finally(() => { started = true; connect(); });
