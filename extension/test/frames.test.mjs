import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { startWorker, EXTENSION_ID } from './fake-chrome.mjs';

async function workerWithWindows() {
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }], tabs: [{ id: 7, windowId: 1 }] });
  const hidden = (await fake.op('createWindow', { url: 'about:blank' })).result;
  const shown = (await fake.op('createWindow', { url: 'about:blank' })).result;
  await fake.op('markShown', { windowId: shown.windowId, shown: true });
  return { fake, hidden, shown };
}

test('clearForeignFrames refuses tabs outside a hidden agent window', async () => {
  const { fake, shown } = await workerWithWindows();
  const before = fake.callsOf('scripting.executeScript').length;
  assert.deepEqual(await fake.op('clearForeignFrames', { tabId: 7 }, 1), { id: 1, error: 'Tab 7 is not in a hidden agent window; its frames are left alone.' });
  assert.deepEqual(await fake.op('clearForeignFrames', { tabId: shown.tabId }, 2), { id: 2, error: `Tab ${shown.tabId} is not in a hidden agent window; its frames are left alone.` });
  assert.equal(fake.callsOf('scripting.executeScript').length, before);
});

test('clearForeignFrames injects into every frame and gathers removals and per-frame failures', async () => {
  const { fake, hidden } = await workerWithWindows();
  fake.state.executeResults = [
    { frameId: 0, result: { removed: ['chrome-extension://a/menu.html'] } },
    { frameId: 1, result: null },
    { frameId: 2, result: { removed: ['chrome-extension://b/x.html'], error: undefined } },
    { frameId: 3, result: { removed: [], error: 'https://x.test: boom' } },
  ];
  const reply = await fake.op('clearForeignFrames', { tabId: hidden.tabId }, 1);
  assert.deepEqual(reply, { id: 1, result: { removed: ['chrome-extension://a/menu.html', 'chrome-extension://b/x.html'], errors: ['https://x.test: boom'] } });
  const [injection] = fake.callsOf('scripting.executeScript').at(-1);
  assert.deepEqual(injection.target, { tabId: hidden.tabId, allFrames: true });
  assert.deepEqual(injection.args, [EXTENSION_ID]);
});

// A minimal DOM, enough for the guard: elements with children, shadow roots, MutationObserver. As in a
// browser, the properties the guard reads are getters on the prototypes, and `clobber` gives an element
// own properties that shadow them, as a <form>'s fields do.
function page({ failShadow = false, named = false, origin = 'https://site.test' } = {}) {
  // `named`: <div id=phantabForeignFrames>, which a window's named properties give for that name until
  // the global has an own property of it. Here the sandbox's prototype stands in for them.
  const context = named ? Object.create({ phantabForeignFrames: { tagName: 'DIV', id: 'phantabForeignFrames' } }) : {};
  vm.createContext(context);
  vm.runInContext(`
    class Node { constructor() { this.kids = []; this.parent = null; }
      get nodeType() { return 1; }
      append(...kids) { for (const k of kids) { k.parent = this; this.kids.push(k); } return this; }
      remove() { const i = this.parent.kids.indexOf(this); this.parent.kids.splice(i, 1); this.parent = null; } }
    class Element extends Node { constructor(tagName, props = {}) { super(); this.tag = tagName; Object.assign(this, props); }
      get tagName() { return this.tag; } get children() { return this.kids; }
      get isConnected() { let n = this; while (n.parent || hosts.has(n)) n = n.parent || hosts.get(n); return n === document.documentElement; }
      getAttribute(name) { return this[name] ?? null; }
      addEventListener(type, heard) { (this.heard ||= new Set()).add(heard); } removeEventListener(type, heard) { this.heard.delete(heard); }
      load() { for (const heard of [...this.heard || []]) heard({ type: 'load' }); } }
    class HTMLElement extends Element {}
    class SVGElement extends Element {}
    class ShadowRoot extends Node { get nodeType() { return 11; } get children() { return this.kids; } }
    class Document { constructor(root) { this.root = root; } get documentElement() { return this.root; } }
    globalThis.doc = root => new Document(root);
    globalThis.clobber = (el, props) => { for (const [k, v] of Object.entries(props)) Object.defineProperty(el, k, { value: v }); return el; };
    const observers = [];
    class MutationObserver { constructor(cb) { this.cb = cb; this.roots = []; this.connected = true; observers.push(this); }
      observe(root, options) { this.roots.push({ root, options }); } disconnect() { this.connected = false; } }
    const shadows = new WeakMap(), hosts = new WeakMap();
    globalThis.chrome = { dom: { openOrClosedShadowRoot(el) {
      if (!(el instanceof HTMLElement)) throw TypeError('not an HTMLElement');
      if (${failShadow}) throw Error('boom');
      return shadows.get(el) || null; } } };
    globalThis.location = { origin: 'https://site.test' };
    globalThis.self = { origin: ${JSON.stringify(origin)} };
    globalThis.h = (tag, props, ...kids) => new HTMLElement(tag, props).append(...kids);
    globalThis.svg = (...kids) => new SVGElement('svg').append(...kids);
    globalThis.attachShadow = (host, ...kids) => { const s = new ShadowRoot().append(...kids); shadows.set(host, s); hosts.set(s, host); return s; };
    globalThis.observers = observers;
    globalThis.turns = [];
    globalThis.clock = 0;
    Date.now = () => clock;
    globalThis.setTimeout = (done, wait) => { const t = () => { clock += wait; done(); }; turns.push(t); return t; };
    globalThis.clearTimeout = t => { const i = turns.indexOf(t); if (i >= 0) turns.splice(i, 1); };
    globalThis.leavePage = [];
    globalThis.addEventListener = (type, heard) => { if (type === 'pagehide') leavePage.push(heard); };
    Object.assign(globalThis, { Node, Element, HTMLElement, Document, MutationObserver });
  `, context);
  return context;
}

// Values from the page's realm, copied into this one so deepEqual compares content, not prototypes.
async function inPage(ctx, code) {
  const value = await vm.runInContext(code, ctx);
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

async function guardSource() {
  const { fake, hidden } = await workerWithWindows();
  await fake.op('clearForeignFrames', { tabId: hidden.tabId });
  const [{ func }] = fake.callsOf('scripting.executeScript').at(-1);
  const [{ func: stop }] = fake.callsOf('scripting.executeScript').find(([i]) => !i.args);
  // Chrome serialises the function and runs it in the frame: only its source text travels.
  return { guard: func.toString(), stop: stop.toString() };
}

test('the injected guard is self-contained and removes only foreign extension frames', async () => {
  const { guard, stop } = await guardSource();
  const ctx = page();
  vm.runInContext(`
    globalThis.foreignInShadow = h('IFRAME', { src: 'chrome-extension://other/inline.html#f' });
    globalThis.host = h('DIV', {});
    attachShadow(host, foreignInShadow);
    globalThis.document = doc(h('HTML', {},
      h('BODY', {},
        h('IFRAME', { src: 'https://site.test/frame' }),
        h('IFRAME', { src: 'chrome-extension://${EXTENSION_ID}/viewer.html' }),
        h('IFRAME', { src: 'chrome-extension://other/menu.html?q=1' }),
        h('OBJECT', { data: 'chrome-extension://third/obj.html' }),
        svg(h('SPAN', {})),
        host)));
  `, ctx);
  const run = () => inPage(ctx, `(${guard})(${JSON.stringify(EXTENSION_ID)})`);
  assert.deepEqual(await run(), { removed: [
    'chrome-extension://other/menu.html',
    'chrome-extension://third/obj.html',
    'chrome-extension://other/inline.html',
  ] });
  assert.deepEqual(await inPage(ctx, `document.documentElement.children[0].children.map(e => e.src || e.tagName)`), ['https://site.test/frame', `chrome-extension://${EXTENSION_ID}/viewer.html`, 'svg', 'DIV']);
  assert.equal(vm.runInContext('host.children.length', ctx), 0, 'the host element stays; only its frame goes');

  // Nothing new: an empty report, and the same guard keeps watching the document and the shadow root once each.
  assert.deepEqual(await run(), { removed: [] });
  assert.equal(vm.runInContext('observers.length', ctx), 1);
  assert.equal(vm.runInContext('observers[0].roots.length', ctx), 2);
  assert.deepEqual(await inPage(ctx, 'observers[0].roots[0].options'), { childList: true, subtree: true, attributes: true, attributeFilter: ['src', 'data'] });

  // A frame put back on focus is caught by the observer, and the next call reports it.
  vm.runInContext(`
    globalThis.again = h('IFRAME', { src: 'chrome-extension://other/menu.html' });
    document.documentElement.children[0].append(again);
    observers[0].cb([{ type: 'childList', addedNodes: [again], removedNodes: [] }]);
    globalThis.renamed = h('IFRAME', { src: 'https://site.test/x' });
    document.documentElement.children[0].append(renamed);
    renamed.src = 'chrome-extension://fourth/late.html';
    observers[0].cb([{ type: 'attributes', target: renamed, addedNodes: [], removedNodes: [] }]);
  `, ctx);
  assert.deepEqual(await run(), { removed: ['chrome-extension://other/menu.html', 'chrome-extension://fourth/late.html'] });

  // markShown's function ends the guard in the same frame.
  vm.runInContext(`(${stop})()`, ctx);
  assert.equal(vm.runInContext('observers[0].connected', ctx), false);
  assert.equal(vm.runInContext('globalThis.phantabForeignFrames', ctx), undefined);
});

test('the injected guard reports its own failure instead of throwing', async () => {
  const { guard } = await guardSource();
  const ctx = page({ failShadow: true });
  vm.runInContext(`globalThis.document = doc(h('HTML', {}));`, ctx);
  assert.deepEqual(await inPage(ctx, `(${guard})('x')`), { removed: [], error: 'https://site.test: boom' });
});

test("markup that shadows a form's or the document's own properties does not end or steer the scan", async () => {
  const { guard } = await guardSource();
  const ctx = page();
  // <input name=children>, <input name=tagName> and <input name=nodeType> in a form, and
  // <img name=documentElement> on the document.
  vm.runInContext(`
    globalThis.field = () => h('INPUT', {});
    globalThis.form = clobber(h('FORM', {}, h('IFRAME', { src: 'chrome-extension://other/in-form.html' })), { children: field(), tagName: field(), nodeType: field() });
    globalThis.body = h('BODY', {}, form);
    globalThis.document = clobber(doc(h('HTML', {}, body)), { documentElement: h('IMG', {}) });
  `, ctx);
  const run = () => inPage(ctx, `(${guard})('x')`);
  assert.deepEqual(await run(), { removed: ['chrome-extension://other/in-form.html'] });
  // A form added later reaches the scan through the observer, whose node-type check reads the prototype too.
  vm.runInContext(`
    globalThis.late = clobber(h('FORM', {}, h('IFRAME', { src: 'chrome-extension://other/late.html' })), { nodeType: field() });
    body.append(late);
    observers[0].cb([{ type: 'childList', addedNodes: [late], removedNodes: [] }]);
  `, ctx);
  assert.deepEqual(await run(), { removed: ['chrome-extension://other/late.html'] });
});

test('an element named phantabForeignFrames neither ends the scan nor is taken for the guard', async () => {
  const { guard, stop } = await guardSource();
  const ctx = page({ named: true });
  vm.runInContext(`globalThis.document = doc(h('HTML', {}, h('BODY', {}, h('DIV', { id: 'phantabForeignFrames' }),
    h('IFRAME', { src: 'chrome-extension://other/menu.html' }))));`, ctx);
  // markShown's function before any guard: nothing to stop, and the element is left alone.
  assert.doesNotThrow(() => vm.runInContext(`(${stop})()`, ctx));
  const run = () => inPage(ctx, `(${guard})('x')`);
  assert.deepEqual(await run(), { removed: ['chrome-extension://other/menu.html'] });
  assert.equal(vm.runInContext('Object.hasOwn(globalThis, "phantabForeignFrames")', ctx), true);
  assert.deepEqual(await run(), { removed: [] });
  assert.equal(vm.runInContext('observers.length', ctx), 1, 'the second pass keeps the same guard');
  vm.runInContext(`(${stop})()`, ctx);
  assert.equal(vm.runInContext('observers[0].connected', ctx), false);
  assert.equal(vm.runInContext('globalThis.phantabForeignFrames.id', ctx), 'phantabForeignFrames', 'the name reads the element again');
});

// Lets everything that waits on a promise run, then the timers it set: one turn of the page's event loop.
async function turn(ctx) {
  await new Promise(setImmediate);
  vm.runInContext('turns.splice(0).forEach(over => over())', ctx);
  await new Promise(setImmediate);
}
// A page where another extension's frame has just been added, and a sweep that has begun on it.
async function opened(props, origin) {
  const { guard, stop } = await guardSource();
  const ctx = page({ origin });
  vm.runInContext(`
    globalThis.frame = h('IFRAME', { src: 'chrome-extension://other/menu.html', ...${JSON.stringify(props)} });
    globalThis.body = h('BODY', {}, frame);
    globalThis.document = doc(h('HTML', {}, body));
  `, ctx);
  const run = () => inPage(ctx, `(${guard})('x')`);
  const swept = run();
  await new Promise(setImmediate);
  return { ctx, run, stop, swept, in: code => vm.runInContext(code, ctx), there: () => vm.runInContext('body.children.length', ctx) };
}
const MENU = { removed: ['chrome-extension://other/menu.html'] };

test('a frame still on its first document leaves only once the page has heard that Chrome moved it', async () => {
  const moved = await opened({ contentDocument: {} });
  await turn(moved.ctx); await turn(moved.ctx);
  // Seen again meanwhile, by the observer: it still leaves once.
  moved.in(`observers[0].cb([{ type: 'childList', addedNodes: [frame], removedNodes: [] }])`);
  assert.equal(moved.there(), 1);
  moved.in('frame.contentDocument = null');
  await turn(moved.ctx);
  assert.equal(moved.there(), 0);
  assert.deepEqual(await moved.swept, MENU, 'the sweep answers once it is out');

  // Its load ends the wait with no timer: Chrome runs a hidden page's timers once a second.
  const loaded = await opened({ contentDocument: {} });
  loaded.in('frame.contentDocument = null; frame.load()');
  assert.deepEqual(await loaded.swept, MENU);
  assert.equal(loaded.in('turns.length + frame.heard.size'), 0, 'nothing of the wait is left');

  // A load that leaves the element on a document of the page's own is not the move.
  const own = await opened({ contentDocument: {} });
  own.in('frame.load()');
  await new Promise(setImmediate);
  assert.equal(own.there(), 1);

  // Given another source meanwhile, it is not another extension's frame any more.
  const changed = await opened({ contentDocument: {} });
  changed.in(`frame.src = 'https://site.test/mine'; frame.contentDocument = null`);
  await turn(changed.ctx);
  assert.equal(changed.there(), 1);
  assert.deepEqual(await changed.swept, { removed: [] });

  // A window shown to its owner meanwhile keeps the menu.
  const shown = await opened({ contentDocument: {} });
  shown.in(`(${shown.stop})(); frame.contentDocument = null`);
  await turn(shown.ctx);
  assert.equal(shown.there(), 1);
  assert.deepEqual(await shown.swept, { removed: [] });
});

test('a frame that never loads leaves after a second, a busy spell counting for half of one', async () => {
  const stuck = await opened({ contentDocument: {} });
  await turn(stuck.ctx);
  stuck.in('clock += 60_000');
  for (let i = 0; i < 49; i++) await turn(stuck.ctx);
  assert.equal(stuck.there(), 1);
  await turn(stuck.ctx);
  assert.equal(stuck.there(), 0);
  assert.deepEqual(await stuck.swept, MENU);

  // A hidden page whose timers Chrome slows down to one a second.
  const slowed = await opened({ contentDocument: {} });
  slowed.in('clock += 1000'); await turn(slowed.ctx);
  assert.equal(slowed.there(), 1);
  slowed.in('clock += 1000'); await turn(slowed.ctx);
  assert.equal(slowed.there(), 0);
});

test('a sandboxed frame, which never shows the page a document, leaves once it has loaded', async () => {
  const sealed = await opened({ contentDocument: null, sandbox: 'allow-scripts' });
  await turn(sealed.ctx); await turn(sealed.ctx);
  assert.equal(sealed.there(), 1);
  sealed.in('frame.load()');
  assert.deepEqual(await sealed.swept, MENU);
  assert.equal(sealed.there(), 0);

  // A page that is itself sandboxed sees no frame's document, whatever the frame says.
  const within = await opened({ contentDocument: null }, 'null');
  await turn(within.ctx);
  assert.equal(within.there(), 1);
  within.in('frame.load()');
  assert.deepEqual(await within.swept, MENU);

  // Taken out by its own extension, it loads no more: it is emptied at once.
  const closed = await opened({ contentDocument: null, sandbox: '' });
  closed.in('globalThis.host = h("DIV", {}); frame.remove(); host.append(frame)');
  await turn(closed.ctx);
  assert.equal(closed.in('host.children.length'), 0);

  // One that keeps the page's origin does show its document, so that is what tells.
  const open = await opened({ contentDocument: null, sandbox: 'allow-scripts allow-same-origin' });
  assert.equal(open.there(), 0);
  assert.deepEqual(await open.swept, MENU);
});

test('a page left while a frame is on its way out answers the sweep at once', async () => {
  const left = await opened({ contentDocument: {} });
  left.in('leavePage.forEach(heard => heard({}))');
  assert.deepEqual(await left.swept, { removed: [] });
  // Brought back by the Back button, its guard goes on.
  left.in('frame.contentDocument = null');
  await turn(left.ctx);
  assert.equal(left.there(), 0);
  assert.deepEqual(await left.run(), MENU);
});
