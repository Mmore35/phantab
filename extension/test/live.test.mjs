// Phantab Live's own script, on a small stand-in for the page and a clock the test moves. The Rust lanes
// cover the real endpoints.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate as settle } from 'node:timers/promises';

const html = readFileSync(new URL('../../crates/phantab/assets/live.html', import.meta.url), 'utf8');
// As Phantab serves it, with its own version written in.
const script = html.split('<script>')[1].split('</script>')[0].replace('{{VERSION}}', '1.0.0');
// The stage's corner in the window, and the phone's size.
const STAGE = { left: 0, top: 200 }, WIDE = 390, HIGH = 664;

class Node {
  constructor(id = '', tag = '') {
    Object.assign(this, { id, children: [], style: {}, attributes: {}, hidden: / hidden\b/.test(tag), textContent: '',
      className: '', value: '', type: 'text', width: 0, height: 0, clientWidth: WIDE, clientHeight: 300 });
    const names = () => this.className.split(' ').filter(Boolean);
    this.classList = {
      contains: n => names().includes(n),
      toggle: (n, on = !names().includes(n)) => { this.className = [...names().filter(m => m !== n), ...(on ? [n] : [])].join(' '); },
      add: n => this.classList.toggle(n, true), remove: n => this.classList.toggle(n, false)
    };
  }
  get isConnected() { return !!this.parent; }
  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === 'string') { this.said = (this.said ?? '') + node; continue; }
      node.remove();
      node.parent = this;
      this.children.push(node);
    }
  }
  insertBefore(node, before) {
    this.append(node);
    if (before) this.children.splice(this.children.indexOf(before), 0, this.children.pop());
  }
  replaceChildren(...nodes) {
    for (const child of [...this.children]) child.remove();
    this.said = '';
    this.append(...nodes);
  }
  remove() {
    if (this.parent) this.parent.children = this.parent.children.filter(n => n !== this);
    this.parent = null;
  }
  setAttribute(name, value) { this.attributes[name] = value; }
  contains() { return false; }
  addEventListener(name, fn) { this['on' + name + 's'] = fn; }
  setPointerCapture() {}
  scrollIntoView() {}
  setSelectionRange() {}
  // Only one thing has the focus, and what loses it hears so.
  focus() {
    const { page } = this, was = page?.activeElement;
    if (!page || was === this || this.hidden) return;
    page.activeElement = this;
    was?.onblurs?.();
  }
  blur() {
    if (this.page?.activeElement !== this) return;
    this.page.activeElement = this.page.body;
    this.onblurs?.();
  }
  // The picture lies where its own style puts it, so a tap goes through the page's real sums.
  getBoundingClientRect() {
    const [, x = 0, y = 0, scale = 1] = /translate\((.*)px,(.*)px\) scale\((.*)\)/.exec(this.style.transform ?? '') ?? [];
    const width = parseFloat(this.style.width ?? WIDE) * scale, height = parseFloat(this.style.height ?? 100) * scale;
    const left = STAGE.left + Number(x), top = STAGE.top + Number(y);
    return { left, top, width, height, right: left + width, bottom: top + height };
  }
  // A copy of the picture is white but for a dark box, at the shares of it the test gives.
  getContext() {
    return { canvas: this, drawImage: (...args) => { (this.draws ??= []).push(args.slice(1)); }, getImageData: (_, __, w, h) => {
      const [left, top, right, bottom] = this.pixels() ?? [0, 0, 0, 0], data = new Uint8ClampedArray(w * h * 4).fill(255);
      for (let y = Math.round(top * h); y < bottom * h; y++) for (let x = Math.round(left * w); x < right * w; x++) data.fill(40, (y * w + x) * 4, (y * w + x) * 4 + 3);
      return { data };
    } };
  }
}

// One packet: a 4-byte length and the JSON header, then a 4-byte length and the JPEG.
function packet(header, jpeg = 1) {
  const head = new TextEncoder().encode(JSON.stringify(header));
  const out = new Uint8Array(8 + head.length + jpeg), view = new DataView(out.buffer);
  view.setUint32(0, head.length);
  out.set(head, 4);
  view.setUint32(4 + head.length, jpeg);
  return out;
}

const PAGE = { x: 0, y: 0, width: 1100, height: 640 };
const picture = (more = {}) => ({ kind: 'cast', url: 'https://shop.example/secret?code=abc#token', image: PAGE,
  clip: { ...PAGE, scale: 1 }, checking: false, passkey: false, zoomed: false, ...more });
const request = (id, more = {}) => ({ id, site: 'https://' + id + '.example', kind: 'verification', note: 'Do ' + id, ...more });
const NO_STREAM = { error: 'This view cannot stream; poll frame instead.' };

// The stand-in service streams at most eight agents' pages at once, and notices an ended one 200 ms late.
// `it.most` is how many connections the page itself held open for them.
// `answer` may answer a call of the list's in its place, `reply` one of an open request's.
async function live({ pages = 0, waiting = [], answer, reply, shows = picture(), hash = '', pathname = '/view', agent, size = 7, bitmap, drawn = [0, 0, 1, 1], hidden = false } = {}) {
  let now = 0, timers = [], timer = 0, keys = 0;
  const nodes = {}, listeners = {}, calls = [], acts = [], open = new Set(), shown = {}, refused = [], jumps = [];
  let playing = 0;
  for (const [tag, id] of html.matchAll(/<[^>]* id="([^"]+)"[^>]*>/g)) nodes[id] = new Node(id, tag);
  const later = (fn, ms = 0) => { timers.push({ id: ++timer, at: now + ms, fn }); return timer; };
  // The browser's own timeout signal is no timer of the page's.
  const expiring = ms => {
    const control = new AbortController();
    timers.push({ id: ++timer, at: now + ms, fn: () => control.abort(), signal: true });
    return control.signal;
  };
  const it = { nodes, calls, acts, shown, refused, listeners, jumps, shows, drawn, most: 0, reloads: 0, looks: 0, now: () => now, clocks: () => timers.filter(t => !t.signal).length, viewport: { height: HIGH, scale: 1, addEventListener: (_, fn) => { it.resized = fn; } }, held: new Set(), streams: new Set() };
  it.data = {
    version: '1.0.0',
    waiting,
    active: Array.from({ length: pages }, (_, i) =>
      ({ id: 'p' + i, group: 'g' + i, agent: 'A' + i, site: 'https://a' + i + '.example', seconds: 0, preview: true }))
  };
  const json = (body, status = 200) => ({ ok: status < 400, status, headers: { get: () => 'application/json' }, json: async () => structuredClone(body) });
  const panel = () => { const key = 'k' + ++keys; it.held.add(key); return key; };
  // A body that gives what is put in it, in small pieces, until it ends or its reader stops.
  function pipe(signal) {
    const pieces = [];
    let wake, over = false;
    signal.addEventListener('abort', () => wake?.());
    return {
      put: bytes => { for (let i = 0; i < bytes.length; i += size) pieces.push(bytes.subarray(i, i + size)); wake?.(); },
      end: () => { over = true; wake?.(); },
      body: { getReader: () => ({ read: async () => {
        while (!pieces.length && !over && !signal.aborted) await new Promise(done => { wake = done; });
        if (signal.aborted) throw new Error('aborted');
        return pieces.length ? { done: false, value: pieces.shift() } : { done: true };
      } }) }
    };
  }
  async function viewer({ body, headers, signal }) {
    const act = { ...JSON.parse(body), key: headers.Authorization.slice(7) };
    acts.push(act);
    const own = await reply?.({ ...act, signal });
    if (own) return own.status ? own : json(own);
    if (act.action === 'frame') return json({ result: { ...it.shows, image: 'aW1n' } });
    if (act.action !== 'stream') return json({ result: { ready: true } });
    const p = pipe(signal);
    it.streams.add(p);
    signal.addEventListener('abort', () => it.streams.delete(p));
    p.put(packet(it.shows));
    const beat = () => { if (!signal.aborted) { p.put(packet({ kind: 'alive' }, 0)); later(beat, 2000); } };
    later(beat, 2000);
    return { ok: true, status: 200, headers: { get: () => 'application/octet-stream' }, body: p.body };
  }
  async function fetch(url, options) {
    if (it.down) throw new Error('offline');
    if (url === '/viewer') return viewer(options);
    if (url === '/view') {
      it.looks++;
      if (it.slow) await new Promise(done => later(done, it.slow));
      return { ok: !it.pageless, text: async () => it.page ?? "<title>Phantab Live</title> const version = '" + it.data.version + "';" };
    }
    const { headers, signal } = options, action = url.split('/').pop(), id = headers['X-Phantab-Request'];
    calls.push(id && action !== 'list' ? action + ' ' + id : action);
    const own = await answer?.(action, id);
    if (own) return own.status ? own : json(own);
    // The network took the question and says nothing more.
    if (it.frozen) return new Promise((_, no) => signal.addEventListener('abort', () => no(new Error('aborted'))));
    if (action === 'wait') return new Promise((done, no) => {
      const until = now + 10000;
      signal.addEventListener('abort', () => no(new Error('aborted')));
      const look = () => {
        if (signal.aborted) return;
        if (it.down) return no(new Error('offline'));
        if (it.frozen) return later(look, 500);
        if (it.data.waiting.length || it.data.active.length || now >= until) return done(json(it.data));
        later(look, 500);
      };
      look();
    });
    if (action === 'list') return json({ ...it.data, ...(id ? { panel: it.held.has(id), linked: it.linked } : {}) });
    if (action === 'select') return json({ state: 'inline', panel: panel() });
    if (action === 'close') { it.held.delete(id); return json({ state: 'closed' }); }
    if (action !== 'preview' && action !== 'expand') return json({});
    if (open.size >= 8) { refused.push(id); return { ok: false, status: 403 }; }
    open.add(id);
    it.most = Math.max(it.most, ++playing);
    signal.addEventListener('abort', () => { playing--; });
    signal.addEventListener('abort', () => later(() => open.delete(id), 200));
    const p = pipe(signal);
    const send = () => {
      if (signal.aborted) return;
      if (it.frozen) return later(send, 500);
      (shown[id] ??= []).push(now);
      p.put(packet({ kind: 'preview', id, pointer: null }));
      later(send, 500);
    };
    send();
    return { ok: true, status: 200, body: p.body };
  }
  const document = { getElementById: id => nodes[id], createElement: () => Object.assign(new Node(), { pixels: () => it.drawn }),
    addEventListener: (n, fn) => { listeners[n] = fn; }, body: new Node(), hidden };
  it.document = document;
  const parts = [nodes.stage, nodes.screen, nodes.entry, nodes.secret];
  nodes.stage.contains = node => parts.includes(node);
  nodes.card.contains = node => node === nodes.card || node === nodes.done || parts.includes(node);
  document.activeElement = document.body;
  for (const node of Object.values(nodes)) node.page = document;
  const at = { hash, pathname, hostname: pathname === '/view/live' ? '127.0.0.1' : 'pc', origin: 'http://pc', reload: () => { it.reloads++; } };
  runInNewContext(script, {
    document, window: { addEventListener: (n, fn) => { listeners[n] = fn; }, visualViewport: it.viewport }, location: at,
    scrollY: 0, scrollTo: to => jumps.push(to), scrollBy() {}, innerWidth: WIDE, innerHeight: HIGH,
    matchMedia: q => ({ matches: /coarse/.test(q) }), navigator: { userAgent: agent },
    history: { replaceState: (_, __, path) => { at.hash = ''; it.path = path; } },
    performance: { now: () => now }, Date: { now: () => now },
    setTimeout: later, clearTimeout: id => { timers = timers.filter(t => t.id !== id); },
    AbortController, AbortSignal: { timeout: expiring }, Blob, TextDecoder, URL, crypto, atob,
    ResizeObserver: class { observe() {} unobserve() {} },
    IntersectionObserver: class {
      constructor(fn) { this.fn = fn; }
      observe(box) {
        if (box.id === 'card') it.see = isIntersecting => this.fn([{ target: box, isIntersecting }]);
        else later(() => this.fn([{ target: box, intersectionRatio: 1 }]));
      }
      unobserve() {}
    },
    createImageBitmap: async () => ({ ...(bitmap ?? { width: 1100, height: 640 }), close() {} }),
    fetch
  });
  it.run = async ms => {
    const end = now + ms;
    for (;;) {
      for (let i = 0; i < 6; i++) await settle();
      timers.sort((a, b) => a.at - b.at);
      if (!timers.length || timers[0].at > end) break;
      const next = timers.shift();
      now = Math.max(now, next.at);
      next.fn();
    }
    now = end;
  };
  // The next picture of the open request, on every stream of it.
  it.show = async more => { it.shows = picture(more); for (const p of it.streams) p.put(packet(it.shows)); await it.run(20); };
  // What Phantab says of the page's text fields.
  it.fields = async (list, more = {}) => {
    for (const p of it.streams) p.put(packet({ kind: 'fields', fields: { list, focus: list.some(f => f.focus), ...more } }, 0));
    await it.run(20);
  };
  // The phone's own keyboard: up or down, and what it leaves in the input it types into.
  it.keyboard = up => { it.viewport.height = up ? 330 : HIGH; it.resized(); };
  it.typed = change => { const at = document.activeElement; at.value = change(at.value); at.oninput({}); };
  // A finger or the mouse on the picture, at a place on the screen. As in a browser, the page hears of it
  // first, and of the touch's end last.
  // The page hears of any press or key first, and may keep it from what it is on.
  it.hears = (type, target, at) => {
    let on = true;
    listeners[type]?.({ target, ...at, preventDefault() {}, stopPropagation() { on = false; } });
    return on;
  };
  it.finger = (type, x, y, id = 1, pointerType = 'touch', on = nodes.screen) => {
    if (type === 'down' && !it.hears('pointerdown', on, { clientX: x, clientY: y })) return;
    on['onpointer' + type]({ type: 'pointer' + type, pointerType, pointerId: id, button: 0, clientX: x, clientY: y, preventDefault() {} });
    if (type === 'up' && pointerType === 'touch') on.ontouchends({ cancelable: true, preventDefault() {} });
  };
  it.tap = (x, y, how) => { it.finger('down', x, y, 1, how); it.finger('up', x, y, 1, how); };
  it.sent = () => acts.filter(a => !['stream', 'frame'].includes(a.action)).map(a => a.args.type ?? a.action);
  it.rows = () => nodes.rest.children.map(row => row.children[0].textContent);
  await it.run(100);
  return it;
}
// The middle of the picture on the stage of a phone.
const MIDDLE = [195, STAGE.top + HIGH * .56 / 2];
const near = (a, b) => assert.ok(Math.abs(a - b) < .5, a + ' is not ' + b);

// ---- One page: what needs the owner comes to the top of it, and goes.

test('a request opens at the top by itself, live, and goes when it is over', async () => {
  const { nodes, data, calls, run } = await live({ pages: 1 });
  assert.equal(nodes.needs.hidden, true);
  assert.equal(nodes.count.hidden, true);
  data.waiting = [request('r1')];
  await run(1200);
  assert.equal(nodes.needs.hidden, false);
  assert.deepEqual([nodes.site.textContent, nodes.note.textContent], ['shop.example', 'Do r1']);
  assert.equal(nodes.stage.classList.contains('away'), false);
  assert.equal(nodes.done.disabled, false);
  data.waiting = [];
  await run(1200);
  assert.equal(nodes.needs.hidden, true);
  assert.match(nodes.message.textContent, /shop\.example no longer needs you/);
  assert.equal(calls.filter(c => c.startsWith('select')).length, 1);
  await run(7000);
  assert.equal(nodes.message.textContent, '');
});

test('a second request waits in a row and never takes the place of the one in use', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.run(700);
  it.data.waiting.push(request('r2'), request('r3'));
  await it.run(1100);
  assert.deepEqual(it.rows(), ['r2.example', 'r3.example']);
  assert.equal(it.nodes.note.textContent, 'Do r1');
  // Scrolled down to the agents, only the count says so; nothing scrolls by itself.
  it.see(false);
  assert.deepEqual([it.nodes.count.hidden, it.nodes.count.textContent], [false, '3 waiting']);
  assert.equal(it.jumps.length, 0);
  it.nodes.count.onclick();
  assert.equal(it.jumps.length, 1);
  // The one chosen stays chosen, and the first goes back to its row.
  it.nodes.rest.children[1].onclick();
  await it.run(3000);
  assert.equal(it.nodes.note.textContent, 'Do r3');
  assert.deepEqual(it.rows(), ['r1.example', 'r2.example']);
  assert.equal(it.held.size, 1, 'the first one\'s view was given up');
  // Done with it: the longest waiting comes next.
  it.data.waiting = it.data.waiting.filter(r => r.id !== 'r3');
  await it.nodes.done.onclick();
  await it.run(1000);
  assert.equal(it.nodes.note.textContent, 'Do r1');
  assert.equal(it.nodes.message.textContent, 'Done. Your agent has it back.');
});

test('a check that went away near its 15 minutes is not said to be back with the agent', async () => {
  for (const [seconds, says] of [[60, 'Done. Your agent has it back.'], [890, 'This check is over.']]) {
    const it = await live({ waiting: [request('r1', { kind: 'verification', seconds })] });
    await it.run(700);
    it.tap(200, 100);
    it.data.waiting = [];
    await it.run(3000);
    assert.equal(it.nodes.message.textContent, says);
  }
  // Touched early, then the phone was locked until after its time.
  const it = await live({ waiting: [request('r1', { seconds: 120 })] });
  await it.run(700);
  it.tap(200, 100);
  await it.run(500);
  it.document.hidden = true;
  it.listeners.visibilitychange({ type: 'visibilitychange' });
  it.data.waiting = [];
  await it.run(800000);
  it.document.hidden = false;
  it.listeners.visibilitychange({ type: 'visibilitychange' });
  await it.run(3000);
  assert.equal(it.nodes.message.textContent, 'This check is over.');
});

test('the next request ignores a finger that was still on the last one', async () => {
  const it = await live({ waiting: [request('r1'), request('r2')] });
  await it.run(700);
  it.data.waiting.shift();
  await it.nodes.done.onclick();
  await it.run(100);
  assert.equal(it.nodes.note.textContent, 'Do r2');
  assert.equal(it.nodes.card.inert, true);
  await it.run(700);
  assert.equal(it.nodes.card.inert, false);
});

test('requests that change quickly each ignore that finger for as long', async () => {
  const it = await live({ waiting: [request('r1'), request('r2'), request('r3')] });
  await it.run(700);
  it.nodes.rest.children[0].onclick();
  await it.run(400);
  it.nodes.rest.children[1].onclick();
  await it.run(400);
  assert.equal(it.nodes.card.inert, true);
  await it.run(300);
  assert.equal(it.nodes.card.inert, false);
});

test('a view that lapsed while the phone was away opens again by itself', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.run(700);
  it.held.clear();
  await it.run(1500);
  assert.equal(it.calls.filter(c => c === 'select r1').length, 2);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
});

test('a request that says it ended opens again while the list still has it', async () => {
  let ended = true;
  const it = await live({ waiting: [request('r1')], reply: ({ action }) =>
    ended && action === 'stream' ? { error: 'This handoff has ended.' } : undefined });
  await it.run(1000);
  assert.equal(it.nodes.needs.hidden, false);
  ended = false;
  await it.run(1500);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
  assert.equal(it.nodes.done.disabled, false);
});

test('Done that did not go through says so, and the page is there to press it again', async () => {
  let ended = true;
  const it = await live({ waiting: [request('r1', { kind: 'handoff' })],
    reply: ({ action }) => ['done', 'handback'].includes(action) && (ended ? { error: 'This handoff has ended.' } : (it.data.waiting = [], undefined)) });
  await it.run(1000);
  it.nodes.done.onclick();
  await it.run(1500);
  assert.equal(it.nodes.hint.textContent, 'That did not go through. Try again.');
  assert.deepEqual([it.nodes.needs.hidden, it.nodes.done.disabled], [false, false]);
  ended = false;
  it.nodes.done.onclick();
  await it.run(1500);
  assert.equal(it.nodes.needs.hidden, true);
  assert.equal(it.nodes.message.textContent, 'Done. Your agent has it back.');
});

const HERE = { state: 'inline', panel: 'here', request: 'r1b' };
// `moved` answers both what the page asks by itself (`bring`) and what the owner asked for (`here`).
const inChrome = moved => action => action === 'select' ? { state: 'elsewhere', here: true } : ['bring', 'here'].includes(action) ? moved() : undefined;
// How often each was asked.
const asked = (it, id = 'r1') => ['bring', 'here'].map(action => it.calls.filter(c => c === action + ' ' + id).length);
const see = (it, hidden) => { it.document.hidden = hidden; it.listeners.visibilitychange({ type: 'visibilitychange' }); };

test('a page open in Chrome comes here by itself', async () => {
  let it;
  const answer = inChrome(() => { it.data.waiting = [request('r1b', { kind: 'handoff' })]; return HERE; });
  it = await live({ answer });
  it.held.add('here');
  it.data.waiting = [request('r1', { kind: 'handoff' })];
  await it.run(1500);
  assert.deepEqual(asked(it), [1, 0]);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.hidden], [true, false, false]);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
  await it.run(3000);
  assert.deepEqual(it.rows(), []);
  assert.equal(it.nodes.message.textContent, '');
});

test('a page in sight that nobody touched for a while brings it too, with nothing to press', async () => {
  const it = await live({ answer: inChrome(() => HERE) });
  it.held.add('here');
  await it.run(180000);
  it.data.waiting = [request('r1', { kind: 'handoff' })];
  await it.run(1500);
  assert.deepEqual(asked(it), [1, 0]);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.disabled], [true, false, false]);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
});

test('a locked phone or a background tab brings nothing until it is in sight again', async () => {
  const it = await live({ answer: inChrome(() => HERE) });
  it.held.add('here');
  await it.run(1000);
  see(it, true);
  it.data.waiting = [request('r1', { kind: 'handoff' })];
  await it.run(9000);
  // A connection that comes back is not somebody looking.
  it.listeners.online({ type: 'online' });
  await it.run(9000);
  assert.deepEqual(asked(it), [0, 0]);
  see(it, false);
  await it.run(1500);
  assert.deepEqual(asked(it), [1, 0]);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
});

test('a page Chrome does not bring here is asked for again only by the owner', async () => {
  let works = false;
  const it = await live({ waiting: [request('r1', { kind: 'handoff' })], answer: inChrome(() => works ? HERE : { state: 'unavailable' }) });
  it.held.add('here');
  await it.run(9000);
  assert.deepEqual(asked(it), [1, 0]);
  assert.match(it.nodes.hint.textContent, /Chrome would not bring it here/);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.chrome.hidden, it.nodes.stage.hidden, it.nodes.done.hidden], [false, false, true, true]);
  assert.equal(it.nodes.here.textContent, 'Try again');
  works = true;
  it.nodes.here.onclick();
  await it.run(300);
  assert.deepEqual(asked(it), [1, 1]);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.hidden], [true, false, false]);
});

test('on the computer itself it opens by itself too, at either address', async () => {
  const start = inChrome(() => HERE);
  for (const at of [
    { pathname: '/view/live', hash: '#launch', answer: action => action === 'start' ? { session: 'here' } : start(action) },
    { answer: action => action === 'connect' ? { computer: true } : start(action) }
  ]) {
    const it = await live({ waiting: [request('r1', { kind: 'handoff' })], ...at });
    it.held.add('here');
    await it.run(1500);
    assert.equal(it.nodes.connect.hidden, true);
    assert.deepEqual(asked(it), [1, 0]);
    assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.disabled], [true, false, false]);
    assert.deepEqual([it.nodes.chrome.hidden, it.nodes.chrome.textContent], [false, 'Open in Chrome']);
  }
});

// The computer's own page, where `r1` is in Chrome because the owner put it there.
async function putInChrome() {
  let kept = false;
  const first = request('r1', { kind: 'handoff' });
  const it = await live({ waiting: [first], answer: (action, id) => {
    if (action === 'connect') return { computer: true };
    if (action === 'focus') { kept = first.kept = true; return { state: 'opened' }; }
    if (id === 'r1' && action === 'here') { kept = first.kept = false; return HERE; }
    if (id === 'r1' && action === 'select' && kept) return { state: 'elsewhere', here: true, kept };
  } });
  it.held.add('here');
  await it.run(1000);
  assert.equal(it.nodes.stage.hidden, false);
  it.nodes.chrome.onclick();
  await it.run(9000);
  return it;
}

test('Open in Chrome keeps a page there until the owner wants it here', async () => {
  const it = await putInChrome();
  assert.deepEqual(asked(it), [0, 0]);
  assert.match(it.nodes.hint.textContent, /open in Chrome on the computer/);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.here.textContent, it.nodes.stage.hidden], [false, 'Do it here', true]);
  it.nodes.here.onclick();
  await it.run(300);
  assert.deepEqual(asked(it), [0, 1]);
  assert.equal(it.nodes.stage.hidden, false);
});

test('a page kept in Chrome holds up no other request, and opens from its row', async () => {
  const it = await putInChrome();
  it.data.waiting.push(request('r2'));
  await it.run(1500);
  assert.deepEqual([it.nodes.note.textContent, it.nodes.stage.hidden, it.nodes.done.disabled], ['Do r2', false, false]);
  assert.deepEqual(it.rows(), ['r1.example']);
  assert.deepEqual(asked(it), [0, 0]);
  it.nodes.rest.children[0].onclick();
  await it.run(500);
  assert.deepEqual(asked(it), [0, 1]);
  assert.equal(it.nodes.note.textContent, 'Do r1');
});

test('a passkey, or a page Chrome would not bring, holds up no other request', async () => {
  const passkey = await live({ waiting: [request('r1', { kind: 'passkey' }), request('r2')],
    answer: (action, id) => action === 'select' && id === 'r1' && { state: 'elsewhere', here: false } });
  await passkey.run(1500);
  assert.deepEqual([passkey.nodes.note.textContent, passkey.nodes.stage.hidden, passkey.rows()], ['Do r2', false, ['r1.example']]);

  const refused = inChrome(() => ({ state: 'unavailable' }));
  const failed = await live({ waiting: [request('r1', { kind: 'handoff' })], answer: (action, id) => id === 'r1' ? refused(action) : undefined });
  await failed.run(1500);
  failed.data.waiting.push(request('r2'));
  await failed.run(5000);
  assert.deepEqual([failed.nodes.note.textContent, failed.nodes.stage.hidden, failed.rows()], ['Do r2', false, ['r1.example']]);
  assert.deepEqual(asked(failed), [1, 0]);

  // Two of them do not take turns on the card.
  const both = await live({ waiting: [request('r1', { kind: 'handoff' }), request('r2', { kind: 'handoff' })],
    answer: action => action === 'select' && { state: 'elsewhere', here: false } });
  await both.run(5000);
  const shown = new Set();
  for (let i = 0; i < 20; i++) { await both.run(500); shown.add(both.nodes.note.textContent); }
  assert.equal(shown.size, 1, [...shown].join());
});

test('a passkey stays on the computer', async () => {
  const it = await live({ waiting: [request('r1', { kind: 'passkey' })], answer: action =>
    action === 'select' && { state: 'elsewhere', here: false } });
  assert.match(it.nodes.hint.textContent, /Approve this one on the computer/);
  assert.equal(it.nodes.here.hidden, true);
  assert.deepEqual([it.nodes.chrome.hidden, it.nodes.chrome.textContent], [false, 'Show it on the computer']);
});

test('taking control of an agent\'s page opens it at the top', async () => {
  const it = await live({ pages: 1, answer: action => action === 'take' && { state: 'inline', panel: 'mine', request: 't1' } });
  it.held.add('mine');
  const [box, acts] = it.nodes.active.children[0].children;
  assert.equal(acts.hidden, true);
  box.onclick();
  await it.run(300);
  assert.equal(acts.hidden, false);
  assert.equal(it.calls.at(-1).startsWith('expand') || it.calls.includes('expand p0'), true);
  it.data.waiting = [request('t1', { kind: 'handoff' })];
  await acts.children[0].onclick();
  await it.run(1500);
  assert.equal(it.nodes.needs.hidden, false);
  assert.equal(acts.hidden, true);
  assert.equal(it.jumps.at(-1).behavior, 'auto');
  await it.nodes.done.onclick();
  assert.equal(it.acts.at(-1).action, 'handback');
});

test('taking control on the computer itself opens its window there', async () => {
  const it = await live({ pages: 1, pathname: '/view/live', hash: 'launch', answer: action =>
    action === 'start' ? { session: 'here' } : action === 'take' && { state: 'opened' } });
  const [box, acts] = it.nodes.active.children[0].children;
  box.onclick();
  await acts.children[0].onclick();
  assert.equal(it.nodes.message.textContent, 'It’s yours, in Chrome on this computer.');
  assert.equal(acts.hidden, true);
});

// ---- The agents' pages.

test('with more agents than streams every tile keeps getting its turn', async () => {
  const it = await live({ pages: 7 }), { shown, refused, run } = it;
  await run(60000);
  assert.equal(Object.keys(shown).length, 7);
  for (const [id, times] of Object.entries(shown)) {
    const gaps = times.map((t, i) => t - (times[i - 1] ?? 0));
    assert.ok(Math.max(...gaps, 60000 - times.at(-1)) < 9000, id + ' stood still for ' + Math.max(...gaps) + ' ms');
  }
  assert.equal(refused.length, 0);
  assert.equal(it.most, 4);
});

test('every tile shows something before any gets a second turn', async () => {
  const it = await live({ pages: 6, waiting: [request('r1')] }), { nodes, shown, run } = it;
  await run(1000);
  assert.equal(Object.keys(shown).length, 6, 'two streams beside the open request, and six tiles');
  for (const tile of nodes.active.children) assert.equal(tile.children[0].children[0].hidden, false);
});

test('pages that cannot be streamed do not hold the others up', async () => {
  const stuck = ['p0', 'p1', 'p2', 'p3'];
  const { shown, run } = await live({ pages: 8, answer: (action, id) =>
    action === 'preview' && stuck.includes(id) && { ok: false, status: 403 } });
  await run(60000);
  for (const id of ['p4', 'p5', 'p6', 'p7']) {
    const times = shown[id] ?? [], gaps = times.map((t, i) => t - (times[i - 1] ?? 0));
    assert.ok(Math.max(...gaps, 60000 - (times.at(-1) ?? 0)) < 15000, id + ' stood still for ' + Math.max(...gaps, 60000 - (times.at(-1) ?? 0)) + ' ms');
  }
});

test('four agents or fewer stream without a break', async () => {
  const { calls, run } = await live({ pages: 4 });
  await run(20000);
  assert.equal(calls.filter(c => c.startsWith('preview')).length, 4);
});

// ---- Staying connected.

test('the plain address opens Live by itself, and so does a link from before it was enough', async () => {
  for (const hash of ['', '#connect-' + 'a'.repeat(48)]) {
    const it = await live({ hash, pages: 1 });
    await it.run(60000);
    assert.equal(it.path, '/view');
    assert.equal(it.nodes.connect.hidden, true);
    assert.deepEqual([it.nodes.active.children.length, it.acts.length], [1, 0]);
    assert.equal(it.calls.filter(c => c.startsWith('connect')).length, 1, 'once, with nothing to renew');
    assert.ok(it.calls.includes('connect'), 'and with no code');
  }
});

test('a page whose cookie is no longer known goes on by itself', async () => {
  let known = false;
  const it = await live({ pages: 1, answer: action => {
    if (action === 'connect') known = true;
    return !known && { ok: false, status: 403 };
  } });
  await it.run(1000);
  known = false;
  await it.run(3000);
  assert.equal(it.calls.filter(c => c === 'connect').length, 2);
  assert.deepEqual([it.nodes.connect.hidden, it.nodes.active.children.length], [true, 1]);
});

test('an address that is not set up yet says so, and opens once it is', async () => {
  let ready = false;
  const it = await live({ pages: 1, answer: () => !ready && { ok: false, status: 403 } });
  await it.run(5000);
  assert.equal(it.nodes.connect.hidden, false);
  assert.equal(it.nodes.connect.children[0].textContent, 'Phantab Live is not set up at this address');
  ready = true;
  await it.run(16000);
  assert.deepEqual([it.nodes.connect.hidden, it.nodes.active.children.length], [true, 1]);
});

test('a dropped connection keeps everything in place, takes no input and comes back by itself', async () => {
  const it = await live({ pages: 1, waiting: [request('r1')] });
  await it.run(700);
  const draws = () => it.nodes.screen.draws.length;
  it.down = true;
  // A connection that died says nothing: only silence tells.
  for (const p of [...it.streams]) p.end();
  await it.run(5000);
  assert.equal(it.nodes.needs.hidden, false);
  assert.equal(it.nodes.stage.classList.contains('away'), true);
  assert.equal(it.nodes.status.textContent, 'Reconnecting…');
  assert.equal(it.nodes.active.children.length, 1);
  const before = draws(), sent = it.sent().length;
  it.tap(...MIDDLE);
  await it.run(100);
  assert.equal(it.sent().length, sent);
  it.down = false;
  await it.run(6000);
  assert.ok(draws() > before);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
  assert.equal(it.nodes.status.textContent, '');
});

test('a page with nothing on it asks a few times a minute, and shows a new request at once', async () => {
  const it = await live();
  await it.run(5000);
  const before = it.calls.length;
  await it.run(60000);
  assert.ok(it.calls.length - before <= 6, it.calls.length - before + ' calls in a minute');
  assert.equal(it.nodes.empty.hidden, false);
  it.data.waiting = [request('r1')];
  await it.run(900);
  assert.equal(it.nodes.needs.hidden, false);
  // With something to keep current it asks every second again, for the request's lease.
  const lists = it.calls.filter(c => c === 'list').length;
  await it.run(5000);
  assert.ok(it.calls.filter(c => c === 'list').length - lists >= 4);
});

for (const [name, more] of [['with nothing on it', {}], ['with agents at work', { pages: 3 }], ['with a request open', { pages: 1, waiting: [request('r1')] }]])
  test('hidden, a page ' + name + ' asks nothing and runs no clock, and comes back at once', async () => {
    const it = await live(more);
    await it.run(3000);
    it.document.hidden = true;
    it.listeners.visibilitychange();
    // What was said a moment ago may still fade, and the stand-in's own streams end.
    await it.run(10000);
    const before = it.calls.length + it.acts.length;
    assert.equal(it.clocks(), 0);
    it.data.waiting = [request('r2')];
    await it.run(3600000);
    assert.equal(it.calls.length + it.acts.length, before);
    it.document.hidden = false;
    it.listeners.visibilitychange();
    await it.run(300);
    assert.equal(it.nodes.needs.hidden, false);
    assert.equal(it.nodes.stage.classList.contains('away'), false);
    assert.equal(it.nodes.status.textContent, '');
  });

for (const pages of [0, 2])
  test('a question the network never answers does not hold up coming back, ' + pages + ' agents', async () => {
    const it = await live({ pages });
    it.frozen = true;
    await it.run(3000);
    it.document.hidden = true;
    it.listeners.visibilitychange();
    await it.run(2000);
    it.frozen = false;
    it.document.hidden = false;
    it.data.waiting = [request('r1')];
    it.listeners.visibilitychange();
    await it.run(400);
    assert.equal(it.nodes.needs.hidden, false);
    assert.equal(it.nodes.status.textContent, '');
  });

test('an open page comes back by itself after a restart, on every kind of page', async () => {
  for (const pages of [0, 2]) {
    const it = await live({ pages });
    await it.run(3000);
    it.down = true;
    await it.run(120000);
    assert.equal(it.nodes.status.textContent, 'Reconnecting…');
    it.down = false;
    await it.run(5500);
    assert.equal(it.nodes.status.textContent, '');
    assert.equal(it.nodes.connect.hidden, true);
  }
});

test('looking away and back again and again is no lost connection', async () => {
  const it = await live();
  for (let i = 0; i < 4; i++) {
    await it.run(1500);
    for (const hidden of [true, false]) {
      it.document.hidden = hidden;
      it.listeners.visibilitychange();
      await it.run(20);
      assert.equal(it.nodes.status.textContent, '');
    }
  }
});

for (const pages of [0, 1, 2])
  test('a network that swallows everything is said within half a minute, ' + pages + ' agents', async () => {
    const it = await live({ pages });
    await it.run(3000);
    it.frozen = true;
    await it.run(28000);
    assert.equal(it.nodes.status.textContent, 'Reconnecting…');
    it.frozen = false;
    await it.run(16000);
    assert.equal(it.nodes.status.textContent, '');
  });

test('a request shows within a second whenever it comes to a page with nothing on it', async () => {
  for (let at = 0; at < 11000; at += 250) {
    const it = await live();
    await it.run(2000 + at);
    it.data.waiting = [request('r1')];
    await it.run(800);
    assert.equal(it.nodes.needs.hidden, false, 'after ' + at + ' ms');
  }
});

test('after an update the page starts again as the new one, but not under the owner\'s hands', async () => {
  const update = async (it, ms = 5000) => {
    await it.run(3000);
    it.data.version = '1.0.1';
    await it.run(ms);
    return it.reloads;
  };
  assert.equal(await update(await live()), 0, 'the long question is still open');
  assert.equal(await update(await live(), 10500), 1);
  assert.equal(await update(await live({ pages: 1 })), 1);
  // Loaded out of sight, it asks nothing until after the update.
  const unseen = await live({ pages: 1, hidden: true });
  assert.equal(await update(unseen), 0);
  unseen.document.hidden = false;
  unseen.listeners.visibilitychange();
  await unseen.run(300);
  assert.equal(unseen.reloads, 1);

  const used = await live({ waiting: [request('r1')] });
  await used.run(3000);
  used.tap(...MIDDLE);
  assert.equal(await update(used), 0, 'a request in use');
  used.data.waiting = [];
  await used.run(2500);
  assert.equal(used.reloads, 1);
  const handing = await live({ waiting: [request('r1')], reply: ({ action }) => ['done', 'handback'].includes(action) && new Promise(() => {}) });
  await handing.run(3000);
  handing.nodes.done.onclick();
  assert.equal(await update(handing), 0, 'a request being handed back');
  const large = await live({ pages: 1 });
  await large.run(3000);
  large.nodes.active.children[0].children[0].onclick();
  assert.equal(await update(large), 0, 'an agent\'s page being watched');
  const link = await live({ hash: '#linkkey', pages: 1 });
  link.linked = true;
  link.held.add('linkkey');
  assert.equal(await update(link), 0, 'one check\'s link, which the page alone remembers');
  // The computer's own page would lose the key it holds in memory.
  const own = await live({ pathname: '/view/live', hash: '#launch', pages: 1, answer: a => a === 'start' ? { session: 's' } : undefined });
  assert.equal(await update(own), 0, 'the computer\'s own page');
});

test('the page starts again only once the new one is there to load', async () => {
  const it = await live({ pages: 1 });
  await it.run(3000);
  it.pageless = true;
  it.data.version = '1.0.1';
  await it.run(15000);
  assert.equal(it.reloads, 0);
  assert.equal(it.nodes.status.textContent, '');
  it.pageless = false;
  await it.run(31000);
  assert.equal(it.reloads, 1);
});

test('neither does it take the version it is, or some other page, for the new one', async () => {
  for (const page of ["<title>Phantab Live</title> const version = '1.0.0';", '<title>Sign in to this network</title>']) {
    const it = await live({ pages: 1 });
    await it.run(3000);
    it.data.version = '1.0.1';
    it.page = page;
    await it.run(120000);
    assert.equal(it.reloads, 0);
    assert.ok(it.looks > 1 && it.looks < 6, it.looks + ' looks');
  }
});

test('an update never comes between: a touch, typing not sent yet, a page on its way here, or out of sight', async () => {
  const during = async (it, act, ms = 1200) => {
    await it.run(3000);
    it.slow = 1500;
    it.data.version = '1.0.1';
    await it.run(1200);
    assert.equal(it.looks, 1, 'the new page is being fetched');
    act(it);
    await it.run(ms);
    assert.equal(it.reloads, 0);
  };
  await during(await live({ waiting: [request('r1')] }), it => it.tap(...MIDDLE));
  const away = await live({ pages: 1 });
  await during(away, it => { it.document.hidden = true; it.listeners.visibilitychange(); }, 60000);
  away.document.hidden = false;
  away.listeners.visibilitychange();
  await away.run(5000);
  assert.equal(away.reloads, 1);

  const open = await live({ waiting: [request('r1')] });
  await open.run(3000);
  await open.fields([], { focus: true, check: true });
  open.nodes.tip.onclick();
  await open.run(200);
  assert.equal(open.sent().length, 0);
  open.data.version = '1.0.1';
  await open.run(5000);
  assert.equal(open.reloads, 0, 'a keyboard that is open');

  const start = inChrome(() => new Promise(() => {}));
  const coming = await live({ waiting: [request('r1', { kind: 'handoff' })], answer: start });
  await coming.run(1000);
  assert.deepEqual(asked(coming), [1, 0]);
  coming.data.version = '1.0.1';
  await coming.run(5000);
  assert.equal(coming.reloads, 0, 'a page on its way here');

  // Pressed, and Phantab has not yet said where the page is.
  let silent = false;
  const pressed = await live({ waiting: [request('r1', { kind: 'handoff' })],
    answer: action => action !== 'select' ? undefined : silent ? new Promise(() => {}) : { state: 'elsewhere', here: false } });
  await pressed.run(1000);
  silent = true;
  pressed.nodes.here.onclick();
  pressed.data.version = '1.0.1';
  await pressed.run(5000);
  assert.equal(pressed.reloads, 0, 'a page asked for');
});

test('unlocking the phone says nothing of a connection that never failed', async () => {
  const it = await live({ answer: undefined });
  await it.run(3000);
  const says = [];
  // Each comes while the question before it is still unanswered.
  it.frozen = true;
  for (const [hidden, event] of [[true, 'visibilitychange'], [false, 'visibilitychange'], [false, 'online']]) {
    it.document.hidden = hidden;
    it.listeners[event]({ type: event });
    await it.run(5);
    says.push(it.nodes.status.textContent);
  }
  it.frozen = false;
  await it.run(1000);
  assert.deepEqual([...says, it.nodes.status.textContent], ['', '', '', '']);
});

test('a page back in sight asks what there is at once, not for the next thing to come', async () => {
  const it = await live({ answer: undefined });
  await it.run(3000);
  for (const [hidden, event] of [[true, 'visibilitychange'], [false, 'visibilitychange'], [false, 'online']]) {
    it.document.hidden = hidden;
    it.frozen = !hidden && event !== 'online';
    const from = it.calls.length;
    it.listeners[event]({ type: event });
    await it.run(400);
    if (!hidden) assert.equal(it.calls[from], 'list', event);
  }
});

test('a silent stream counts as dead and is opened again', async () => {
  let deaf = true;
  // Nothing ever comes, and only the page can end it.
  const reply = ({ action, signal }) => action === 'stream' && deaf ? { ok: true, status: 200,
    headers: { get: () => 'application/octet-stream' },
    body: { getReader: () => ({ read: () => new Promise((_, no) => signal.addEventListener('abort', () => no(new Error('aborted')))) }) } } : undefined;
  const it = await live({ waiting: [request('r1')], reply });
  await it.run(1000);
  deaf = false;
  await it.run(7500);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
});

// ---- One request's own link.

test('a link to one request opens it on the same page, and its end ends it', async () => {
  let over = false;
  const it = await live({ hash: '#linkkey', answer: action => action === 'connect' && { ok: false, status: 403 },
    reply: () => over ? { error: 'This handoff has ended.' } : undefined });
  await it.run(500);
  assert.equal(it.path, '/view');
  assert.deepEqual([it.nodes.needs.hidden, it.nodes.connect.hidden, it.nodes.chrome.hidden], [false, true, true]);
  assert.equal(it.acts[0].key, 'linkkey');
  over = true;
  for (const p of [...it.streams]) p.end();
  await it.run(1500);
  assert.equal(it.nodes.needs.hidden, true);
  assert.equal(it.nodes.message.textContent, 'This request has ended.');
});

test('where Live is open too, a link\'s request is not also a row, and does not open again once done', async () => {
  let over = false;
  const it = await live({ hash: '#linkkey', reply: ({ key }) =>
    over && key === 'linkkey' ? { error: 'This handoff has ended.' } : undefined });
  it.linked = 'r1';
  it.data.waiting = [request('r1'), request('r2', { site: 'https://shop.example' })];
  await it.run(1500);
  assert.deepEqual(it.rows(), ['shop.example'], 'another request from the same site still shows');
  await it.nodes.done.onclick();
  over = true;
  for (const p of [...it.streams]) p.end();
  await it.run(1500);
  assert.equal(it.nodes.message.textContent, 'Done. Your agent has it back.');
  assert.equal(it.nodes.note.textContent, 'Do r2');
  assert.equal(it.calls.includes('select r1'), false);
});

test('without a link, an address that is not set up asks for nothing and shows nothing', async () => {
  const it = await live({ answer: () => ({ ok: false, status: 403 }) });
  await it.run(5000);
  assert.equal(it.acts.length, 0);
  assert.deepEqual([it.nodes.needs.hidden, it.nodes.recent.hidden, it.nodes.connect.hidden], [true, true, false]);
});

// ---- The open request: its picture, and the owner's input.

test('only the host is shown, and the agent\'s note is literal', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.show({ url: 'https://user:pwd@shop.example/secret?code=abc#token', handoffNote: 'Review <a>this</a> & continue' });
  assert.equal(it.nodes.site.textContent, 'shop.example');
  assert.equal(it.nodes.note.textContent, 'Review <a>this</a> & continue');
});

test('a phone starts close enough to read, and a tap lands on what is under it', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.run(700);
  near(it.nodes.screen.getBoundingClientRect().width, 780);
  assert.equal(it.nodes.fit.hidden, true, 'two fingers zoom it');
  it.tap(...MIDDLE);
  await it.run(200);
  assert.deepEqual(it.sent(), ['down', 'up']);
  near(it.acts.at(-1).args.x, 550);
  near(it.acts.at(-1).args.y, 320);
  assert.match(it.acts.at(-1).args.controller, /^\d+(-\d+){3}$/);
});

test('one finger scrolls, a held press drags and two fingers zoom', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.run(700);
  const [x, y] = MIDDLE;
  // First what the stage hides, then the site itself.
  it.finger('down', x, y);
  it.finger('move', x, y - 20);
  await it.run(200);
  assert.deepEqual(it.sent(), []);
  it.finger('move', x, y - 120);
  it.finger('up', x, y - 120);
  await it.run(200);
  assert.deepEqual(it.sent(), ['scroll']);
  assert.ok(it.acts.at(-1).args.deltaY > 50);

  it.finger('down', x, y);
  await it.run(500);
  it.finger('move', x + 40, y);
  it.finger('up', x + 40, y);
  await it.run(300);
  assert.deepEqual(it.sent(), ['scroll', 'down', 'move', 'up']);

  const width = it.nodes.screen.getBoundingClientRect().width;
  it.finger('down', x - 20, y, 1);
  it.finger('down', x + 20, y, 2);
  it.finger('move', x + 60, y, 2);
  it.finger('up', x + 60, y, 2);
  it.finger('up', x - 20, y, 1);
  await it.run(500);
  assert.equal(it.sent().length, 4);
  assert.ok(it.nodes.screen.getBoundingClientRect().width > width);
});

test('a check gets every touch as it is, cropped to it, and says when it is not solved yet', async () => {
  const clip = { x: 30, y: 50, width: 200, height: 100, scale: 2 };
  const it = await live({ waiting: [request('r1')], bitmap: { width: 780, height: 1688 },
    shows: picture({ image: { x: 0, y: 0, width: 390, height: 844 }, clip, checking: true, zoomed: true }),
    reply: ({ action }) => action === 'done' ? { error: 'Check still visible' } : undefined });
  await it.run(700);
  // The picture is twice the page's CSS pixels: the crop is taken from its own pixels.
  assert.deepEqual(it.nodes.screen.draws.at(-1), [60, 100, 400, 200, 0, 0, 400, 200]);
  const at = it.nodes.screen.getBoundingClientRect();
  const from = [at.left + at.width / 4, at.top + at.height / 2];
  it.finger('down', ...from);
  await it.run(60);
  it.finger('move', at.left + at.width / 2, from[1]);
  it.finger('up', at.left + at.width * .75, from[1]);
  await it.run(300);
  assert.deepEqual(it.acts.slice(-3).map(a => [a.args.type, a.args.x, a.args.y]), [['down', 80, 100], ['move', 130, 100], ['up', 180, 100]]);
  // It goes back by itself once it passes. **Done** is there for one that did not notice.
  assert.deepEqual([it.nodes.done.hidden, it.nodes.itself.hidden, it.nodes.skip.hidden], [true, false, false]);
  await it.run(8000);
  assert.deepEqual([it.nodes.done.hidden, it.nodes.itself.hidden], [false, true]);
  await it.nodes.done.onclick();
  assert.equal(it.nodes.hint.textContent, 'Check still visible');
  assert.equal(it.nodes.card.inert, false);
  it.nodes.fit.onclick();
  await it.run(200);
  assert.equal(it.acts.at(-1).args.whole, true);
  await it.nodes.skip.onclick();
  assert.equal(it.acts.at(-1).action, 'decline');
  assert.equal(it.nodes.message.textContent, 'Skipped.');
});

test('a check Phantab did not find opens on what the page holds, and Closer goes back there', async () => {
  const it = await live({ waiting: [request('r1')], drawn: [.02, .05, .27, .3], shows: picture({ checking: true }) });
  await it.run(700);
  // Where the box is on the screen: near, whole and in the middle.
  const seen = () => {
    const at = it.nodes.screen.getBoundingClientRect(), [left, top, right, bottom] = it.drawn;
    return { left: at.left + left * at.width, right: at.left + right * at.width, top: at.top + top * at.height, bottom: at.top + bottom * at.height };
  };
  const close = () => {
    const box = seen(), high = parseFloat(it.nodes.stage.style.height);
    assert.ok(box.right - box.left > 300 && box.left >= 0 && box.right <= WIDE, JSON.stringify(box));
    assert.ok(box.top >= STAGE.top && box.bottom <= STAGE.top + high, JSON.stringify(box));
    assert.equal(it.nodes.fit.textContent, 'Whole page');
  };
  close();
  it.nodes.fit.onclick();
  near(it.nodes.screen.getBoundingClientRect().width, WIDE);
  await it.show({ checking: true });
  await it.run(1100);
  assert.equal(it.nodes.fit.textContent, 'Closer');
  it.nodes.fit.onclick();
  close();
  // What the page adds comes into sight, but not under a finger.
  const box = seen();
  it.finger('down', (box.left + box.right) / 2, (box.top + box.bottom) / 2);
  await it.run(1100);
  const { transform } = it.nodes.screen.style;
  it.drawn = [.02, .05, .27, .6];
  await it.show({ checking: true });
  assert.equal(it.nodes.screen.style.transform, transform);
  it.finger('up', (box.left + box.right) / 2, (box.top + box.bottom) / 2);
  await it.run(1100);
  assert.ok(seen().bottom <= STAGE.top + parseFloat(it.nodes.stage.style.height));
  // Once Phantab finds it, its close-up starts at its own size.
  await it.show({ checking: true, zoomed: true, clip: { x: 30, y: 50, width: 200, height: 100, scale: 2 } });
  near(it.nodes.screen.getBoundingClientRect().width, WIDE);
});

// How near the page is shown, against all of it fitting the phone's width.
const nearness = it => it.nodes.screen.getBoundingClientRect().width / WIDE;
const CHECK = { checking: true }, BOX = [.02, .05, .27, .3];

test('a check that shows up after a blank or a full page comes near by itself, though nothing changes after', async () => {
  for (const first of [null, [0, 0, 1, 1]]) {
    const it = await live({ waiting: [request('r1')], drawn: first, shows: picture(CHECK) });
    await it.run(700);
    near(nearness(it), 1);
    await it.show(CHECK);
    // The last picture, right behind one just looked at.
    it.drawn = BOX;
    await it.show(CHECK);
    await it.run(1500);
    assert.ok(nearness(it) > 2, String(nearness(it)));
  }
});

test('a check that begins under a finger, or takes the place of something larger, comes near too', async () => {
  const it = await live({ waiting: [request('r1')], drawn: [.1, .1, .7, .7] });
  await it.run(700);
  it.finger('down', ...MIDDLE);
  it.finger('move', MIDDLE[0], MIDDLE[1] - 30);
  await it.show(CHECK);
  near(nearness(it), 1);
  it.finger('up', MIDDLE[0], MIDDLE[1] - 30);
  await it.run(1500);
  assert.ok(nearness(it) > 1.3 && nearness(it) < 2, String(nearness(it)));
  it.drawn = [.3, .3, .5, .4];
  await it.show(CHECK);
  await it.run(1500);
  assert.ok(nearness(it) > 3, String(nearness(it)));
});

test('the zoom the owner chose holds while the page changes, until Phantab shows a close-up', async () => {
  const pinch = it => {
    const [x, y] = [195, STAGE.top + 80];
    it.finger('down', x - 20, y, 1);
    it.finger('down', x + 20, y, 2);
    it.finger('move', x + 10, y, 2);
    it.finger('up', x + 10, y, 2);
    it.finger('up', x - 20, y, 1);
  };
  for (const choose of [pinch, it => it.nodes.fit.onclick()]) {
    const it = await live({ waiting: [request('r1')], drawn: BOX, shows: picture(CHECK) });
    await it.run(2000);
    choose(it);
    const { transform } = it.nodes.screen.style;
    it.drawn = [.02, .05, .45, .5];
    await it.show(CHECK);
    await it.run(1500);
    assert.equal(it.nodes.screen.style.transform, transform);
    // Found, then lost again: its page is followed as at first.
    await it.show({ ...CHECK, zoomed: true, clip: { x: 30, y: 50, width: 200, height: 100, scale: 2 } });
    it.drawn = BOX;
    await it.show(CHECK);
    const before = nearness(it);
    assert.ok(before > 2);
    it.drawn = [.02, .05, .6, .6];
    await it.show(CHECK);
    await it.run(1500);
    assert.ok(nearness(it) < before);
  }
});

test('Closer on a full page is not undone by what the page adds', async () => {
  const it = await live({ waiting: [request('r1')], drawn: [0, 0, .9, .9], shows: picture(CHECK) });
  await it.run(700);
  it.nodes.fit.onclick();
  near(nearness(it), 2);
  it.drawn = [0, 0, 1, 1];
  await it.show(CHECK);
  await it.run(1500);
  near(nearness(it), 2);
});

test('a full page with a check Phantab did not find opens whole', async () => {
  const it = await live({ waiting: [request('r1')], shows: picture({ checking: true }) });
  await it.run(700);
  near(it.nodes.screen.getBoundingClientRect().width, WIDE);
  it.nodes.fit.onclick();
  near(it.nodes.screen.getBoundingClientRect().width, 2 * WIDE);
  assert.match(it.nodes.hint.textContent, /Two fingers/);
});

test('a tap that began on one page never lands on the next', async () => {
  const it = await live({ waiting: [request('r1')] });
  await it.run(700);
  it.finger('down', ...MIDDLE);
  await it.show({ url: 'https://bank.example/pay' });
  assert.equal(it.nodes.site.textContent, 'bank.example');
  it.finger('up', ...MIDDLE);
  await it.run(200);
  assert.deepEqual(it.sent(), []);
  it.tap(...MIDDLE);
  await it.run(200);
  assert.deepEqual(it.sent(), ['down', 'up']);
});

test('a press that began on one request ends there when another opens', async () => {
  const it = await live({ waiting: [request('r1'), request('r2')] });
  await it.run(700);
  it.finger('down', ...MIDDLE, 1, 'mouse');
  await it.run(100);
  const { key } = it.acts.at(-1);
  it.nodes.rest.children[0].onclick();
  it.finger('up', ...MIDDLE, 1, 'mouse');
  await it.run(300);
  assert.deepEqual(it.acts.filter(a => a.action === 'pointer').map(a => [a.args.type, a.key]), [['down', key], ['up', key]]);
});

// ---- Typing. A tap on a field brings the keyboard up, and it goes when no field is in use.

const FIELD = { box: [500, 300, 200, 40], kind: 'text' }, SECRET = { box: [500, 380, 200, 40], kind: 'password' };
const PAD = '\u200b';
// The screen place of a spot of the page.
const spot = (it, x, y) => {
  const b = it.nodes.screen.getBoundingClientRect();
  return [b.left + x / PAGE.width * b.width, b.top + y / PAGE.height * b.height];
};
const middle = ({ box: [x, y, w, h] }) => [x + w / 2, y + h / 2];
async function form(more = {}, list = [FIELD, SECRET]) {
  const it = await live({ waiting: [request('r1')], ...more });
  await it.run(700);
  await it.fields(list);
  it.typing = () => it.document.body.classList.contains('typing');
  it.touch = async (field, on) => {
    const at = spot(it, ...middle(field));
    it.finger('down', ...at, 1, 'touch', on);
    it.finger('up', ...at, 1, 'touch', on);
  };
  return it;
}
const typedOut = it => it.acts.filter(a => ['type', 'press'].includes(a.action)).map(a => a.args.text ?? a.args.key);

test('a tap on a field brings up the keyboard while the touch ends, over the field', async () => {
  const it = await form(), { entry, secret, stage } = it.nodes;
  assert.equal(it.acts.find(a => a.action === 'stream').args.fields, true);
  it.touch(FIELD);
  // At once: Safari allows it at no other time.
  assert.equal(it.document.activeElement, entry);
  assert.deepEqual([entry.hidden, secret.hidden, it.typing()], [false, true, true]);
  await it.run(300);
  assert.deepEqual(it.sent(), ['down', 'up']);
  it.keyboard(true);
  assert.equal(stage.style.height, '290px');
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  const [x, y] = spot(it, ...middle(FIELD));
  near(parseFloat(entry.style.left) + parseFloat(entry.style.width) / 2, x);
  near(parseFloat(entry.style.top) + parseFloat(entry.style.height) / 2, y - STAGE.top);
  assert.ok(y - STAGE.top > 40 && y - STAGE.top < 250);
  it.typed(v => v + 'h');
  it.typed(v => v + 'i');
  await it.run(200);
  it.nodes.typing.onsubmit({ preventDefault() {} });
  await it.run(200);
  assert.deepEqual(typedOut(it).join(''), 'hiEnter');
});

test('a tap beside the fields clicks and brings up nothing; one on a label does', async () => {
  const it = await form({}, [{ ...FIELD, near: [[380, 300, 80, 40]] }]);
  it.tap(...spot(it, 550, 450));
  await it.run(300);
  assert.deepEqual([it.typing(), it.nodes.tip.hidden, it.sent().join()], [false, true, 'down,up']);
  it.tap(...spot(it, 420, 320));
  assert.equal(it.typing(), true);
});

test('a tap that just misses a field above or below goes into it, click and keyboard alike', async () => {
  const pressed = it => it.acts.findLast(a => a.args.type === 'up').args;
  for (const [y, to] of [[344, 338], [296, 302]]) {
    const it = await form({}, [FIELD]);
    it.tap(...spot(it, 600, y));
    assert.equal(it.typing(), true, 'at ' + y);
    await it.run(300);
    near(pressed(it).x, 600);
    near(pressed(it).y, to);
  }
  // Farther off, at its side, and beside the field in use, where suggestions are, it is a tap like any other.
  for (const [x, y, more] of [[600, 352], [496, 320], [600, 344, { focus: true }]]) {
    const it = await form({}, [{ ...FIELD, ...more }]);
    it.tap(...spot(it, x, y));
    assert.equal(it.typing(), false, x + ', ' + y);
    await it.run(300);
    near(pressed(it).y, y);
  }
  // A finger on one field is never taken for the next one.
  const it = await form({}, [FIELD, { ...SECRET, box: [500, 343, 200, 40] }]);
  it.tap(...spot(it, 600, 339));
  assert.equal(it.document.activeElement, it.nodes.entry);
  await it.run(300);
  near(pressed(it).y, 339);
});

test('scrolling, zooming and holding bring up no keyboard', async () => {
  const it = await form(), [x, y] = spot(it, ...middle(FIELD));
  it.finger('down', x, y);
  it.finger('move', x, y - 60);
  it.finger('up', x, y - 60);
  assert.equal(it.typing(), false);
  const [a, b] = spot(it, ...middle(FIELD));
  it.finger('down', a, b, 1);
  it.finger('down', a + 40, b, 2);
  it.finger('up', a + 40, b, 2);
  it.finger('up', a, b, 1);
  assert.equal(it.typing(), false);
  it.finger('down', ...spot(it, ...middle(FIELD)));
  await it.run(700);
  it.finger('up', ...spot(it, ...middle(FIELD)));
  assert.equal(it.typing(), false);
});

test('Backspace reaches text the page already had, and corrections and pastes come out right', async () => {
  const it = await form();
  await it.touch(FIELD);
  await it.run(200);
  it.typed(() => '');
  assert.equal(it.nodes.entry.value, PAD);
  await it.run(200);
  it.typed(() => PAD + 'teh');
  await it.run(200);
  it.typed(() => PAD + 'the cat');
  await it.run(400);
  assert.deepEqual(typedOut(it), ['Backspace', 'teh', 'Backspace', 'Backspace', 'he cat']);
  // Autofill puts its own text in place of everything.
  it.typed(() => 'the cat sat');
  await it.run(200);
  assert.equal(typedOut(it).at(-1), ' sat');
  assert.equal(it.nodes.entry.value, PAD + 'the cat sat');
});

test('each kind of field gets its own keyboard, and a password hides what is typed', async () => {
  const kinds = [[{ kind: 'email' }, 'email', 'go'], [{ kind: 'code', digits: true }, 'numeric', 'go'], [{ kind: 'number' }, 'decimal', 'go'],
    [{ kind: 'tel', digits: true }, 'tel', 'go'], [{ kind: 'search' }, 'search', 'search'], [{ kind: 'text', lines: true }, 'text', 'enter']];
  for (const [more, mode, key] of kinds) {
    const it = await form({}, [{ ...FIELD, ...more }]);
    await it.touch(FIELD);
    assert.deepEqual([it.nodes.entry.inputMode, it.nodes.entry.enterKeyHint], [mode, key]);
    assert.equal(it.nodes.entry.autocomplete, more.kind === 'code' ? 'one-time-code' : 'off');
  }
  const it = await form();
  await it.touch(SECRET);
  assert.equal(it.document.activeElement, it.nodes.secret);
});

test('the keyboard follows the page to its next field and goes when no field is in use', async () => {
  const it = await form();
  await it.touch(FIELD);
  await it.run(1300);
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  await it.run(9000);
  assert.equal(it.typing(), true, 'a field in use keeps it');
  it.typed(v => v + 'me');
  it.nodes.typing.onsubmit({ preventDefault() {} });
  // The page moves the focus on by itself, or after a moment.
  await it.fields([]);
  await it.run(2500);
  assert.equal(it.typing(), true);
  await it.fields([{ ...SECRET, focus: true }]);
  assert.deepEqual([it.document.activeElement, it.nodes.entry.hidden], [it.nodes.secret, true]);
  it.typed(v => v + 'pw');
  await it.run(200);
  assert.equal(typedOut(it).at(-1), 'pw');
  it.nodes.hiding.onsubmit({ preventDefault() {} });
  await it.fields([]);
  await it.run(4500);
  assert.equal(it.typing(), false);
  assert.equal(it.document.activeElement, it.document.body);
});

test('old news of the focus does not undo a tap on another field', async () => {
  const it = await form({}, [{ ...FIELD, focus: true }, SECRET]);
  await it.touch(SECRET);
  await it.fields([{ ...FIELD, box: [500, 301, 200, 40], focus: true }, SECRET]);
  assert.equal(it.document.activeElement, it.nodes.secret);
  await it.fields([FIELD, { ...SECRET, focus: true }]);
  await it.run(3000);
  assert.equal(it.document.activeElement, it.nodes.secret);
});

test('nor on a slow connection, until the page has had the tap', async () => {
  const hold = Promise.withResolvers();
  let first = true;
  const reply = ({ action }) => { if (action === 'pointer' && first) { first = false; return hold.promise; } };
  const it = await form({ reply }, [{ ...FIELD, focus: true }, SECRET]);
  await it.touch(SECRET);
  it.typed(v => v + 'pw');
  await it.run(1500);
  await it.fields([{ ...FIELD, box: [500, 301, 200, 40], focus: true }, SECRET]);
  await it.run(3000);
  assert.equal(it.document.activeElement, it.nodes.secret);
  hold.resolve();
  await it.run(400);
  await it.fields([FIELD, { ...SECRET, focus: true }]);
  await it.run(3000);
  assert.equal(it.document.activeElement, it.nodes.secret);
  assert.equal(typedOut(it).join(''), 'pw');
});

test('a scroll under the keyboard holds, and another field comes into view', async () => {
  const it = await form();
  await it.touch(FIELD);
  it.keyboard(true);
  await it.run(1500);
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  const at = () => it.nodes.screen.style.transform;
  const [x, y] = spot(it, ...middle(FIELD));
  it.finger('down', x, y);
  it.finger('move', x - 30, y - 40);
  it.finger('up', x - 30, y - 40);
  const held = at();
  await it.run(300);
  await it.fields([{ ...FIELD, box: [500, 260, 200, 40], focus: true }, { ...SECRET, box: [500, 340, 200, 40] }]);
  assert.equal(at(), held, 'the same field, scrolled');
  await it.fields([{ ...FIELD, box: [500, 260, 200, 40] }, { ...FIELD, box: [500, 420, 200, 40], focus: true }]);
  assert.notEqual(at(), held);
});

test('an emoji is one piece, and a paste keeps its lines', async () => {
  const thumb = '\u{1F44D}\u{1F3FD}', family = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}', flag = '\u{1F1EB}\u{1F1F7}';
  for (const one of [thumb, family, flag, '\u2764\uFE0F']) {
    const it = await form();
    await it.touch(FIELD);
    await it.run(200);
    it.typed(v => v + 'a1' + one);
    await it.run(200);
    it.typed(() => PAD + 'a1');
    await it.run(400);
    assert.deepEqual(typedOut(it), ['a1' + one, 'Backspace']);
  }
  const paste = (it, text) => {
    let kept = true;
    it.nodes.entry.onpastes({ clipboardData: { getData: () => text }, preventDefault() { kept = false; } });
    return kept;
  };
  const it = await form({}, [{ ...FIELD, lines: true }]);
  await it.touch(FIELD);
  await it.run(200);
  it.typed(v => v + 'to: ');
  assert.equal(paste(it, 'one'), true, 'left to the input');
  assert.equal(paste(it, 'one\ntwo'), false);
  await it.run(300);
  assert.deepEqual(typedOut(it), ['to: ', 'one\ntwo'], 'nothing joins it');
  // Whole, or the end of the first line would press Enter and send it.
  assert.deepEqual(it.acts.filter(a => a.action === 'type').map(a => !!a.args.paste), [false, true]);
  assert.equal(paste(it, 'three\r\nfour'), false);
  await it.run(300);
  assert.equal(typedOut(it).at(-1), 'three\nfour');
  const single = await form();
  await single.touch(FIELD);
  assert.equal(paste(single, 'one\ntwo'), true);
});

// The connection drops under an open keyboard, and comes back once `again` is called.
async function cutOff(more) {
  let gone = false;
  const it = await form({ reply: ({ action }) => { if (gone && action !== 'type') throw new Error('offline'); }, ...more });
  await it.touch(FIELD);
  await it.run(1500);
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  it.typed(v => v + 'ab');
  await it.run(300);
  gone = true;
  for (const p of [...it.streams]) p.end();
  await it.run(300);
  it.again = async () => { gone = false; while (it.nodes.stage.classList.contains('away')) await it.run(100); };
  return it;
}

test('what is typed while the connection is away waits, and goes where it was meant', async () => {
  const it = await cutOff();
  assert.deepEqual([it.nodes.stage.classList.contains('away'), it.typing()], [true, true]);
  it.typed(v => v + 'cd');
  it.nodes.typing.onsubmit({ preventDefault() {} });
  await it.run(2000);
  assert.deepEqual([typedOut(it).join(''), it.nodes.entry.value], ['ab', PAD + 'abcd']);
  await it.again();
  // Not before the page says where its focus is.
  assert.equal(typedOut(it).join(''), 'ab');
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  await it.run(4000);
  assert.deepEqual([typedOut(it).join(''), it.typing()], ['abcd', true]);
});

test('it goes nowhere else: not to another field, another page or one that says nothing', async () => {
  const cases = [
    async it => { await it.fields([FIELD, { ...SECRET, focus: true }]); },
    async it => { await it.fields([{ ...FIELD, focus: true }, SECRET]); },
    async () => {}
  ];
  for (const [i, says] of cases.entries()) {
    const it = await cutOff();
    it.typed(v => v + 'cd');
    if (i === 1) it.shows = picture({ url: 'https://shop.example/other' });
    await it.again();
    await says(it);
    await it.run(4000);
    assert.deepEqual([typedOut(it).join(''), it.typing()], ['ab', false], String(i));
    assert.match(it.nodes.hint.textContent, /was not sent/);
  }
});

test('typing cut off on its way is said to be in doubt, and never sent later', async () => {
  const hold = Promise.withResolvers();
  let gone = false;
  const it = await form({ reply: ({ action }) => { if (action === 'type') return hold.promise; if (gone) throw new Error('offline'); } });
  await it.touch(FIELD);
  await it.run(1500);
  await it.fields([{ ...FIELD, focus: true }, SECRET]);
  it.typed(v => v + 'ab');
  await it.run(100);
  it.nodes.typing.onsubmit({ preventDefault() {} });
  gone = true;
  for (const p of [...it.streams]) p.end();
  await it.run(300);
  assert.equal(it.typing(), false);
  assert.match(it.nodes.hint.textContent, /may not have reached the page/);
  gone = false;
  hold.resolve();
  await it.run(6000);
  assert.deepEqual(typedOut(it), ['ab']);
});

test('nor is it lost in silence when the keyboard was closed meanwhile', async () => {
  const hold = Promise.withResolvers();
  let gone = false;
  const it = await form({ reply: ({ action, args }) => { if (action === 'pointer' && args.type === 'down') return hold.promise; if (gone) throw new Error('offline'); } });
  await it.touch(FIELD);
  it.typed(v => v + 'ab');
  it.document.activeElement = it.document.body;
  it.nodes.entry.onblurs();
  await it.run(100);
  assert.equal(it.typing(), false);
  gone = true;
  for (const p of [...it.streams]) p.end();
  await it.run(300);
  assert.match(it.nodes.hint.textContent, /may not have reached the page/);
  gone = false;
  hold.resolve();
  await it.run(6000);
  assert.deepEqual(typedOut(it), []);
});

test('closing the keyboard puts the picture back, and it stays closed', async () => {
  for (const close of [it => it.document.activeElement.blur(), it => it.keyboard(false)]) {
    const it = await form({ agent: 'Android' });
    const { transform } = it.nodes.screen.style, { height } = it.nodes.stage.style;
    await it.touch(FIELD);
    it.keyboard(true);
    await it.fields([{ ...FIELD, focus: true }, SECRET]);
    assert.notEqual(it.nodes.screen.style.transform, transform);
    close(it);
    await it.run(100);
    assert.equal(it.typing(), false);
    it.viewport.height = HIGH;
    await it.fields([{ ...FIELD, box: [500, 310, 200, 40], focus: true }, SECRET]);
    assert.equal(it.typing(), false);
    assert.deepEqual([it.nodes.screen.style.transform, it.nodes.stage.style.height], [transform, height]);
  }
});

test('a field Phantab could not foresee shows the way to the keyboard', async () => {
  const late = { ...FIELD, focus: true };
  const it = await form({}, []);
  it.tap(...MIDDLE);
  await it.fields([late]);
  assert.deepEqual([it.typing(), it.nodes.tip.hidden, it.nodes.tip.classList.contains('small')], [false, false, false]);
  it.nodes.tip.onclick();
  assert.deepEqual([it.typing(), it.nodes.tip.hidden, it.document.activeElement], [true, true, it.nodes.entry]);
  // Android opens it without asking.
  const other = await form({ agent: 'Android' }, []);
  other.tap(...MIDDLE);
  await other.fields([late]);
  assert.equal(other.typing(), true);
  // A page that puts the focus in a field by itself brings up nothing.
  const idle = await form({}, [late]);
  assert.deepEqual([idle.typing(), idle.nodes.tip.hidden], [false, true]);
  // Nobody can say what a check's own frame holds.
  await idle.fields([], { focus: true, check: true });
  assert.deepEqual([idle.nodes.tip.hidden, idle.nodes.tip.classList.contains('small')], [false, true]);
});

test('a desktop page opens on what there is to fill in', async () => {
  const far = { box: [900, 40, 150, 30], kind: 'password' };
  const it = await form({}, [{ box: [20, 20, 200, 30], kind: 'search' }, far]);
  const [x] = spot(it, ...middle(far));
  assert.ok(x > 0 && x < WIDE, String(x));
  const { transform } = it.nodes.screen.style;
  await it.fields([{ box: [20, 500, 150, 30], kind: 'password' }]);
  assert.equal(it.nodes.screen.style.transform, transform, 'only once');
});

// ---- A sign-in that went through hands itself back.

async function signedIn(more) {
  const it = await form({ shows: picture({ url: 'https://shop.example/login' }), ...more });
  await it.touch(SECRET);
  await it.run(200);
  it.typed(v => v + 'pw');
  it.nodes.hiding.onsubmit({ preventDefault() {} });
  await it.run(200);
  return it;
}

test('a sign-in that went through hands itself back, and says so first', async () => {
  const it = await signedIn();
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(9500);
  assert.equal(it.nodes.told.textContent, 'Signed in. Handing it back. Touch anything to stay.');
  assert.ok(it.nodes.stage.classList.contains('told') && it.nodes.stage.classList.contains('going'));
  assert.equal(it.nodes.hint.textContent, '', 'nothing moves the buttons');
  assert.match(it.nodes.done.textContent, /^Done · \d$/);
  assert.equal(it.sent().includes('handback'), false);
  await it.run(6500);
  assert.equal(it.sent().at(-1), 'handback');
  assert.equal(it.nodes.message.textContent, 'Done. Your agent has it back.');
});

test('a phone locked for a moment still hands the page back', async () => {
  const it = await signedIn();
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(2000);
  it.document.hidden = true;
  it.listeners.visibilitychange();
  await it.run(20000);
  assert.equal(it.sent().includes('handback'), false, 'never out of sight');
  it.document.hidden = false;
  it.listeners.visibilitychange();
  await it.run(200);
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(16000);
  assert.equal(it.sent().at(-1), 'handback');
});

test('a touch keeps the page, for good, and the page never gets it', async () => {
  const it = await signedIn();
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(9500);
  const before = it.sent().length;
  it.tap(...MIDDLE);
  assert.equal(it.nodes.done.textContent, 'Done');
  assert.equal(it.nodes.stage.classList.contains('told') || it.nodes.stage.classList.contains('going'), false);
  await it.run(60000);
  assert.equal(it.sent().length, before);
  it.tap(...MIDDLE);
  await it.run(200);
  assert.deepEqual(it.sent().slice(before), ['down', 'up'], 'only the first is kept back');
  // So does a key on the picture; **Done** still is what it says.
  const other = await signedIn();
  await other.fields([]);
  await other.show({ url: 'https://shop.example/home' });
  await other.run(9500);
  assert.equal(other.hears('keydown', other.nodes.screen), false);
  assert.equal(other.nodes.done.textContent, 'Done');
  const third = await signedIn();
  await third.fields([]);
  await third.show({ url: 'https://shop.example/home' });
  await third.run(9500);
  assert.equal(third.hears('pointerdown', third.nodes.done), true);
  await third.nodes.done.onclick();
  assert.equal(third.sent().at(-1), 'handback');
});

test('a page touched before any countdown is kept as well', async () => {
  const it = await signedIn();
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(2000);
  it.tap(...MIDDLE);
  await it.run(60000);
  assert.equal(it.sent().includes('handback'), false);
  // A touch on a step of the sign-in itself changes nothing.
  const step = await signedIn();
  await step.fields([]);
  await step.show({ url: 'https://shop.example/login/confirm' });
  step.tap(...MIDDLE);
  await step.run(1000);
  await step.show({ url: 'https://shop.example/home' });
  await step.run(16000);
  assert.equal(step.sent().at(-1), 'handback');
});

test('a sign-in still under way is never handed back by itself', async () => {
  const cases = [
    [[], 'https://shop.example/login?failed'], [[], 'https://shop.example/two-factor'], [[], 'https://accounts.example/oauth/consent'],
    [[{ ...FIELD, kind: 'code' }], 'https://shop.example/next'], [[SECRET], 'https://shop.example/next'],
    // A question in words, one out of sight, and one in a place that Phantab cannot see into.
    [[FIELD], 'https://shop.example/next'], [[], 'https://shop.example/next', { asks: true }], [[], 'https://shop.example/next', { focus: true }],
    [[], 'https://shop.example/ap/cvf/approval'], [[], 'https://shop.example/trust-this-browser'], [[], 'https://shop.example/checkout']
  ];
  for (const [list, url, more] of cases) {
    const it = await signedIn();
    await it.fields(list, more);
    await it.show({ url });
    await it.run(40000);
    assert.equal(it.sent().includes('handback'), false, url);
  }
  // A code box Phantab did not know for one: using it ends nothing, and what follows is the sign-in's end.
  const box = { ...FIELD, kind: 'number', digits: true }, step = await signedIn();
  await step.show({ url: 'https://shop.example/next' });
  await step.fields([box]);
  await step.touch(box);
  await step.run(40000);
  assert.equal(step.sent().includes('handback'), false);
  await step.fields([]);
  await step.show({ url: 'https://shop.example/home' });
  await step.run(20000);
  assert.equal(step.sent().at(-1), 'handback');
  // Any other touch there keeps the page, also where it asks for something.
  const kept = await signedIn();
  await kept.show({ url: 'https://shop.example/home' });
  await kept.fields([FIELD]);
  kept.tap(...MIDDLE);
  await kept.fields([]);
  await kept.show({ url: 'https://shop.example/article' });
  await kept.run(40000);
  assert.equal(kept.sent().includes('handback'), false);
  // And brings the keyboard for what it is on, a search or a chat too.
  for (const extra of [{ kind: 'search' }, { lines: true }, { aside: true }, { kind: 'tel', aside: true, digits: true }]) for (const more of [{}, { asks: true }]) {
    const it = await signedIn(), box = { ...FIELD, ...extra };
    await it.show({ url: 'https://shop.example/home' });
    await it.fields([box, SECRET], more);
    await it.touch(box);
    await it.run(500);
    await it.fields([{ ...box, focus: true }, SECRET], more);
    await it.run(500);
    assert.equal(it.typing(), true, JSON.stringify([extra, more]));
    it.typed(v => v + 'shoes');
    await it.run(500);
    assert.equal(typedOut(it).at(-1), 'shoes');
  }
  // Somewhere to search is no question.
  const home = await signedIn({ agent: 'Android' });
  await home.show({ url: 'https://shop.example/home' });
  await home.fields([{ ...FIELD, kind: 'search', focus: true }]);
  assert.equal(home.typing(), false, 'nobody asked for its keyboard');
  await home.run(16000);
  assert.equal(home.sent().at(-1), 'handback');
  // Nor is a page nobody signed in to.
  const it = await form();
  await it.fields([]);
  await it.show({ url: 'https://shop.example/home' });
  await it.run(40000);
  assert.equal(it.sent().includes('handback'), false);
});

test('where a sign-in usually ends is not taken for a step of it', async () => {
  const cases = [
    ['https://accounts.shop.example/v3/signin/challenge/pwd', 'https://myaccount.shop.example/?utm_source=sign_in_no_continue'],
    ['https://www.shop.example/ap/signin?return_to=%2Fcheckout%2Forder', 'https://www.shop.example/?ref_=nav_ya_signin'],
    ['https://shop.example/account/login', 'https://shop.example/account/orders'],
    ['https://secure.bank.example/login', 'https://secure.bank.example/accounts/overview'],
    ['https://leetcode.example/accounts/login/', 'https://leetcode.example/problemset/'],
    ['https://instacart.example/login', 'https://instacart.example/store'],
    ['https://shop.example/login', 'https://shop.example/accessories'], ['https://shop.example/login', 'https://shop.example/blog/online/designing'],
    ['https://app.example/#/login', 'https://app.example/#/home'], ['https://shop.example/login', 'https://shop.example/cart']
  ];
  // What its page may have to type in: nobody waits for that.
  const idle = [{ ...FIELD, kind: 'email', aside: true }, { ...FIELD, lines: true }, { ...FIELD, kind: 'search' }];
  for (const [from, to] of cases) {
    const it = await signedIn({ shows: picture({ url: from }) });
    await it.show({ url: to });
    await it.fields(idle);
    await it.run(16000);
    assert.equal(it.sent().at(-1), 'handback', to);
  }
  // The same place with another ending may be the sign-in itself, and some hosts do nothing else.
  for (const to of ['https://shop.example/login?step=2', 'https://login.shop.example/next', 'https://app.example/ServiceLogin', 'https://shop.example/twoFactor',
    'https://shop.example/user_verification', 'https://shop.example/authflow/entry/', 'https://shop.example/oauth2/start', 'https://api.shop.example/frame/v4/preauth/healthcheck',
    'https://secure.login.example/rules_of_use', 'https://shop.example/index.php?action=2fa', 'https://app.example/#/login/device', 'https://pay.shop.example/next']) {
    const it = await signedIn({ shows: picture({ url: 'https://shop.example/login' }) });
    await it.show({ url: to });
    await it.fields([]);
    await it.run(40000);
    assert.equal(it.sent().includes('handback'), false, to);
  }
});

test('what is typed for another reason than to sign in hands nothing back', async () => {
  const other = { ...FIELD, box: [500, 200, 200, 40] }, third = { ...FIELD, box: [500, 100, 200, 40] };
  const cases = [
    ['https://shop.example/checkout', [SECRET]],
    ['https://shop.example/account', [{ ...SECRET, card: true }]],
    ['https://shop.example/account', [third, other, SECRET]]
  ];
  for (const [url, list] of cases) {
    const it = await form({ shows: picture({ url }) }, list);
    await it.touch(SECRET);
    await it.run(200);
    it.typed(v => v + '123');
    it.nodes.hiding.onsubmit({ preventDefault() {} });
    await it.run(200);
    await it.fields([]);
    await it.show({ url: 'https://shop.example/home' });
    await it.run(40000);
    assert.equal(it.sent().includes('handback'), false, url);
  }
  // Nor a page the owner took from its agent.
  const it = await live({ pages: 1, shows: picture({ url: 'https://a0.example/login' }),
    answer: action => action === 'take' ? { state: 'inline', panel: 'mine', request: 't1' } : undefined });
  it.held.add('mine');
  it.data.waiting = [request('t1', { kind: 'handoff', taken: true })];
  it.nodes.active.children[0].children.flatMap(function all(n) { return [n, ...n.children.flatMap(all)]; }).find(n => n.textContent === 'Take control').onclick();
  await it.run(1000);
  await it.fields([SECRET]);
  it.tap(...spot(it, ...middle(SECRET)));
  assert.equal(it.document.activeElement, it.nodes.secret);
  await it.run(200);
  it.typed(v => v + 'pw');
  it.nodes.hiding.onsubmit({ preventDefault() {} });
  await it.run(200);
  await it.fields([]);
  await it.show({ url: 'https://a0.example/home' });
  await it.run(40000);
  assert.equal(it.sent().includes('handback'), false);
  // Nor once the page was loaded anew, or another request was open in between: the list says whose idea it was.
  const again = await signedIn({ waiting: [request('t1', { kind: 'handoff', taken: true })] });
  await again.fields([]);
  await again.show({ url: 'https://shop.example/home' });
  await again.run(40000);
  assert.equal(again.sent().includes('handback'), false);
});

test('handing back waits for the typing before it, and twice is once', async () => {
  const hold = Promise.withResolvers();
  const it = await form({ reply: ({ action }) => action === 'type' ? hold.promise : undefined });
  await it.touch(FIELD);
  await it.run(200);
  it.typed(v => v + 'sample');
  const done = it.nodes.done.onclick();
  it.nodes.done.onclick();
  await it.run(300);
  assert.deepEqual(it.sent(), ['down', 'up', 'type']);
  hold.resolve();
  await it.run(300);
  await done;
  assert.deepEqual(it.sent(), ['down', 'up', 'type', 'handback']);
});

test('typing that may be lost stops what was queued behind it, and the handing back', async () => {
  const it = await form({ reply: ({ action }) => { if (action === 'type') throw new Error('gone'); } });
  await it.touch(FIELD);
  await it.run(200);
  it.typed(v => v + 'sample');
  it.nodes.typing.onsubmit({ preventDefault() {} });
  const done = it.nodes.done.onclick();
  await it.run(500);
  await done;
  assert.deepEqual(it.sent(), ['down', 'up', 'type']);
  assert.equal(it.nodes.needs.hidden, false);
  assert.match(it.nodes.hint.textContent, /Take a look, then try again/);
});

test('a check the site turned down for good is told apart from one that ended', async () => {
  const it = await live({ waiting: [request('r1')] });
  it.data.waiting = [];
  await it.show({ checking: true, rejected: true });
  assert.match(it.nodes.message.textContent, /turned the check down 4 times/);
  assert.equal(it.nodes.needs.hidden, true);
});

test('a busy page is polled and streams again after a while; one that cannot stream keeps polling', async () => {
  let refusal = { error: 'Too many live views: at most 4 of one page.' };
  const it = await live({ waiting: [request('r1')], reply: ({ action }) => action === 'stream' ? refusal : undefined });
  const streams = () => it.acts.filter(a => a.action === 'stream').length;
  await it.run(3000);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
  assert.equal(streams(), 1);
  refusal = NO_STREAM;
  await it.run(9000);
  assert.equal(streams(), 2);
  await it.run(30000);
  assert.equal(streams(), 2);
});
