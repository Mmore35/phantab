// Phantab Live's own script, on a small stand-in for the page and a clock the test moves. The Rust lanes
// cover the real endpoints.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate as settle } from 'node:timers/promises';

const html = readFileSync(new URL('../../crates/phantab/assets/live.html', import.meta.url), 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const DAY = 24 * 3600 * 1000;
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
  addEventListener() {}
  setPointerCapture() {}
  scrollIntoView() {}
  focus() {}
  blur() {}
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
async function live({ pages = 0, waiting = [], answer, reply, shows = picture(), hash = '', pathname = '/view', size = 7, bitmap, drawn = [0, 0, 1, 1] } = {}) {
  let now = 0, timers = [], timer = 0, keys = 0;
  const nodes = {}, listeners = {}, calls = [], acts = [], open = new Set(), shown = {}, refused = [], jumps = [];
  let playing = 0;
  for (const [tag, id] of html.matchAll(/<[^>]* id="([^"]+)"[^>]*>/g)) nodes[id] = new Node(id, tag);
  const later = (fn, ms = 0) => { timers.push({ id: ++timer, at: now + ms, fn }); return timer; };
  const it = { nodes, calls, acts, shown, refused, listeners, jumps, shows, drawn, most: 0, held: new Set(), streams: new Set() };
  it.data = {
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
    const { headers, signal } = options, action = url.split('/').pop(), id = headers['X-Phantab-Request'];
    calls.push(id && action !== 'list' ? action + ' ' + id : action);
    const own = answer?.(action, id);
    if (own) return own.status ? own : json(own);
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
      (shown[id] ??= []).push(now);
      p.put(packet({ kind: 'preview', id, pointer: null }));
      later(send, 500);
    };
    send();
    return { ok: true, status: 200, body: p.body };
  }
  const document = { getElementById: id => nodes[id], createElement: () => Object.assign(new Node(), { pixels: () => it.drawn }),
    addEventListener: (n, fn) => { listeners[n] = fn; }, body: new Node() };
  it.document = document;
  const at = { hash, pathname, hostname: pathname === '/view/live' ? '127.0.0.1' : 'pc', origin: 'http://pc' };
  runInNewContext(script, {
    document, window: { addEventListener: (n, fn) => { listeners[n] = fn; } }, location: at,
    scrollY: 0, scrollTo: to => jumps.push(to), scrollBy() {}, innerWidth: WIDE, innerHeight: HIGH,
    matchMedia: q => ({ matches: /coarse/.test(q) }), navigator: {},
    history: { replaceState: (_, __, path) => { at.hash = ''; it.path = path; } },
    performance: { now: () => now }, Date: { now: () => now },
    setTimeout: later, clearTimeout: id => { timers = timers.filter(t => t.id !== id); },
    AbortController, AbortSignal: { timeout: () => undefined }, Blob, TextDecoder, URL, crypto, atob,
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
  it.sleep = ms => { now += ms; };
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
  // A finger or the mouse on the picture, at a place on the screen.
  it.finger = (type, x, y, id = 1, pointerType = 'touch') => nodes.screen['onpointer' + type]({
    type: 'pointer' + type, pointerType, pointerId: id, button: 0, clientX: x, clientY: y, preventDefault() {} });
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

test('a page open in Chrome comes here only when the owner asks', async () => {
  const it = await live({ waiting: [request('r1', { kind: 'handoff' })], answer: action =>
    action === 'select' ? { state: 'elsewhere', here: true }
      : action === 'here' ? { state: 'inline', panel: 'here', request: 'r1b' } : undefined });
  it.held.add('here');
  await it.run(9000);
  assert.match(it.nodes.hint.textContent, /open in Chrome on the computer/);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.hidden], [false, true, true]);
  assert.equal(it.calls.includes('here r1'), false);
  it.data.waiting = [request('r1b', { kind: 'handoff' })];
  await it.nodes.here.onclick();
  await it.run(300);
  assert.deepEqual([it.nodes.here.hidden, it.nodes.stage.hidden, it.nodes.done.hidden], [true, false, false]);
  assert.equal(it.nodes.stage.classList.contains('away'), false);
  await it.run(3000);
  assert.deepEqual(it.rows(), []);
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

test('a page left open renews its device once a day', async () => {
  const { calls, run, sleep } = await live();
  const renewals = () => calls.filter(c => c === 'resume').length;
  assert.equal(renewals(), 1);
  await run(60000);
  assert.equal(renewals(), 1);
  sleep(DAY);
  await run(60000);
  assert.equal(renewals(), 2);
});

test('the computer itself is sent to its own page', async () => {
  const { nodes, calls, run } = await live({ answer: () => ({ ok: false, status: 421 }) });
  assert.equal(nodes.connect.hidden, false);
  assert.equal(nodes.connect.children[1].textContent, 'phantab watch');
  await run(60000);
  assert.equal(calls.length, 1);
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

// ---- One request's own link, for a device that is not connected.

test('a link to one request opens it on the same page, and its end ends it', async () => {
  let over = false;
  const it = await live({ hash: '#linkkey', answer: action => action === 'resume' && { ok: false, status: 403 },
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

test('on a connected phone a link\'s request is not also a row, and does not open again once done', async () => {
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

test('without a link or a connection nothing is asked for or shown', async () => {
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
  assert.equal(it.nodes.fit.textContent, 'Whole page');
  near(it.nodes.screen.getBoundingClientRect().width, 780);
  it.tap(...MIDDLE);
  await it.run(200);
  assert.deepEqual(it.sent(), ['down', 'up']);
  near(it.acts.at(-1).args.x, 550);
  near(it.acts.at(-1).args.y, 320);
  assert.match(it.acts.at(-1).args.controller, /^\d+(-\d+){3}$/);
  it.nodes.fit.onclick();
  near(it.nodes.screen.getBoundingClientRect().width, 390);
  assert.equal(it.nodes.fit.textContent, 'Closer');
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

test('handing back waits for the typing before it, and twice is once', async () => {
  const hold = Promise.withResolvers();
  const it = await live({ waiting: [request('r1')], reply: ({ action }) => action === 'type' ? hold.promise : undefined });
  await it.run(700);
  it.nodes.keys.onclick();
  it.nodes.entry.value = 'sample';
  it.nodes.entry.oninput();
  const done = it.nodes.done.onclick();
  it.nodes.done.onclick();
  await it.run(300);
  assert.deepEqual(it.sent(), ['type']);
  hold.resolve();
  await it.run(300);
  await done;
  assert.deepEqual(it.sent(), ['type', 'handback']);
});

test('typing that may be lost stops what was queued behind it, and the handing back', async () => {
  const it = await live({ waiting: [request('r1')], reply: ({ action }) => { if (action === 'type') throw new Error('gone'); } });
  await it.run(700);
  it.nodes.keys.onclick();
  it.nodes.entry.value = 'sample';
  it.nodes.typing.onsubmit({ preventDefault() {} });
  const done = it.nodes.done.onclick();
  await it.run(500);
  await done;
  assert.deepEqual(it.sent(), ['type']);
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
