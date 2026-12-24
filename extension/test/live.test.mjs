// Phantab Live's own script, on a small stand-in for the page and a clock the test moves.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate as settle } from 'node:timers/promises';

const html = readFileSync(new URL('../../crates/phantab/assets/live.html', import.meta.url), 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const DAY = 24 * 3600 * 1000;

class Node {
  constructor(id = '') { Object.assign(this, { id, children: [], style: {}, attributes: {}, hidden: false, textContent: '' }); }
  get isConnected() { return !!this.parent; }
  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === 'string') { this.said = (this.said ?? '') + node; continue; }
      node.remove();
      node.parent = this;
      this.children.push(node);
    }
  }
  insertBefore(node) { this.append(node); }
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
  querySelector() { return new Node(); }
  focus() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
  getContext() { return { drawImage() {} }; }
  contentWindow = { location: { replace() {} } };
}

// The service streams at most four pages at once, and notices an ended one 200 ms late.
async function live({ pages = 0, waiting = [], answer } = {}) {
  let now = 0, timers = [], timer = 0;
  const nodes = {}, listeners = {}, calls = [], open = new Set(), shown = {}, refused = [];
  for (const [, id] of html.matchAll(/<[^>]* id="([^"]+)"/g)) nodes[id] = new Node(id);
  const body = new Node();
  body.append(nodes.message);
  const later = (fn, ms = 0) => { timers.push({ id: ++timer, at: now + ms, fn }); return timer; };
  const data = {
    waiting,
    active: Array.from({ length: pages }, (_, i) =>
      ({ id: 'p' + i, group: 'g' + i, agent: 'A' + i, site: 'https://a' + i + '.example', seconds: 0, preview: true }))
  };
  const packet = id => {
    const head = new TextEncoder().encode(JSON.stringify({ kind: 'preview', id, pointer: null }));
    const out = new Uint8Array(9 + head.length), view = new DataView(out.buffer);
    view.setUint32(0, head.length);
    out.set(head, 4);
    view.setUint32(4 + head.length, 1);
    return out;
  };
  const listen = (name, fn) => { listeners[name] = fn; };
  runInNewContext(script, {
    document: {
      getElementById: id => nodes[id], createElement: () => new Node(), addEventListener: listen, body,
      querySelector: () => [nodes.watch, nodes.panel].find(d => d.open)
    },
    window: { addEventListener: listen }, scrollTo() {},
    location: { hash: '', pathname: '/view', hostname: 'pc', origin: 'http://pc' },
    history: { replaceState() {}, pushState() {}, back() {} },
    performance: { now: () => now }, Date: { now: () => now },
    setTimeout: later, clearTimeout: id => { timers = timers.filter(t => t.id !== id); },
    AbortController, AbortSignal: { timeout: () => undefined }, Blob, TextDecoder,
    ResizeObserver: class { observe() {} unobserve() {} },
    IntersectionObserver: class {
      constructor(fn) { this.fn = fn; }
      observe(box) { later(() => this.fn([{ target: box, intersectionRatio: 1 }])); }
      unobserve() {}
    },
    createImageBitmap: async () => ({ width: 10, height: 10, close() {} }),
    async fetch(url, { headers, signal }) {
      const action = url.split('/').pop(), id = headers['X-Phantab-Request'];
      calls.push(action);
      const own = answer?.(action, id);
      if (own) return own;
      if (action !== 'preview' && action !== 'expand') return { ok: true, status: 200, json: async () => structuredClone(data) };
      if (open.size >= 4) { refused.push(id); return { ok: false, status: 403 }; }
      open.add(id);
      signal.addEventListener('abort', () => later(() => open.delete(id), 200));
      let first = true;
      return { ok: true, status: 200, body: { getReader: () => ({
        read: () => new Promise((resolve, reject) => {
          signal.addEventListener('abort', () => reject(new Error('aborted')));
          const send = () => { (shown[id] ??= []).push(now); resolve({ done: false, value: packet(id) }); };
          if (first) send();
          else later(() => { if (!signal.aborted) send(); }, 500);
          first = false;
        })
      }) } };
    }
  });
  const run = async ms => {
    const end = now + ms;
    for (;;) {
      for (let i = 0; i < 4; i++) await settle();
      timers.sort((a, b) => a.at - b.at);
      if (!timers.length || timers[0].at > end) break;
      const next = timers.shift();
      now = Math.max(now, next.at);
      next.fn();
    }
    now = end;
  };
  await run(100);
  return { sleep: ms => { now += ms; }, nodes, body, calls, data, shown, refused, listeners, run };
}

const request = id => ({ id, site: 'https://shop.example', kind: 'verification' });
const inline = action => action === 'select' && { ok: true, status: 200, json: async () => ({ state: 'inline', panel: 'k' }) };

test('with more agents than streams every tile keeps getting its turn', async () => {
  const { shown, refused, run } = await live({ pages: 7 });
  await run(60000);
  assert.equal(Object.keys(shown).length, 7);
  for (const [id, times] of Object.entries(shown)) {
    const gaps = times.map((t, i) => t - (times[i - 1] ?? 0));
    assert.ok(Math.max(...gaps, 60000 - times.at(-1)) < 9000, id + ' stood still for ' + Math.max(...gaps) + ' ms');
  }
  assert.ok(refused.length < 100, refused.length + ' refused streams');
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
  assert.equal(calls.filter(c => c === 'preview').length, 4);
});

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

test('what an open view needs to say shows inside it', async () => {
  let offline = false;
  const { nodes, body, data, run } = await live({ pages: 1, answer: action => {
    if (offline && action === 'list') throw new Error('offline');
  } });
  nodes.active.children[0].onclick();
  assert.equal(nodes.watch.open, true);
  assert.equal(nodes.message.parent, nodes.watch);
  offline = true;
  await run(5000);
  assert.equal(nodes.watchSite.textContent, 'Reconnecting…');
  offline = false;
  await run(6000);
  assert.equal(nodes.watchSite.textContent, 'a0.example');
  data.active = [];
  await run(12000);
  assert.equal(nodes.watch.open, false);
  assert.equal(nodes.message.parent, body);
  assert.match(nodes.message.textContent, /finished or needs you/);
});

test('an open request says how many more wait and why the site ended it', async () => {
  const { nodes, listeners, data, run } = await live({ waiting: [request('r1')], answer: inline });
  await nodes.list.children[0].children[1].onclick();
  await run(10);
  assert.equal(nodes.panel.open, true);
  assert.equal(nodes.panelNeeds.hidden, true);
  data.waiting.push(request('r2'));
  await run(2000);
  assert.equal(nodes.panelNeeds.hidden, false);
  assert.equal(nodes.panelNeeds.textContent, '1 more');
  const frame = nodes.surface.children[0];
  listeners.message({ origin: 'http://pc', source: frame.contentWindow, data: { handoff: 'rejected' } });
  assert.equal(nodes.panel.open, false);
  assert.match(nodes.message.textContent, /turned the check down 4 times/);
});

test('the computer itself is sent to its own page', async () => {
  const { nodes, calls, run } = await live({ answer: () => ({ ok: false, status: 421 }) });
  assert.equal(nodes.connect.hidden, false);
  assert.equal(nodes.connect.children[1].textContent, 'phantab watch');
  await run(60000);
  assert.equal(calls.length, 1);
});
