// Exercise the script shipped inside the service. The Rust lanes cover the real viewer endpoint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate as settle } from 'node:timers/promises';

const html = readFileSync(new URL('../../crates/phantab/assets/viewer.html', import.meta.url), 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];

async function viewer({ hash = '#test', reply, width = 390, height = 500 } = {}) {
  const requests = [], nodes = {}, events = {};
  let path, tick;
  for (const [, id] of html.matchAll(/ id="([^"]+)"/g)) {
    nodes[id] = {
      value: '', style: {}, clientWidth: width, clientHeight: height, scrollLeft: 0, scrollTop: 0,
      classList: { toggle() {} }, focus() {}, setAttribute() {}, removeAttribute() {}, setPointerCapture() {},
      getBoundingClientRect: () => ({ left: 10, top: 20, width: 200, height: 100 })
    };
  }
  const frame = { image: 'test', url: 'https://user:pwd@shop.example/secret?code=abc#token',
    checking: false, clip: { x: 0, y: 0, width: 1100, height: 640, scale: 1 } };
  const listen = (name, fn) => { events[name] = fn; };
  const document = { getElementById: id => nodes[id], addEventListener: listen };
  runInNewContext(script, {
    document, window: { addEventListener: listen, matchMedia: () => ({ matches: false }) }, URL, AbortSignal, performance,
    getComputedStyle: () => ({ paddingLeft: '0px' }),
    ResizeObserver: class { observe() {} }, Image: class { async decode() {} },
    location: { hash, pathname: '/view' }, history: { replaceState: (_, __, value) => { path = value; } },
    setTimeout: fn => { tick = fn; return 1; }, clearTimeout: () => { tick = undefined; },
    async fetch(url, options) {
      assert.equal(path, '/view');
      assert.equal(url, '/viewer');
      assert.equal(options.headers.Authorization, 'Bearer test');
      const body = JSON.parse(options.body);
      requests.push(body);
      const response = await reply?.(body);
      return { ok: true, json: async () => response ?? { result: body.action === 'frame' ? frame : { ready: true } } };
    }
  });
  await settle();
  return { nodes, requests, frame, document, events, next: async () => { await tick(); await settle(); } };
}

test('a missing key never sends a request or exposes a page', async () => {
  const { nodes, requests } = await viewer({ hash: '' });
  assert.equal(requests.length, 0);
  assert.equal(nodes.session.hidden, true);
  assert.equal(nodes.retry.hidden, true);
});

test('the agent note is literal, collapsible, independent of site checks and cleared on return', async () => {
  const { nodes, frame, next } = await viewer();
  assert.equal(nodes.context.hidden, true);
  frame.handoffNote = 'Review <a>this</a> & continue';
  await next();
  assert.equal(nodes.context.hidden, false);
  assert.equal(nodes.note.textContent, frame.handoffNote);
  nodes.context.open = false;
  await next();
  assert.equal(nodes.context.open, false);
  delete frame.handoffNote;
  await next();
  assert.equal(nodes.note.textContent, '');
  assert.equal(nodes.context.hidden, true);
  frame.checking = true;
  frame.handoffNote = 'Help me finish finding the invoice.';
  await next();
  assert.equal(nodes.context.open, true);
  assert.equal(nodes.title.textContent, 'Confirm you’re human');
  await nodes.later.onclick();
  assert.equal(nodes.note.textContent, '');
});

test('only the host is shown and a phone can fit a wide page or pan without sending input', async () => {
  const { nodes, requests } = await viewer();
  assert.equal(nodes.url.textContent, 'shop.example');
  assert.equal(nodes.back.hidden, false);
  assert.equal(nodes.screen.style.width, '780px');
  nodes.pan.onclick();
  nodes.screen.onpointerdown({ button: 0, pointerId: 1, clientX: 60, clientY: 35, preventDefault() {} });
  nodes.screen.onpointermove({ pointerId: 1, clientX: 40, clientY: 30 });
  nodes.screen.onpointerup({ pointerId: 1 });
  nodes.fit.onclick();
  assert.equal(nodes.screen.style.width, '390px');
  await settle();
  assert.deepEqual(requests.map(r => r.action), ['frame']);
});

test('tap uses the displayed crop, a refused Done keeps control and Not now declines', async () => {
  const { nodes, requests, frame, next } = await viewer({
    reply: ({ action }) => action === 'done' ? { error: 'Check still visible' } : undefined
  });
  Object.assign(frame, { checking: true, zoomed: true, clip: { x: 30, y: 50, width: 400, height: 200, scale: 2 } });
  await next();
  assert.equal(nodes.back.hidden, true);
  assert.equal(nodes.zoom.hidden, false);
  const event = { pointerId: 3, button: 0, clientX: 110, clientY: 70, preventDefault() {} };
  nodes.screen.onpointerdown(event);
  nodes.screen.onpointerup({ ...event, type: 'pointerup' });
  await nodes.done.onclick();
  assert.deepEqual(requests.slice(-3).map(r => r.action), ['pointer', 'pointer', 'done']);
  assert.deepEqual(requests.at(-2).args, { type: 'up', x: 230, y: 150 });
  assert.equal(nodes.error.textContent, 'Check still visible');
  assert.equal(nodes.session.inert, false);
  nodes.zoom.onclick();
  await next();
  assert.equal(requests.at(-1).args.whole, true);
  await nodes.later.onclick();
  assert.equal(requests.at(-1).action, 'decline');
  assert.equal(nodes.session.hidden, true);
});

test('handback waits for typing and double taps never send it twice', async () => {
  const hold = Promise.withResolvers();
  const { nodes, requests } = await viewer({ reply: ({ action }) => action === 'type' ? hold.promise : undefined });
  nodes.entry.value = 'sample';
  nodes.keys.onsubmit({ preventDefault() {} });
  const done = nodes.back.onclick();
  await nodes.back.onclick();
  await settle();
  assert.equal(requests.at(-1).action, 'type');
  hold.resolve();
  await done;
  assert.deepEqual(requests.map(r => r.action), ['frame','type','handback']);
  assert.equal(nodes.entry.value, '');
});

test('lost typing response cancels queued Enter and handback without discarding the draft', async () => {
  const { nodes, requests } = await viewer({
    reply: ({ action }) => { if (action === 'type') throw Error('Connection interrupted'); }
  });
  nodes.entry.value = 'sample';
  nodes.keys.onsubmit({ preventDefault() {} });
  nodes.enter.onclick();
  await nodes.back.onclick();
  assert.equal(nodes.entry.value, 'sample');
  assert.equal(nodes.session.inert, false);
  assert.deepEqual(requests.map(r => r.action), ['frame','type']);
});

test('read failures pause input, recover in place and distinguish an expired passkey link', async () => {
  let failure = true;
  const { nodes, next, frame } = await viewer({ reply: () => {
    if (failure === true) throw Error('Offline');
    if (failure === 'ended') return { error: 'This handoff has ended.' };
  } });
  assert.equal(nodes.session.hidden, true);
  assert.equal(nodes.retry.hidden, false);
  failure = false;
  Object.assign(frame, { checking: true, passkey: true });
  nodes.retry.onclick();
  await next();
  assert.equal(nodes.session.hidden, false);
  assert.match(nodes.title.textContent, /passkey/);
  failure = 'ended';
  await next();
  assert.equal(nodes.status.textContent, 'Ended');
  assert.equal(nodes.retry.hidden, true);
  assert.match(nodes.detail.textContent, /check the result/);
});
