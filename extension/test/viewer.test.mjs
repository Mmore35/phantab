// Exercise the script shipped inside the service. The Rust lanes cover the real viewer endpoint.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate as settle } from 'node:timers/promises';

const html = readFileSync(new URL('../../crates/phantab/assets/viewer.html', import.meta.url), 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];

const NO_STREAM = { error: 'This view cannot stream; poll frame instead.' };

// One stream picture: a 4-byte length and the JSON header, then a 4-byte length and the JPEG.
function picture(header, jpeg = [0xFF, 0xD8, 0xFF]) {
  const head = new TextEncoder().encode(JSON.stringify(header));
  const out = new Uint8Array(8 + head.length + jpeg.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, head.length);
  out.set(head, 4);
  view.setUint32(4 + head.length, jpeg.length);
  out.set(jpeg, 8 + head.length);
  return out;
}

// A stream answer that delivers `bytes` in pieces of `size` bytes, then holds open unless `end`.
function streamed(bytes, { size = 5, end = false } = {}) {
  const pieces = [];
  for (let i = 0; i < bytes.length; i += size) pieces.push(bytes.subarray(i, i + size));
  return { stream: {
    getReader: () => ({
      read: () => pieces.length ? Promise.resolve({ done: false, value: pieces.shift() })
        : end ? Promise.resolve({ done: true }) : new Promise(() => {})
    })
  } };
}

async function viewer({ hash = '#test', reply, width = 390, height = 500, clock = performance, bitmap, pathname = '/view', window = {} } = {}) {
  const requests = [], nodes = {}, events = {}, draws = [];
  let path, tick, timer = 0;
  for (const [tag, id] of html.matchAll(/<[^>]* id="([^"]+)"[^>]*>/g)) {
    nodes[id] = {
      hidden: / hidden\b/.test(tag), value: '', style: {}, clientWidth: width, clientHeight: height, scrollLeft: 0, scrollTop: 0,
      classList: { toggle() {}, add() {}, remove() {} }, focus() {}, setAttribute() {}, removeAttribute() {}, setPointerCapture() {},
      getBoundingClientRect: () => ({ left: 10, top: 20, width: 200, height: 100 }),
      getContext: () => ({ drawImage: (...args) => draws.push(args.slice(1)) })
    };
  }
  const frame = { image: 'test', url: 'https://user:pwd@shop.example/secret?code=abc#token',
    checking: false, clip: { x: 0, y: 0, width: 1100, height: 640, scale: 1 } };
  const listen = (name, fn) => { events[name] = fn; };
  const document = { getElementById: id => nodes[id], addEventListener: listen, body: { classList: { toggle() {} } } };
  runInNewContext(script, {
    document, navigator: {}, window: { addEventListener: listen, matchMedia: () => ({ matches: false }), ...window }, URL, AbortSignal,
    AbortController, Blob, TextDecoder, atob, crypto, performance: clock,
    createImageBitmap: async blob => ({ ...(bitmap ?? { width: 100, height: 100 }), bytes: blob.size, close() {} }),
    getComputedStyle: () => ({ paddingLeft: '0px' }),
    ResizeObserver: class { observe() {} },
    location: { hash, pathname, origin: 'http://pc' }, history: { replaceState: (_, __, value) => { path = value; } },
    setTimeout: fn => { tick = fn; return ++timer; }, clearTimeout: id => { if (id === timer) tick = undefined; },
    async fetch(url, options) {
      assert.equal(path, pathname);
      assert.equal(url, '/viewer');
      assert.equal(options.headers.Authorization, 'Bearer test');
      const body = JSON.parse(options.body);
      requests.push(body);
      const response = await reply?.(body);
      if (response?.stream) {
        return { ok: true, headers: { get: () => 'application/octet-stream' }, body: response.stream };
      }
      const fallback = body.action === 'stream' ? NO_STREAM : { result: body.action === 'frame' ? frame : { ready: true } };
      return { ok: true, headers: { get: () => 'application/json' }, json: async () => response ?? fallback };
    }
  });
  await settle();
  return { nodes, requests, frame, document, events, draws, next: async () => { await tick(); await settle(); } };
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
  assert.deepEqual(requests.map(r => r.action), ['stream', 'frame']);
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
  const { controller } = requests.at(-3).args;
  assert.match(controller, /^\d+(-\d+){3}$/);
  assert.deepEqual(requests.at(-2).args, { type: 'up', x: 230, y: 150, controller });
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
  assert.deepEqual(requests.map(r => r.action), ['stream','frame','type','handback']);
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
  assert.deepEqual(requests.map(r => r.action), ['stream','frame','type']);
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

test('a dropped connection keeps the last picture, takes no input and comes back by itself', async () => {
  let down = false;
  const { nodes, requests, next } = await viewer({ reply: () => { if (down) throw Error('Offline'); } });
  assert.equal(nodes.session.hidden, false);
  down = true;
  for (let i = 0; i < 6; i++) {
    await next();
    assert.equal(nodes.session.hidden, false);
    assert.equal(nodes.status.textContent, 'Reconnecting…');
  }
  const sent = requests.length;
  const tap = { pointerType: 'touch', pointerId: 1, button: 0, clientX: 60, clientY: 35, preventDefault() {} };
  nodes.screen.onpointerdown(tap);
  nodes.screen.onpointerup({ ...tap, type: 'pointerup' });
  await settle();
  assert.equal(requests.length, sent);
  down = false;
  await next();
  assert.equal(nodes.status.textContent, 'Live');
});

test('on a phone a finger scrolls, a tap clicks, a held press drags and two fingers zoom', async () => {
  const { nodes, requests, next } = await viewer({ width: 200, height: 100 });
  const { screen, stage } = nodes;
  // The fake stage has no scroll range of its own, so the whole swipe reaches the site.
  Object.defineProperty(stage, 'scrollTop', { get: () => 0, set() {} });
  const finger = (type, x, y, id = 1) => screen[`on${type}`]({
    type, pointerType: 'touch', pointerId: id, button: 0, clientX: x, clientY: y, preventDefault() {} });
  const sent = () => requests.slice(2).map(r => [r.action, r.args.type ?? Math.round(r.args.deltaY)]);

  finger('pointerdown', 60, 80);
  finger('pointermove', 60, 50);
  finger('pointerup', 60, 50);
  await next();
  assert.deepEqual(sent(), [['scroll', 192]]);

  finger('pointerdown', 60, 50);
  finger('pointerup', 60, 50);
  await settle();
  assert.deepEqual(sent().slice(1), [['pointer', 'down'], ['pointer', 'up']]);

  finger('pointerdown', 60, 50);
  await next();
  finger('pointermove', 80, 50);
  finger('pointerup', 80, 50);
  await settle();
  assert.equal(sent()[3][1], 'down');
  assert.equal(sent().at(-1)[1], 'up');
  assert.equal(sent().filter(([, type]) => type === 'down').length, 2);

  const before = sent().length, width = parseFloat(screen.style.width);
  finger('pointerdown', 60, 50, 1);
  finger('pointerdown', 80, 50, 2);
  finger('pointermove', 100, 50, 2);
  finger('pointerup', 100, 50, 2);
  finger('pointerup', 60, 50, 1);
  await settle();
  assert.equal(sent().length, before);
  assert.ok(parseFloat(screen.style.width) > width);
});

test('a tap that began on one page never lands on the next', async () => {
  const { nodes, requests, frame, next } = await viewer();
  const finger = type => nodes.screen['on' + type]({ type, pointerType: 'touch', pointerId: 1, button: 0,
    clientX: 60, clientY: 35, preventDefault() {} });
  const tapped = () => requests.filter(r => r.action === 'pointer').length;
  finger('pointerdown');
  frame.url = 'https://bank.example/pay';
  // The pressed finger took the harness's one timer: the next picture comes by the page's own Retry.
  await nodes.retry.onclick();
  await next();
  assert.equal(nodes.url.textContent, 'bank.example');
  finger('pointerup');
  await settle();
  assert.equal(tapped(), 0);
  finger('pointerdown');
  finger('pointerup');
  await settle();
  assert.equal(tapped(), 2);
});

test('inside Live a check the site turned down for good is told apart from one that ended', async () => {
  const posted = [];
  const { frame, next } = await viewer({ pathname: '/view/live/panel',
    window: { parent: { postMessage: data => posted.push(data.handoff) } } });
  frame.rejected = true;
  await next();
  assert.deepEqual(posted, ['rejected']);
});

test('the live view draws streamed pictures, cropped to the check, and maps a tap through the crop', async () => {
  const cast = { kind: 'cast', image: { x: 0, y: 0, width: 390, height: 844 },
    clip: { x: 30, y: 50, width: 200, height: 100, scale: 2 }, zoomed: true,
    url: 'https://shop.example/pay', checking: true, passkey: false };
  const bytes = new Uint8Array([...picture({ ...cast, checking: false, zoomed: false,
    clip: { x: 0, y: 0, width: 390, height: 844, scale: 1 } }), ...picture(cast)]);
  const { nodes, requests, draws } = await viewer({
    bitmap: { width: 780, height: 1688 },
    reply: ({ action }) => action === 'stream' ? streamed(bytes) : undefined
  });
  for (let i = 0; i < 20 && draws.length < 2; i++) await settle();
  assert.equal(draws.length, 2);
  // The cast is twice the page's CSS pixels: the crop is taken from its own pixels.
  assert.deepEqual(draws[1], [60, 100, 400, 200, 0, 0, 400, 200]);
  assert.equal(nodes.screen.width, 400);
  assert.equal(nodes.title.textContent, 'Confirm you’re human');
  assert.equal(nodes.zoom.hidden, false);
  assert.equal(nodes.status.textContent, 'Live');
  const event = { pointerId: 3, button: 0, clientX: 110, clientY: 70, preventDefault() {} };
  nodes.screen.onpointerdown(event);
  nodes.screen.onpointerup({ ...event, type: 'pointerup' });
  await settle();
  const { controller } = requests.at(-2).args;
  assert.match(controller, /^\d+(-\d+){3}$/);
  assert.deepEqual(requests.at(-1).args, { type: 'up', x: 130, y: 100, controller });
  assert.deepEqual(requests.map(r => r.action), ['stream', 'pointer', 'pointer']);
});

test('a stream that ends with the handoff ends the view', async () => {
  let streams = 0;
  const still = { kind: 'still', image: { x: 0, y: 0, width: 390, height: 844 },
    clip: { x: 0, y: 0, width: 390, height: 844, scale: 1 }, url: 'https://shop.example/', checking: false };
  const { nodes, requests, next } = await viewer({
    reply: ({ action }) => action !== 'stream' ? undefined
      : ++streams === 1 ? streamed(picture(still), { end: true }) : { error: 'This handoff has ended.' }
  });
  for (let i = 0; i < 20 && nodes.status.textContent !== 'Live'; i++) await settle();
  assert.equal(nodes.session.hidden, false);
  await next();
  assert.equal(nodes.status.textContent, 'Ended');
  assert.deepEqual(requests.map(r => r.action), ['stream', 'stream']);
});

test('a busy page polls and streams again after a while; a page that cannot stream keeps polling', async () => {
  let now = 0;
  const clock = { now: () => now };
  let busy = true;
  const { requests, next } = await viewer({ clock,
    reply: ({ action }) => action === 'stream' && busy ? { error: 'Too many live views: at most 4 of one page.' } : undefined
  });
  await next();
  assert.deepEqual(requests.map(r => r.action), ['stream', 'frame', 'frame']);
  busy = false;
  now = 10_001;
  await next();
  await next();
  assert.deepEqual(requests.map(r => r.action), ['stream', 'frame', 'frame', 'stream', 'frame', 'frame']);
});
