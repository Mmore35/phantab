// A service handing its pages to the next one (docs/ARCHITECTURE.md, Handover): the dropped link's tabs stay
// attached and their hidden windows open until the next service says it is done, or the deadline passes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startWorker, loadWorker, settle, CODE } from './fake-chrome.mjs';

async function advance(t, ms, step = 100) {
  for (let i = 0; i < ms; i += step) { t.mock.timers.tick(step); await settle(); }
}
const connects = fake => fake.callsOf('runtime.connectNative').length;
const closes = fake => fake.callsOf('debugger.sendCommand').filter(([, method]) => method === 'Target.closeTarget');

// Two hidden agent windows, each with its agent tab attached.
async function twoWindows(t) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }], tabs: [{ id: 5, windowId: 1 }], start: false });
  await loadWorker();
  fake.port.receive({ welcome: true });
  await settle();
  const a = (await fake.op('createWindow', { url: 'about:blank' })).result;
  await fake.op('attach', { tabId: a.tabId });
  const b = (await fake.op('createWindow', { url: 'about:blank' })).result;
  await fake.op('attach', { tabId: b.tabId });
  return { fake, a, b };
}

test('inside a handover a dropped link keeps its tabs; the next link adopts one, and handoverDone cleans up the other', async t => {
  const { fake, a, b } = await twoWindows(t);
  assert.deepEqual((await fake.op('handover', { ms: 60000 }, 1)), { id: 1, result: {} });
  fake.calls.length = 0;
  fake.port.disconnect();
  await settle();
  assert.deepEqual(fake.callsOf('debugger.detach'), [], 'nothing detached');
  assert.deepEqual(closes(fake), [], 'no window closed');
  assert.deepEqual(fake.state.local.handover, { until: 60000, tabs: [a.tabId, b.tabId] });

  await advance(t, 1000);
  assert.equal(connects(fake), 1, 'the next service is linked');
  assert.deepEqual((await fake.op('attach', { tabId: a.tabId }, 2)), { id: 2, result: {} });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: a.tabId }]], 'adopted: the old service\'s session ends');
  assert.deepEqual(fake.callsOf('debugger.attach'), [[{ tabId: a.tabId }, '1.3']], 'and the next one gets its own');
  assert.equal(fake.posted().some(m => m.event === 'detach'), false, 'no detach is reported');

  await fake.op('handoverDone', {});
  await settle(20);
  assert.deepEqual(closes(fake).map(([x]) => x.tabId), [b.tabId], 'the tab not taken back closes with its hidden window');
  assert.equal(fake.state.windows.has(b.windowId), false);
  assert.equal(fake.state.windows.has(a.windowId), true, 'the window taken back stays');
  assert.equal(fake.state.attached.has(a.tabId), true);
  assert.equal(fake.state.local.handover, undefined);
});

test('with no handoverDone, the deadline cleans up what no service took back; a longer handover is cut to 60 s', async t => {
  const { fake, a, b } = await twoWindows(t);
  await fake.op('handover', { ms: 999999 });
  assert.equal(fake.state.local.handover.until, 60000);
  fake.state.connectFailures = 1000; // no service comes back
  fake.port.disconnect();
  await settle();
  await advance(t, 59000, 1000);
  assert.equal(fake.state.windows.has(a.windowId), true, 'kept until the deadline');
  await advance(t, 2000, 1000);
  assert.equal(fake.state.windows.has(a.windowId), false);
  assert.equal(fake.state.windows.has(b.windowId), false);
  assert.equal(fake.state.local.handover, undefined);
});

test('a link that drops with no handover is cleaned up at once, as before', async t => {
  const { fake, a, b } = await twoWindows(t);
  fake.port.disconnect();
  await settle(20);
  assert.equal(fake.state.windows.has(a.windowId), false);
  assert.equal(fake.state.windows.has(b.windowId), false);
});

test('a worker that restarts inside a handover waits for it, and takes over a tab it no longer lists', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker({
    windows: [{ id: 1, lastFocused: true }, { id: 10 }],
    tabs: [{ id: 5, windowId: 1 }, { id: 20, windowId: 10 }, { id: 21, windowId: 10 }],
    session: { windows: { 10: false } },
    local: { handover: { until: 30000, tabs: [20] } },
    start: false,
  });
  // Chrome kept the old worker's debugger sessions.
  fake.state.attached.set(20, new Set());
  fake.state.attached.set(21, new Set());
  await loadWorker();
  assert.deepEqual(closes(fake), [], 'no cleanup at start');
  assert.equal(fake.state.windows.has(10), true);
  fake.port.receive({ welcome: true });
  await settle();
  fake.calls.length = 0;
  await fake.op('attach', { tabId: 20 });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: 20 }]], 'a listed tab is adopted in a fresh session');
  assert.deepEqual(fake.callsOf('debugger.attach'), [[{ tabId: 20 }, '1.3']]);
  fake.calls.length = 0;
  assert.deepEqual((await fake.op('attach', { tabId: 21 }, 9)), { id: 9, result: {} });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: 21 }]], 'an unlisted one: its old session is ended');
  assert.deepEqual(fake.callsOf('debugger.attach'), [[{ tabId: 21 }, '1.3'], [{ tabId: 21 }, '1.3']], 'refused, then attached anew');
  assert.equal(fake.state.attached.has(21), true);
  await fake.op('handoverDone', {});
  await settle(20);
  assert.equal(fake.state.windows.has(10), true, 'the window both tabs are in stays');
});

test('outside a handover, attaching a tab another debugger holds still fails', async () => {
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }], tabs: [{ id: 5, windowId: 1 }] });
  fake.state.attached.set(5, new Set());
  const reply = await fake.op('attach', { tabId: 5 });
  assert.match(reply.error, /already attached/);
});

test('a welcome from a service of another version reloads the extension once nothing is attached, once per version', async () => {
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }], tabs: [{ id: 5, windowId: 1 }] });
  fake.port.receive({ welcome: true, version: CODE });
  await settle();
  assert.deepEqual(fake.callsOf('runtime.reload'), [], 'the same version');

  await fake.op('attach', { tabId: 5 });
  fake.port.receive({ welcome: true, version: '0.2.0' });
  await settle();
  assert.deepEqual(fake.callsOf('runtime.reload'), [], 'not while a tab is attached');
  await fake.op('detach', { tabId: 5 });
  await settle(20);
  assert.equal(fake.callsOf('runtime.reload').length, 1, 'once it is idle');
  assert.equal(fake.state.local.reloadedFor, '0.2.0');

  const again = await startWorker({ local: { reloadedFor: '0.2.0' } });
  again.port.receive({ welcome: true, version: '0.2.0' });
  await settle();
  assert.deepEqual(again.callsOf('runtime.reload'), [], 'files the update left as they were do not reload it again');
});

// Chrome kept running an older copy of the worker under newer files (Chrome 158, the 0.6.2 worker under the
// files of 0.6.7, across restarts): the manifest then matches the service, and only the code is old.
test('code older than its files reloads when a service of the files\' version welcomes it', async () => {
  const fake = await startWorker({ manifestVersion: '9.9.9' });
  assert.equal(fake.port.sent[0].hello.version, '9.9.9');
  assert.equal(fake.port.sent[0].hello.code, CODE);
  fake.port.receive({ welcome: true, version: '9.9.9' });
  await settle();
  assert.equal(fake.callsOf('runtime.reload').length, 1, 'the code is not the service\'s version');
  assert.equal(fake.state.local.reloadedFor, '9.9.9');

  const current = await startWorker({ manifestVersion: '0.1.0' });
  current.port.receive({ welcome: true, version: CODE });
  await settle();
  assert.deepEqual(current.callsOf('runtime.reload'), [], 'code of the service\'s version, whatever the manifest says');
});

// A tab handed to its owner is detached, but the extension still reads its check (lookQuiet): a reload would forget it.
test('a tab handed to its owner keeps the extension from reloading until it is taken back', async () => {
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }], tabs: [{ id: 5, windowId: 1 }] });
  await fake.op('attach', { tabId: 5 });
  fake.port.receive({ welcome: true, version: '0.2.0' });
  await settle();
  await fake.op('detach', { tabId: 5, handed: true });
  await settle(20);
  assert.deepEqual(fake.callsOf('runtime.reload'), [], 'not while the owner has it');
  await fake.op('attach', { tabId: 5 });
  await fake.op('detach', { tabId: 5 });
  await settle(20);
  assert.equal(fake.callsOf('runtime.reload').length, 1, 'once it is taken back and let go');
});
