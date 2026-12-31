import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startWorker, loadWorker, settle } from './fake-chrome.mjs';

const WORKING = { text: 'PT', title: 'phantab: agents working, click to stop' };
const IDLE = { text: '', title: 'phantab bridge: no agent working' };

test('ping answers an empty result', async () => {
  const fake = await startWorker();
  assert.deepEqual(await fake.op('ping', {}, 7), { id: 7, result: {} });
});

test('an unknown op, or one only on the prototype, is an error', async () => {
  const fake = await startWorker();
  assert.deepEqual(await fake.op('nope', {}, 1), { id: 1, error: 'Unknown bridge operation: nope' });
  assert.deepEqual(await fake.op('toString', {}, 2), { id: 2, error: 'Unknown bridge operation: toString' });
  assert.deepEqual(await fake.op(undefined, {}, 3), { id: 3, error: 'Unknown bridge operation: undefined' });
});

test('a failing chrome call answers its message as the error', async () => {
  const fake = await startWorker();
  fake.overrides['debugger.attach'] = async () => { throw Error('Another debugger is already attached to the tab with id: 5.'); };
  assert.deepEqual(await fake.op('attach', { tabId: 5 }, 1), { id: 1, error: 'Another debugger is already attached to the tab with id: 5.' });
  assert.deepEqual(fake.badge(), IDLE);
  fake.overrides['debugger.attach'] = async () => { throw 'plain'; };
  assert.deepEqual(await fake.op('attach', { tabId: 5 }, 2), { id: 2, error: 'plain' });
});

test('attach and detach call chrome.debugger and keep the badge', async () => {
  const fake = await startWorker();
  assert.deepEqual(await fake.op('attach', { tabId: 5 }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('debugger.attach'), [[{ tabId: 5 }, '1.3']]);
  assert.deepEqual(fake.badge(), WORKING);
  await fake.op('attach', { tabId: 6 });
  assert.deepEqual(await fake.op('detach', { tabId: 5 }, 3), { id: 3, result: {} });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: 5 }]]);
  assert.deepEqual(fake.badge(), WORKING);
  await fake.op('detach', { tabId: 6 });
  assert.deepEqual(fake.badge(), IDLE);
});

test("Chrome's own detach drops the tab from the badge", async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  fake.chrome.debugger.onDetach.fire({ tabId: 5 }, 'target_closed');
  assert.deepEqual(fake.badge(), IDLE);
});

test('send targets the tab, or the child session when given, and answers the result', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  fake.state.sendResults.set('Runtime.callFunctionOn', { result: { value: 2 } });
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Runtime.callFunctionOn', params: { functionDeclaration: '() => 1+1' } }, 1), { id: 1, result: { result: { value: 2 } } });
  await fake.op('send', { tabId: 5, sessionId: 'S1', method: 'Page.enable' });
  assert.deepEqual(fake.callsOf('debugger.sendCommand'), [
    [{ tabId: 5 }, 'Runtime.callFunctionOn', { functionDeclaration: '() => 1+1' }],
    [{ tabId: 5, sessionId: 'S1' }, 'Page.enable', undefined],
  ]);
  // A command with no result still answers an object.
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Page.enable' }, 3), { id: 3, result: {} });
});

// THREAT-MODEL SR-20, L4: an agent that reached the bridge still cannot read cookies, storage or the
// network, nor run browser-wide commands; nothing outside the list reaches chrome.debugger.
test('send refuses every CDP method outside the allow-list, before chrome.debugger sees it', async () => {
  const fake = await startWorker();
  const refused = ['Network.getAllCookies', 'Storage.getCookies', 'Network.getCookies', 'Fetch.enable', 'Browser.close',
    'Security.disable', 'Target.createBrowserContext', 'Page.setDownloadBehavior', 'Runtime.evaluate', 'Nope.nope', '', undefined, 7];
  let id = 10;
  for (const method of refused) {
    assert.deepEqual(await fake.op('send', { tabId: 5, method, params: {} }, ++id), { id, error: 'CDP method not allowed: ' + method });
  }
  // A listed method still never gets universal access.
  for (const grant of [true, 1, 'yes']) {
    const params = { frameId: 'F', worldName: 'phantab', grantUniveralAccess: grant };
    assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Page.createIsolatedWorld', params }, ++id),
      { id, error: 'CDP method not allowed: Page.createIsolatedWorld with grantUniveralAccess' });
  }
  assert.deepEqual(fake.callsOf('debugger.sendCommand'), []);
});

test('send relays an isolated world asked for without universal access', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  const asked = [
    { frameId: 'F', worldName: 'phantab' },
    { frameId: 'F', worldName: 'phantab', grantUniveralAccess: false },
    { frameId: 'F', worldName: 'phantab', grantUniveralAccess: null },
    { frameId: 'F', worldName: 'phantab', grantUniveralAccess: undefined },
  ];
  let id = 10;
  for (const params of asked) {
    const answer = await fake.op('send', { tabId: 5, method: 'Page.createIsolatedWorld', params }, ++id);
    assert.equal(answer.error, undefined, JSON.stringify(params));
  }
  assert.deepEqual(fake.callsOf('debugger.sendCommand'), asked.map(p => [{ tabId: 5 }, 'Page.createIsolatedWorld', p]));
});

test('keepRendering starts a tiny screencast', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('keepRendering', { tabId: 5 }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.state.screencasts.get(5), { format: 'jpeg', quality: 1, maxWidth: 32, maxHeight: 32, everyNthFrame: 60 });
});

test('liveCast restarts the screencast at view size; its stop puts a hidden tab back on the tiny one', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await fake.op('keepRendering', { tabId: 5 });
  const live = { format: 'jpeg', quality: 60, maxWidth: 1280, maxHeight: 1280, everyNthFrame: 1 };
  assert.deepEqual(await fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 1280, maxHeight: 1280 }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.state.screencasts.get(5), live);
  // Hidden again meanwhile: the live view's screencast keeps it rendering, so it is not shrunk.
  await fake.op('keepRendering', { tabId: 5 });
  assert.deepEqual(fake.state.screencasts.get(5), live);
  // Asked again, it restarts: a page that holds still sends its picture once more.
  assert.deepEqual(await fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 1280, maxHeight: 1280 }, 2), { id: 2, result: {} });
  await fake.op('liveCastStop', { tabId: 5 });
  // A second stop has nothing to stop.
  await fake.op('liveCastStop', { tabId: 5 });
  const tiny = { format: 'jpeg', quality: 1, maxWidth: 32, maxHeight: 32, everyNthFrame: 60 };
  assert.deepEqual(fake.callsOf('debugger.sendCommand'), [
    // Each start after a stop, as Chrome refuses one over a running screencast.
    [{ tabId: 5 }, 'Page.stopScreencast'],
    [{ tabId: 5 }, 'Page.startScreencast', tiny],
    [{ tabId: 5 }, 'Page.stopScreencast'],
    [{ tabId: 5 }, 'Page.startScreencast', live],
    [{ tabId: 5 }, 'Page.stopScreencast'],
    [{ tabId: 5 }, 'Page.startScreencast', live],
    [{ tabId: 5 }, 'Page.stopScreencast'],
    [{ tabId: 5 }, 'Page.startScreencast', tiny],
  ]);
});

test('live view starts and stops that arrive together leave the screencast the last one asked for', async () => {
  const fake = await startWorker();
  const live = { quality: 60, maxWidth: 1280, maxHeight: 1280 };
  for (const [tabId, hidden] of [[5, true], [6, false]]) {
    await fake.op('attach', { tabId });
    if (hidden) await fake.op('keepRendering', { tabId });
    const both = await Promise.all([fake.op('liveCast', { tabId, ...live }, 1), fake.op('liveCast', { tabId, ...live }, 2)]);
    assert.deepEqual(both, [{ id: 1, result: {} }, { id: 2, result: {} }]);
    assert.equal(fake.state.screencasts.get(tabId).maxWidth, 1280);
    await Promise.all([fake.op('liveCast', { tabId, ...live }, 3), fake.op('liveCastStop', { tabId }, 4)]);
    assert.equal(fake.state.screencasts.get(tabId)?.maxWidth, hidden ? 32 : undefined);
  }
});

test('a tab hidden while a live view of it comes and goes is kept rendering', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await Promise.all([
    fake.op('keepRendering', { tabId: 5 }),
    fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 800, maxHeight: 600 }),
    fake.op('liveCastStop', { tabId: 5 }),
  ]);
  assert.equal(fake.state.screencasts.get(5)?.maxWidth, 32);
});

test('a live view that Chrome will not start leaves a hidden tab on its tiny screencast', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await fake.op('keepRendering', { tabId: 5 });
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Page.startScreencast' && params.maxWidth !== 32) throw Error('Not active');
    if (method === 'Page.stopScreencast') { fake.state.screencasts.delete(target.tabId); return; }
    fake.state.screencasts.set(target.tabId, params);
  };
  assert.match((await fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 800, maxHeight: 600 }, 1)).error, /Not active/);
  assert.equal(fake.state.screencasts.get(5)?.maxWidth, 32);
});

test('a live view that would not start leaves a resting tab to rest again', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(3000);
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Page.startScreencast' && params.maxWidth !== TINY) throw Error('Not active');
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  assert.match((await fake.op('liveCast', { tabId: 5, ...LIVE }, 1)).error, /Not active/);
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined);
});

// A hidden page nobody uses must not go on drawing at the screen's rate (REST_AFTER in background.ts).
const TINY = 32, LIVE = { quality: 60, maxWidth: 800, maxHeight: 600 };
async function hiddenTab(t) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await fake.op('keepRendering', { tabId: 5 });
  const pass = async ms => { t.mock.timers.tick(ms); await settle(); };
  return { fake, pass, width: () => fake.state.screencasts.get(5)?.maxWidth };
}

test('a hidden tab rests 3 s after its last command, and the next one wakes it first', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(2000);
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  await pass(2999);
  assert.equal(width(), TINY, 'still in use');
  await pass(1);
  assert.equal(width(), undefined, 'resting');
  // Only the screencast ends: the page is told nothing, so focus emulation is left alone.
  assert.deepEqual(fake.callsOf('debugger.sendCommand').at(-1), [{ tabId: 5 }, 'Page.stopScreencast']);
  const before = fake.callsOf('debugger.sendCommand').length;
  await pass(60000);
  assert.equal(fake.callsOf('debugger.sendCommand').length, before, 'a resting tab costs nothing');
  await fake.op('send', { tabId: 5, method: 'Page.captureScreenshot' });
  assert.deepEqual(fake.callsOf('debugger.sendCommand').slice(before).map(c => c[1]),
    ['Page.stopScreencast', 'Page.startScreencast', 'Page.captureScreenshot'], 'drawing again before the screenshot');
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined, 'and it rests again');
});

test('a command to a child session wakes the tab on its own target', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(3000);
  await fake.op('send', { tabId: 5, sessionId: 'S1', method: 'Page.enable' });
  assert.equal(width(), TINY);
  assert.deepEqual(fake.callsOf('debugger.sendCommand').at(-2)[0], { tabId: 5 });
});

test('a tab does not rest while a command to it runs, though long', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  let answer;
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Runtime.callFunctionOn') return new Promise(resolve => { answer = resolve; });
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  await fake.op('send', { tabId: 5, method: 'Runtime.callFunctionOn' }, 1); // not answered yet
  // One that ends meanwhile does not end the other's use.
  await fake.op('send', { tabId: 5, method: 'Page.enable' }, 2);
  await pass(50000);
  assert.equal(width(), TINY);
  answer({});
  await settle();
  await pass(2999);
  assert.equal(width(), TINY);
  await pass(1);
  assert.equal(width(), undefined);
});

test('a failed command still lets the tab rest', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Page.enable') throw Error('no');
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  assert.match((await fake.op('send', { tabId: 5, method: 'Page.enable' }, 1)).error, /no/);
  await pass(3000);
  assert.equal(width(), undefined);
});

test('a tab a call only waits on is used, and is sent nothing for it', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  const before = fake.callsOf('debugger.sendCommand').length;
  for (let i = 0; i < 5; i++) {
    await pass(2000);
    assert.deepEqual(await fake.op('used', { tabId: 5 }, 10 + i), { id: 10 + i, result: {} });
  }
  assert.equal(width(), TINY);
  assert.equal(fake.callsOf('debugger.sendCommand').length, before);
  await pass(3000);
  assert.equal(width(), undefined);
  await fake.op('used', { tabId: 5 });
  assert.equal(width(), TINY, 'it wakes a resting tab too');
});

test('a tab does not rest while it is traced', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker();
  fake.port.receive({ welcome: true, devTools: true });
  await settle();
  await fake.op('attach', { tabId: 5 });
  await fake.op('keepRendering', { tabId: 5 });
  const pass = async ms => { t.mock.timers.tick(ms); await settle(); };
  const width = () => fake.state.screencasts.get(5)?.maxWidth;
  assert.equal((await fake.op('send', { tabId: 5, method: 'Tracing.start' }, 1)).error, undefined);
  await pass(120000);
  assert.equal(width(), TINY);
  fake.chrome.debugger.onEvent.fire({ tabId: 5 }, 'Tracing.tracingComplete', { stream: 'S' });
  await pass(2999);
  assert.equal(width(), TINY);
  await pass(1);
  assert.equal(width(), undefined, 'the trace is over');
  // One that did not start holds nothing awake.
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Tracing.start') throw Error('no');
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  assert.match((await fake.op('send', { tabId: 5, method: 'Tracing.start' }, 2)).error, /no/);
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined);
});

test('a command Chrome never answers holds the tab awake for a minute, not for good', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (target.sessionId) return new Promise(() => {}); // its session ended under the command
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  await fake.op('send', { tabId: 5, sessionId: 'S1', method: 'Page.enable' }, 1);
  await pass(60000);
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined);
});

test('a wake that failed is tried again by the next command', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(3000);
  let fails = 1;
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Page.startScreencast' && fails-- > 0) throw Error('no');
    if (method === 'Page.stopScreencast') fake.state.screencasts.delete(target.tabId);
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  assert.equal(width(), undefined);
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  assert.equal(width(), TINY);
});

test('a wake whose stop failed but whose start did not still rests', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(3000);
  let fails = 1;
  fake.overrides['debugger.sendCommand'] = async (target, method, params) => {
    if (method === 'Page.stopScreencast') { if (fails-- > 0) throw Error('no'); fake.state.screencasts.delete(target.tabId); }
    if (method === 'Page.startScreencast') fake.state.screencasts.set(target.tabId, params);
  };
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined);
});

test('a watched tab never rests; it does once the live view ends', async t => {
  const { fake, pass, width } = await hiddenTab(t);
  await pass(3000);
  await fake.op('liveCast', { tabId: 5, ...LIVE });
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  assert.equal(width(), 800, 'a command leaves the live picture alone');
  await pass(60000);
  assert.equal(width(), 800);
  await fake.op('liveCastStop', { tabId: 5 });
  assert.equal(width(), TINY);
  await pass(3000);
  assert.equal(width(), undefined);
});

test('a tab that is no longer the service\'s is sent nothing when its rest would have come', async t => {
  for (const end of ['detach', 'lost', 'stopped']) {
    const { fake, pass } = await hiddenTab(t);
    if (end === 'detach') await fake.op('detach', { tabId: 5 });
    else if (end === 'lost') fake.chrome.debugger.onDetach.fire({ tabId: 5 }, 'target_closed');
    else fake.chrome.action.onClicked.fire();
    await settle();
    const before = fake.callsOf('debugger.sendCommand').length;
    await pass(4000);
    assert.equal(fake.callsOf('debugger.sendCommand').slice(before).filter(c => /Screencast/.test(c[1])).length, 0, end);
    t.mock.timers.reset();
  }
});

test('a tab never kept rendering gets no screencast from its commands', async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  t.mock.timers.tick(10000); await settle();
  await fake.op('send', { tabId: 5, method: 'Page.enable' });
  assert.deepEqual(fake.callsOf('debugger.sendCommand').map(c => c[1]), ['Page.enable', 'Page.enable']);
});

test('liveCastStop on a tab not kept rendering stops the screencast', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  await fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 800, maxHeight: 600 });
  await fake.op('liveCastStop', { tabId: 5 });
  assert.deepEqual(fake.callsOf('debugger.sendCommand').at(-1), [{ tabId: 5 }, 'Page.stopScreencast']);
});

test('liveCast refuses sizes and qualities out of range, and a failed start leaves no live cast', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  for (const bad of [{ quality: 0, maxWidth: 800, maxHeight: 600 }, { quality: 60, maxWidth: 8000, maxHeight: 600 }, { quality: 60, maxWidth: 800 }]) {
    const reply = await fake.op('liveCast', { tabId: 5, ...bad }, 1);
    assert.match(reply.error, /liveCast takes/);
  }
  assert.equal(fake.callsOf('debugger.sendCommand').length, 0);
  fake.overrides['debugger.sendCommand'] = async () => { throw Error('Debugger is not attached to the tab with id: 5.'); };
  assert.match((await fake.op('liveCast', { tabId: 5, quality: 60, maxWidth: 800, maxHeight: 600 }, 1)).error, /not attached/);
  delete fake.overrides['debugger.sendCommand'];
  await fake.op('liveCastStop', { tabId: 5 });
  // Only the failed start, with its own stop: liveCastStop found no live cast to end.
  assert.deepEqual(fake.callsOf('debugger.sendCommand').map(c => c[1]), ['Page.stopScreencast', 'Page.startScreencast']);
});

test('createWindow opens an unfocused window at the given place and records it as a hidden agent window', async () => {
  const fake = await startWorker();
  const reply = await fake.op('createWindow', { url: 'about:blank', left: 10, top: 20, width: 800, height: 600 }, 1);
  assert.deepEqual(fake.callsOf('windows.create'), [[{ url: 'about:blank', focused: false, left: 10, top: 20, width: 800, height: 600 }]]);
  const [w] = [...fake.state.windows.values()];
  const [t] = [...fake.state.tabs.values()];
  assert.deepEqual(reply, { id: 1, result: { windowId: w.id, tabId: t.id } });
  assert.deepEqual(fake.state.session.windows, { [w.id]: false });
  assert.ok(!('state' in fake.callsOf('windows.create')[0][0]), 'never minimized');
});

test('createTab opens in the last-focused window when it is a normal owner window', async () => {
  const fake = await startWorker({ windows: [{ id: 1, lastFocused: true }, { id: 2 }] });
  const reply = await fake.op('createTab', { url: 'https://a.test/' }, 1);
  assert.deepEqual(fake.callsOf('tabs.create'), [[{ windowId: 1, url: 'https://a.test/', active: true }]]);
  assert.deepEqual(fake.callsOf('windows.update'), [[1, { focused: true }]]);
  assert.equal(reply.result.windowId, 1);
  assert.equal(typeof reply.result.tabId, 'number');
});

test('createTab skips agent, incognito and non-normal windows', async () => {
  const fake = await startWorker({ windows: [
    { id: 1, lastFocused: true },
    { id: 2, incognito: true },
    { id: 3, type: 'popup' },
    { id: 4 },
  ], session: { windows: { 1: true } } });
  // Window 1 is an agent window even while shown to the owner.
  await fake.op('createTab', { url: 'https://a.test/' });
  assert.deepEqual(fake.callsOf('tabs.create'), [[{ windowId: 4, url: 'https://a.test/', active: true }]]);
  assert.deepEqual(fake.callsOf('windows.update'), [[4, { focused: true }]]);
});

test('createTab opens a focused new window when the owner has none', async () => {
  const fake = await startWorker({ windows: [{ id: 2, incognito: true }] });
  const reply = await fake.op('createTab', { url: 'https://a.test/' }, 1);
  assert.deepEqual(fake.callsOf('tabs.create'), []);
  assert.deepEqual(fake.callsOf('windows.create'), [[{ url: 'https://a.test/', focused: true }]]);
  const w = [...fake.state.windows.values()].at(-1);
  const t = [...fake.state.tabs.values()].at(-1);
  assert.deepEqual(reply, { id: 1, result: { windowId: w.id, tabId: t.id } });
  // An owner window is never recorded as an agent window.
  assert.deepEqual(fake.state.session.windows, {});
});

test('tabs and tab answer the tab summary', async () => {
  const fake = await startWorker({ tabs: [{ id: 5, windowId: 1, title: 'A', url: 'https://a.test/', active: true }, { id: 6, windowId: 2 }] });
  assert.deepEqual(await fake.op('tabs', {}, 1), { id: 1, result: [
    { tabId: 5, windowId: 1, title: 'A', url: 'https://a.test/' },
    { tabId: 6, windowId: 2, title: 'Tab 6', url: 'https://example.test/6' },
  ] });
  assert.deepEqual(fake.callsOf('tabs.query'), [[{}]]);
  assert.deepEqual(await fake.op('tab', { tabId: 5 }, 2), { id: 2, result: { tabId: 5, windowId: 1, title: 'A', url: 'https://a.test/' } });
  assert.deepEqual(await fake.op('tab', { tabId: 9 }, 3), { id: 3, error: 'No tab with id: 9.' });
});

test('closeTab removes the tab', async () => {
  const fake = await startWorker({ tabs: [{ id: 5, windowId: 1 }] });
  assert.deepEqual(await fake.op('closeTab', { tabId: 5 }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('tabs.remove'), [[5]]);
});

test('focus activates the tab and focuses its window', async () => {
  const fake = await startWorker({ windows: [{ id: 3 }], tabs: [{ id: 5, windowId: 3 }] });
  assert.deepEqual(await fake.op('focus', { tabId: 5 }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('tabs.update'), [[5, { active: true }]]);
  assert.deepEqual(fake.callsOf('windows.update'), [[3, { focused: true }]]);
});

test('focus with window false activates the tab and leaves the window unfocused', async () => {
  const fake = await startWorker({ windows: [{ id: 3 }], tabs: [{ id: 5, windowId: 3 }] });
  assert.deepEqual(await fake.op('focus', { tabId: 5, window: false }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('tabs.update'), [[5, { active: true }]]);
  assert.deepEqual(fake.callsOf('windows.update'), []);
});

test('markShown ignores windows it did not create', async () => {
  const fake = await startWorker({ windows: [{ id: 3 }], tabs: [{ id: 5, windowId: 3 }] });
  const writes = fake.callsOf('storage.session.set').length;
  assert.deepEqual(await fake.op('markShown', { windowId: 3, shown: true }, 1), { id: 1, result: {} });
  assert.equal(fake.callsOf('storage.session.set').length, writes);
  assert.deepEqual(fake.callsOf('scripting.executeScript'), []);
});

test('markShown records the state, and a shown window gets its frames back', async () => {
  const fake = await startWorker();
  const { result: { windowId, tabId } } = await fake.op('createWindow', { url: 'about:blank' });
  assert.deepEqual(await fake.op('markShown', { windowId, shown: true }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.state.session.windows, { [windowId]: true });
  const injections = fake.callsOf('scripting.executeScript').map(([i]) => i);
  assert.equal(injections.length, 1);
  assert.deepEqual(injections[0].target, { tabId, allFrames: true });

  // The injected function stops the guard, and does nothing where there is none.
  const stopped = [];
  globalThis.phantabForeignFrames = { stop: () => stopped.push(true) };
  try { injections[0].func(); } finally { delete globalThis.phantabForeignFrames; }
  assert.deepEqual(stopped, [true]);
  assert.doesNotThrow(() => injections[0].func());

  await fake.op('markShown', { windowId, shown: false });
  assert.deepEqual(fake.state.session.windows, { [windowId]: false });
  assert.equal(fake.callsOf('scripting.executeScript').length, 1, 'hiding injects nothing');
  // Truthy, not just true, counts as shown.
  await fake.op('markShown', { windowId, shown: 1 });
  assert.deepEqual(fake.state.session.windows, { [windowId]: true });
});

test('a hidden agent window is muted, and has its sound back once shown', async () => {
  const fake = await startWorker();
  const { result: { windowId, tabId } } = await fake.op('createWindow', { url: 'about:blank' });
  assert.equal(fake.state.tabs.get(tabId).muted, true);
  await fake.op('markShown', { windowId, shown: true });
  await settle();
  assert.equal(fake.state.tabs.get(tabId).muted, false);
  await fake.op('markShown', { windowId, shown: false });
  await settle();
  assert.equal(fake.state.tabs.get(tabId).muted, true);
});

test('a tab a hidden page opens is muted and the agent tab made active again', async () => {
  const fake = await startWorker({ windows: [{ id: 1 }], tabs: [{ id: 5, windowId: 1 }] });
  const { result: { windowId, tabId } } = await fake.op('createWindow', { url: 'about:blank' });
  await fake.op('attach', { tabId });
  const opened = { id: 900, windowId, active: true, openerTabId: tabId };
  fake.state.tabs.set(900, { ...opened });
  fake.chrome.tabs.onCreated.fire(opened);
  await settle();
  assert.equal(fake.state.tabs.get(900).muted, true);
  assert.deepEqual(fake.callsOf('tabs.update').filter(([id]) => id === tabId).at(-1), [tabId, { active: true }]);

  // A tab opened in the background leaves the active tab as it is.
  const behind = { id: 901, windowId, active: false, openerTabId: tabId };
  fake.state.tabs.set(901, { ...behind });
  const updates = fake.callsOf('tabs.update').length;
  fake.chrome.tabs.onCreated.fire(behind);
  await settle();
  assert.deepEqual(fake.callsOf('tabs.update').slice(updates), [[901, { muted: true }]]);

  // The owner's windows, and an agent window shown to the owner, are left alone.
  await fake.op('markShown', { windowId, shown: true });
  await settle();
  const before = fake.callsOf('tabs.update').length;
  for (const tab of [{ id: 902, windowId: 1, active: true, openerTabId: 5 }, { id: 903, windowId, active: true, openerTabId: tabId }]) {
    fake.state.tabs.set(tab.id, { ...tab });
    fake.chrome.tabs.onCreated.fire(tab);
  }
  await settle();
  assert.deepEqual(fake.callsOf('tabs.update').slice(before), []);
});

// THREAT-MODEL SR-61, L1: a link clicked in another app lands in Chrome's last used window, hidden or not.
const soon = () => new Promise(resolve => setTimeout(resolve, 60));
async function linkInHiddenWindow({ windows, transitionType, focus = [], answered = true }) {
  const fake = await startWorker({ windows, tabs: windows.map(w => ({ id: w.id * 10, windowId: w.id })) });
  const { result: { windowId, tabId } } = await fake.op('createWindow', { url: 'about:blank' });
  await fake.op('attach', { tabId });
  for (const id of [...focus, windowId, -1]) { fake.chrome.windows.onFocusChanged.fire(id); await settle(); }
  fake.state.lastFocused = windowId;
  // Before its page answers, a tab's history holds one entry with no address, marked `link`.
  const answer = () => fake.state.sendResults.set('Page.getNavigationHistory', { currentIndex: 0, entries: [{ url: 'https://clicked.test/', transitionType }] });
  fake.state.sendResults.set('Page.getNavigationHistory', { currentIndex: 0, entries: [{ url: '', transitionType: 'link' }] });
  if (answered) answer();
  const tab = { id: 900, windowId, active: true, openerTabId: tabId, url: '', pendingUrl: 'https://clicked.test/' };
  fake.state.tabs.set(900, { ...tab });
  fake.chrome.tabs.onCreated.fire(tab);
  await soon();
  return { fake, windowId, tabId, answer, where: () => fake.state.tabs.get(900).windowId };
}

test('a link the owner clicks in another app leaves the hidden agent window for the one they used last', async () => {
  const { fake, tabId, where } = await linkInHiddenWindow({ windows: [{ id: 1 }, { id: 2 }, { id: 3 }], transitionType: 'auto_toplevel', focus: [3, 2] });
  assert.equal(where(), 2);
  assert.equal(fake.state.tabs.get(900).muted, false);
  assert.deepEqual(fake.callsOf('tabs.update').filter(([, info]) => info.active), [[tabId, { active: true }], [900, { active: true }]]);
  assert.deepEqual(fake.callsOf('windows.update'), [[2, { focused: true }]]);
  // Its history was read in a session of its own, which is over; the agent's goes on.
  assert.deepEqual([...fake.state.attached.keys()], [tabId]);
  assert.deepEqual(fake.posted().filter(m => m.event), []);
});

test('a clicked link goes to a window that is not minimized when none was used yet, or to a new one', async () => {
  const some = await linkInHiddenWindow({ windows: [{ id: 1, state: 'minimized' }, { id: 2 }], transitionType: 'auto_toplevel' });
  assert.equal(some.where(), 2);
  const none = await linkInHiddenWindow({ windows: [], transitionType: 'auto_toplevel' });
  assert.deepEqual(none.fake.callsOf('windows.create').at(-1), [{ tabId: 900, focused: true }]);
  assert.notEqual(none.where(), none.windowId);
  assert.equal(none.fake.state.tabs.get(900).muted, false);
});

test('a tab a hidden page opens itself stays in the hidden window, a Ctrl click\'s too', async () => {
  const { fake, windowId, where } = await linkInHiddenWindow({ windows: [{ id: 1 }], transitionType: 'link' });
  assert.equal(where(), windowId);
  assert.equal(fake.state.tabs.get(900).muted, true);
  assert.deepEqual(fake.callsOf('windows.update'), []);
  assert.equal(fake.state.attached.has(900), false);
});

const slowLink = () => linkInHiddenWindow({ windows: [{ id: 1 }], transitionType: 'auto_toplevel', answered: false });

test('a clicked link waits for its page, and stays where it is once the window is the owner\'s', async () => {
  const slow = await slowLink();
  await soon();
  assert.equal(slow.where(), slow.windowId);
  slow.answer();
  await soon();
  assert.equal(slow.where(), 1);

  const shown = await slowLink();
  await shown.fake.op('markShown', { windowId: shown.windowId, shown: true });
  shown.answer();
  await soon();
  assert.equal(shown.where(), shown.windowId);
  assert.deepEqual([...shown.fake.state.attached.keys()], [shown.tabId]);
});

test('reading a new tab gives way to the service, a badge click and the window\'s close', async () => {
  const taken = await slowLink();
  assert.equal(taken.fake.state.attached.has(900), true);
  assert.equal((await taken.fake.op('attach', { tabId: 900 })).error, undefined);
  taken.answer();
  await soon();
  assert.equal(taken.where(), taken.windowId);
  assert.equal(taken.fake.state.attached.has(900), true, 'the service keeps the session it opened');

  const badge = await slowLink();
  badge.fake.chrome.action.onClicked.fire();
  badge.answer();
  await soon();
  assert.equal(badge.fake.state.attached.size, 0);
  assert.equal(badge.where(), badge.windowId);

  const closed = await slowLink();
  assert.equal((await closed.fake.op('closeTab', { tabId: closed.tabId })).error, undefined);
  await soon();
  assert.equal(closed.fake.state.tabs.has(900), false);
  assert.equal(closed.fake.state.windows.has(closed.windowId), false);
  assert.deepEqual(closed.fake.callsOf('windows.remove'), []);
});

test('a clicked link is not closed with the hidden window it left', async () => {
  const { fake, windowId, tabId, answer, where } = await slowLink();
  // The close has listed the tab when its page answers, and goes on once its move has begun: a move slower
  // than the close of every other tab.
  const { getTargets } = fake.chrome.debugger;
  fake.chrome.debugger.getTargets = async () => { const all = await getTargets(); answer(); return all; };
  const { move, query } = fake.chrome.tabs;
  let begun;
  const moving = new Promise(resolve => { begun = resolve; });
  fake.chrome.tabs.move = async (...args) => { begun(); await new Promise(resolve => setTimeout(resolve, 150)); return move(...args); };
  fake.chrome.tabs.query = async info => { const all = await query(info); if (info.windowId === windowId) await moving; return all; };
  await fake.op('closeTab', { tabId });
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal(where(), 1);
  assert.equal(fake.state.windows.has(windowId), false);
  assert.deepEqual(fake.callsOf('windows.remove'), []);
});

test('a step Chrome refuses while the owner drags a tab is tried again', async () => {
  const { fake, tabId, answer, where } = await slowLink();
  const dragging = Error('Tabs cannot be edited right now (user may be dragging a tab).');
  const { move, update } = fake.chrome.tabs;
  let moves = 0, activations = 0;
  fake.chrome.tabs.move = async (...args) => { if (!moves++) throw dragging; return move(...args); };
  fake.chrome.tabs.update = async (id, info) => { if (info.active && !activations++) throw dragging; return update(id, info); };
  answer();
  await new Promise(resolve => setTimeout(resolve, 700));
  assert.deepEqual([moves, activations], [2, 2]);
  assert.equal(where(), 1);
  assert.equal(fake.state.tabs.get(900).muted, false);
  assert.deepEqual(fake.callsOf('windows.update'), [[1, { focused: true }]]);
  assert.deepEqual([...fake.state.attached.keys()], [tabId]);
});

test('a tab its page opened, which has no pendingUrl, is not read at all', async () => {
  const fake = await startWorker({ windows: [{ id: 1 }], tabs: [] });
  const { result: { windowId, tabId } } = await fake.op('createWindow', { url: 'about:blank' });
  const tab = { id: 900, windowId, active: true, openerTabId: tabId, url: '' };
  fake.state.tabs.set(900, { ...tab });
  fake.chrome.tabs.onCreated.fire(tab);
  await soon();
  assert.deepEqual(fake.callsOf('debugger.attach'), []);
  assert.equal(fake.state.tabs.get(900).muted, true);
});

test('a closed window leaves the agent-window record', async () => {
  const fake = await startWorker();
  const { result: { windowId } } = await fake.op('createWindow', { url: 'about:blank' });
  fake.chrome.windows.onRemoved.fire(windowId);
  await settle();
  assert.deepEqual(fake.state.session.windows, {});
});

// THREAT-MODEL SR-90, L1: the developer-tools commands cross only on a connection whose first welcome
// declared devTools as the boolean true. No welcome turns on a cookie command or any other ban.
const DEVTOOLS = ['Emulation.clearGeolocationOverride', 'Emulation.setCPUThrottlingRate', 'Emulation.setEmulatedMedia',
  'Emulation.setGeolocationOverride', 'Emulation.setUserAgentOverride', 'IO.close', 'IO.read', 'Log.enable',
  'Network.emulateNetworkConditions', 'Network.enable', 'Network.getResponseBody',
  'Runtime.terminateExecution', 'Tracing.end', 'Tracing.start'];
// A stream read or close needs the tab's own finished trace (SR-91), tested on its own below.
const RELAYED = DEVTOOLS.filter(m => !m.startsWith('IO.'));
const offError = m => 'CDP method not allowed: ' + m + ' (a developer tool; the service did not turn on devTools)';

test('developer-tools commands are refused unless the welcome declared devTools', async () => {
  for (const welcome of [null, { welcome: true, events: ['Page.frameNavigated'] }, { welcome: true, devTools: 'true' },
    { welcome: true, devTools: 1 }, { welcome: true, devTools: false }]) {
    const fake = await startWorker();
    if (welcome) fake.port.receive(welcome);
    await settle();
    await fake.op('attach', { tabId: 5 });
    let id = 0;
    for (const method of DEVTOOLS) {
      assert.deepEqual(await fake.op('send', { tabId: 5, method, params: {} }, ++id), { id, error: offError(method) }, JSON.stringify(welcome));
    }
    assert.deepEqual(fake.callsOf('debugger.sendCommand'), [], JSON.stringify(welcome));
  }
});

test('with devTools declared the developer-tools commands are relayed, and the bans still hold', async () => {
  const fake = await startWorker();
  fake.port.receive({ welcome: true, events: ['Page.frameNavigated'], devTools: true });
  await settle();
  await fake.op('attach', { tabId: 5 });
  let id = 0;
  for (const method of RELAYED) {
    assert.deepEqual(await fake.op('send', { tabId: 5, method, params: {} }, ++id), { id, result: {} });
  }
  assert.deepEqual(fake.callsOf('debugger.sendCommand').map(c => c[1]), RELAYED);
  for (const method of ['Network.getAllCookies', 'Network.getCookies', 'Network.setCookie', 'Network.deleteCookies',
    'Network.setExtraHTTPHeaders', 'Storage.getCookies', 'Fetch.enable', 'Browser.close', 'Security.disable', 'Page.setDownloadBehavior']) {
    assert.deepEqual(await fake.op('send', { tabId: 5, method, params: {} }, ++id), { id, error: 'CDP method not allowed: ' + method });
  }
  assert.equal(fake.callsOf('debugger.sendCommand').length, RELAYED.length);
});

// THREAT-MODEL SR-91, L1: IO.read and IO.close reach only the stream the tab's own trace finished with,
// on its own target, until that stream is closed; any other handle, tab or session is refused unsent.
test("a stream is read only for the tab's own finished trace, until it is closed", async () => {
  const fake = await startWorker();
  fake.port.receive({ welcome: true, events: ['Page.frameNavigated'], devTools: true });
  await settle();
  await fake.op('attach', { tabId: 5 });
  await fake.op('attach', { tabId: 6 });
  const refused = m => 'CDP method not allowed: ' + m + " (not this tab's trace)";
  let id = 0;
  const read = (tabId, handle, extra = {}) => fake.op('send', { tabId, method: 'IO.read', params: { handle }, ...extra }, ++id);
  // No trace yet: no handle is read.
  assert.deepEqual(await read(5, '1'), { id, error: refused('IO.read') });
  await fake.op('send', { tabId: 5, method: 'Tracing.start', params: {} }, ++id);
  // A running trace has no stream yet.
  assert.deepEqual(await read(5, '1'), { id, error: refused('IO.read') });
  fake.chrome.debugger.onEvent.fire({ tabId: 5 }, 'Tracing.tracingComplete', { dataLossOccurred: false, stream: '7' });
  const before = fake.callsOf('debugger.sendCommand').length;
  assert.deepEqual(await read(5, '8'), { id, error: refused('IO.read') }, 'another handle');
  assert.deepEqual(await read(6, '7'), { id, error: refused('IO.read') }, 'another tab');
  assert.deepEqual(await read(5, '7', { sessionId: 'S1' }), { id, error: refused('IO.read') }, 'a child session');
  assert.equal(fake.callsOf('debugger.sendCommand').length, before);
  assert.deepEqual(await read(5, '7'), { id, result: {} });
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'IO.close', params: { handle: '7' } }, ++id), { id, result: {} });
  assert.deepEqual(await read(5, '7'), { id, error: refused('IO.read') }, 'a closed stream');
  assert.deepEqual(fake.callsOf('debugger.sendCommand').slice(before).map(c => [c[1], c[2]]),
    [['IO.read', { handle: '7' }], ['IO.close', { handle: '7' }]]);
});

test("only a port's first welcome declares devTools, and a new connection starts without it", async t => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 });
  const fake = await startWorker({ start: false });
  await loadWorker();
  fake.port.receive({ welcome: true });
  fake.port.receive({ welcome: true, devTools: true });
  await settle();
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Log.enable' }, 1), { id: 1, error: offError('Log.enable') });
  fake.port.disconnect();
  await settle();
  t.mock.timers.tick(1000);
  fake.port.receive({ welcome: true, devTools: true });
  await settle();
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Log.enable' }, 2), { id: 2, result: {} });
  fake.port.disconnect();
  await settle();
  t.mock.timers.tick(2000);
  assert.equal(fake.ports.length, 3);
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('send', { tabId: 5, method: 'Log.enable' }, 3), { id: 3, error: offError('Log.enable') });
});
