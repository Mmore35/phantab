import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { startWorker } from './fake-chrome.mjs';

const LOOK = { wallTitle: true, fields: { total: 0, empty: 0 }, usable: 0, frames: [{ src: 'https://challenges.cloudflare.com/x', shows: true }] };

// THREAT-MODEL SR-69: a page handed to its owner has no debugger attached, and its check is read with
// lookQuiet instead. Only such a tab can be read that way.
test('lookQuiet refuses a tab that was not handed to its owner', async () => {
  const fake = await startWorker();
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 1), { id: 1, error: 'Tab 5 was not handed to its owner; it is read through the debugger.' });
  await fake.op('attach', { tabId: 5 });
  await fake.op('detach', { tabId: 5 });
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 2), { id: 2, error: 'Tab 5 was not handed to its owner; it is read through the debugger.' });
  assert.equal(fake.callsOf('scripting.executeScript').length, 0);
});

test('a handed tab is detached and read in its main frame only', async () => {
  const fake = await startWorker();
  await fake.op('attach', { tabId: 5 });
  assert.deepEqual(await fake.op('detach', { tabId: 5, handed: true }, 1), { id: 1, result: {} });
  assert.deepEqual(fake.callsOf('debugger.detach'), [[{ tabId: 5 }]]);
  fake.state.executeResults = [{ frameId: 0, result: LOOK }];
  assert.deepEqual(await fake.op('lookQuiet', { tabId: 5 }, 2), { id: 2, result: LOOK });
  const [injection] = fake.callsOf('scripting.executeScript').at(-1);
  // SR-68: never allFrames, so no script reaches a challenge frame.
  assert.deepEqual(injection.target, { tabId: 5 });
  assert.equal(injection.world, undefined, 'the isolated world, the default');
});

test('a handed tab attached again, or closed, is no longer read that way', async () => {
  const fake = await startWorker();
  await fake.op('detach', { tabId: 5, handed: true });
  await fake.op('attach', { tabId: 5 });
  assert.match((await fake.op('lookQuiet', { tabId: 5 })).error, /not handed/);
  await fake.op('detach', { tabId: 6, handed: true });
  fake.chrome.tabs.onRemoved.fire(6, { windowId: 1, isWindowClosing: false });
  assert.match((await fake.op('lookQuiet', { tabId: 6 })).error, /not handed/);
});

// The service's tests run look-quiet.js's text as it is (crates/phantab/tests/common/cdp_extension.rs):
// it must stay plain JavaScript, and the function must close over nothing but the page's globals.
test('look-quiet.js is plain JavaScript whose function needs only the page', () => {
  const source = readFileSync(new URL('../src/look-quiet.js', import.meta.url), 'utf8');
  assert.equal((source.match(/^export /gm) || []).length, 1);
  assert.doesNotMatch(source, /^import /m);
  class HTMLElement {}
  class HTMLIFrameElement extends HTMLElement {}
  class HTMLFrameElement extends HTMLElement {}
  const document = { title: 'Just a moment...', querySelectorAll: () => [] };
  const context = vm.createContext({ document, HTMLElement, HTMLIFrameElement, HTMLFrameElement, chrome: { dom: { openOrClosedShadowRoot: () => null } } });
  const look = vm.runInContext(`(() => { ${source.replace(/^export /m, '')}; return lookQuiet(); })()`, context);
  assert.deepEqual(JSON.parse(JSON.stringify(look)), { wallTitle: true, looseTitle: false, captchaMark: false, typing: false, fields: { total: 0, empty: 0 }, usable: 0, frames: [], humanCheck: null });
});
