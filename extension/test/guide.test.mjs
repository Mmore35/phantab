import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startWorker, settle } from './fake-chrome.mjs';

test('only the built-in guide receives a boolean about the current welcome', async () => {
  const fake = await startWorker();
  const runtime = fake.chrome.runtime;
  const ask = (url, id = runtime.id) => {
    let result;
    runtime.onMessage.fire('bridge-status', { id, url }, value => { result = value; });
    return result;
  };
  const guide = runtime.getURL('guide.html');
  assert.equal(ask(guide), false);
  fake.port.receive({ welcome: true });
  await settle();
  assert.equal(ask(guide), true);
  assert.equal(ask(guide, 'other'), undefined);
  assert.equal(ask(runtime.getURL('reload.html')), undefined);
  fake.port.disconnect();
  assert.equal(ask(guide), false);
});
