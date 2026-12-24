import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { check, hold, newer, send } from './store-upload.mjs';
import { classify } from './release-policy.mjs';

const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const pinned = JSON.parse(read('onboarding/store-package.json')).manifest;
const source = JSON.parse(read('extension/manifest.json'));
const background = read('extension/src/background.ts');
const tag = 'v' + source.version;
const revision = (state, crxVersion) => ({ state, distributionChannels: [{ deployPercentage: 100, crxVersion }] });
const live = revision('PUBLISHED', '0.6.11');

test('the extension in this tree may go to the Store', () => {
  const manifest = check(source, background, tag, pinned);
  assert.equal(manifest.version, source.version);
  assert(!('key' in manifest));
});

test('anything the owner must decide stops the upload', () => {
  const more = { ...source, permissions: [...source.permissions, 'cookies'] };
  assert.throws(() => check(more, background, tag, pinned), /Owner decision needed: the extension changes permissions/);
  // Also when the same change updated the pinned manifest.
  assert.throws(() => check(more, background, tag, { ...pinned, permissions: more.permissions }), /changes permissions/);
  assert.throws(() => check({ ...source, optional_permissions: ['cookies'] }, background, tag, pinned), /manifest differs/);
  assert.throws(() => check({ ...source, minimum_chrome_version: '140' }, background, tag, pinned), /manifest differs/);
  const next = background.replace('const PROTOCOL = 1;', 'const PROTOCOL = 2;');
  assert.notEqual(next, background);
  assert.throws(() => check(source, next, tag, pinned), /bridge protocol changed/);
  assert.throws(() => check(source, '', tag, pinned), /bridge protocol changed/);
  assert.throws(() => check(source, background, 'v99.0.0', pinned), /not the version of its release/);
});

test('versions compare as numbers', () => {
  assert(newer('0.6.23', '0.6.9') && newer('1.0.0', '0.99.99'));
  assert(!newer('0.6.9', '0.6.23') && !newer('0.6.9', '0.6.9'));
  assert.throws(() => newer('0.6.9.1', '0.6.9'));
});

test('one review at a time, and a person settles anything unusual', () => {
  assert.equal(hold({ publishedItemRevisionStatus: live }, '0.6.23'), undefined);
  assert.match(hold({ publishedItemRevisionStatus: live }, '0.6.11'), /already has 0.6.11/);
  const sent = state => ({ publishedItemRevisionStatus: live, submittedItemRevisionStatus: revision(state, '0.6.23') });
  assert.match(hold(sent('PENDING_REVIEW'), '0.6.24'), /reviewing 0.6.23/);
  for (const state of ['REJECTED', 'CANCELLED', 'STAGED', undefined]) assert.throws(() => hold(sent(state), '0.6.24'), /Settle it/);
  assert.throws(() => hold({ publishedItemRevisionStatus: live, warned: true }, '0.6.24'), /warned/);
  assert.throws(() => hold({ publishedItemRevisionStatus: live, takenDown: true }, '0.6.24'), /warned/);
  assert.throws(() => hold({}, '0.6.24'), /not published/);
});

function store(answers) {
  const calls = [];
  const fetch = async (url, { method, body, headers }) => {
    const action = url.slice(url.lastIndexOf(':') + 1);
    calls.push([method, action, body, url]);
    assert.equal(headers.authorization, 'Bearer t');
    const answer = answers[action].shift();
    return { ok: !answer.error, status: answer.error ? 400 : 200, json: async () => answer };
  };
  const options = { publisher: '0'.repeat(8) + '-0000-0000-0000-' + '0'.repeat(12), item: 'item', token: 't', fetch, wait: async () => {} };
  return { calls, go: () => send('zip', '0.6.23', options), names: () => calls.map(c => c[1]) };
}
const ready = { publishedItemRevisionStatus: live };

test('a new release is uploaded, then submitted to go live on approval', async () => {
  const s = store({ fetchStatus: [ready], upload: [{ uploadState: 'SUCCEEDED', crxVersion: '0.6.23' }],
    publish: [{ state: 'PENDING_REVIEW', warningInfo: { warnings: [{ reason: 'R', description: 'D' }] } }] });
  assert.match(await s.go(), /Sent 0.6.23 .*PENDING_REVIEW\nWarning: R: D/);
  assert.deepEqual(s.names(), ['fetchStatus', 'upload', 'publish']);
  assert.match(s.calls[1][3], /^https:\/\/chromewebstore\.googleapis\.com\/upload\/v2\/publishers\/[0-9-]+\/items\/item:upload$/);
  assert.equal(s.calls[1][2], 'zip');
  assert.deepEqual(JSON.parse(s.calls[2][2]), { publishType: 'DEFAULT_PUBLISH' });
});

test('a slow upload is waited for before it is submitted', async () => {
  const s = store({ fetchStatus: [ready, { lastAsyncUploadState: 'IN_PROGRESS' }, { lastAsyncUploadState: 'SUCCEEDED' }],
    upload: [{ uploadState: 'IN_PROGRESS' }], publish: [{ state: 'PENDING_REVIEW' }] });
  await s.go();
  assert.deepEqual(s.names(), ['fetchStatus', 'upload', 'fetchStatus', 'fetchStatus', 'publish']);
});

test('nothing is submitted when nothing is due or the upload failed', async () => {
  const waiting = store({ fetchStatus: [{ ...ready, submittedItemRevisionStatus: revision('PENDING_REVIEW', '0.6.22') }] });
  assert.match(await waiting.go(), /Nothing to send/);
  assert.deepEqual(waiting.names(), ['fetchStatus']);
  for (const answer of [{ uploadState: 'FAILED' }, { error: { message: 'no' } }, { uploadState: 'SUCCEEDED', crxVersion: '0.6.22' }]) {
    const failed = store({ fetchStatus: [ready], upload: [answer] });
    await assert.rejects(failed.go());
    assert.deepEqual(failed.names(), ['fetchStatus', 'upload']);
  }
  const refused = store({ fetchStatus: [ready], upload: [{ uploadState: 'SUCCEEDED' }], publish: [{ state: 'REJECTED' }] });
  await assert.rejects(refused.go(), /Unexpected state/);
});

test('only main reaches the Store, and never with code from a pull request or npm', () => {
  const workflow = read('.github/workflows/store-upload.yml');
  assert.doesNotMatch(workflow, /pull_request|workflow_run|secrets\.|credentials_json|\bnpm (?:ci|install)/);
  const [before, job] = workflow.split('\n  send:');
  assert.doesNotMatch(before, /id-token: write|environment:/);
  assert.match(job, /github\.ref == 'refs\/heads\/main'/);
  assert.match(job, /environment: chrome-web-store/);
  assert.match(job, /gh attestation verify extension\.zip/);
  assert.equal(job.match(/if: vars\.STORE_UPLOAD_ENABLED == 'true'/g).length, 2);
});

test('a change to the upload needs an owner decision but starts no release', () => {
  for (const path of ['scripts/store-upload.mjs', 'scripts/store-upload.test.mjs', '.github/workflows/store-upload.yml']) {
    assert.equal(classify([path]), 'control');
  }
  assert.equal(classify(['onboarding/store-package.json']), 'owner');
  assert.equal(classify(['onboarding/store.mjs']), 'owner');
});
