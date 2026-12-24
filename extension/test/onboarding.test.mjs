import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { render } from '../../onboarding/build.mjs';
import { storeManifest, verifyIdentity } from '../../onboarding/store.mjs';

const read = file => readFileSync(new URL(file, import.meta.url), 'utf8');
const template = read('../../onboarding/index.html');
const asset = name => ({ name, digest: 'sha256:' + 'b'.repeat(64), size: 42 });
const release = { tag_name: 'v1.2.3', assets: [asset('phantab-windows-x64-bundle.zip'), asset('phantab-macos-arm64-bundle.zip')] };

test('use the exact published release and switch to Setup only when present', () => {
  const page = render(template, release);
  assert.match(page, /download\/v1\.2\.3\/phantab-windows-x64-bundle.zip/);
  assert.match(page, /download\/v1\.2\.3\/phantab-macos-arm64-bundle.zip/);
  assert.doesNotMatch(page, /Phantab-Setup.exe|\{\{/);
  const next = render(template, { ...release, assets: [...release.assets, asset('Phantab-Setup.exe')] });
  assert.match(next, /download\/v1\.2\.3\/Phantab-Setup.exe/);
  assert.doesNotMatch(next, /install.ps1|windows-x64-bundle/);
  const mac = render(template, { ...release, assets: [...release.assets, asset('Phantab-Setup-macos-arm64.zip')] });
  assert.match(mac, /download\/v1\.2\.3\/Phantab-Setup-macos-arm64.zip/);
  assert.doesNotMatch(mac, /bash install.sh/);
  assert.match(mac, /windows-x64-bundle/);
  for (const bad of [{ draft: true }, { prerelease: true }, { tag_name: 'latest' }, { assets: [] },
    { assets: [...release.assets, { ...asset('Phantab-Setup.exe'), digest: null }] }])
    assert.throws(() => render(template, { ...release, ...bad }));
});

test('local download verification distinguishes matching bytes, wrong content and wrong size', async () => {
  const output = {};
  const input = { parentElement: { nextElementSibling: output },
    dataset: { hash: createHash('sha256').update('good').digest('hex'), bytes: '4' } };
  runInNewContext(read('../../onboarding/verify.js'), { crypto: webcrypto, document: { querySelectorAll: () => [input] } });
  for (const [value, expected] of [['good', /Matches/], ['oops', /does not match/], ['short', /Wrong file size/]]) {
    input.files = [new Blob([value])];
    await input.onchange();
    assert.match(output.textContent, expected);
  }
});

test('store identity must match both the dashboard key and the host', () => {
  const { key } = JSON.parse(read('../manifest.json'));
  const pem = '-----BEGIN PUBLIC KEY-----\n' + key + '\n-----END PUBLIC KEY-----';
  const id = read('../extension-id.txt').trim();
  const other = 'a'.repeat(32);
  assert.equal(verifyIdentity(id, pem, id), id);
  assert.throws(() => verifyIdentity(other, pem, other), /assigned/);
  assert.throws(() => verifyIdentity(id, pem, other), /native host/);
  assert.throws(() => verifyIdentity(id, pem.replaceAll('PUBLIC', 'PRIVATE'), id), /public PEM/);
});

test('the published identity is separate from the unpacked identity', () => {
  const store = read('../store-id.txt').trim();
  assert.notEqual(store, read('../extension-id.txt').trim());
  assert.equal(verifyIdentity(store, read('../../onboarding/store-public.txt'), store), store);
});

test('the store draft omits the development key without changing permissions or the release manifest', () => {
  const manifest = JSON.parse(read('../dist/manifest.json'));
  const draft = storeManifest(manifest);
  assert.ok(manifest.key);
  assert.ok(!('key' in draft));
  assert.deepEqual(draft.permissions, manifest.permissions);
  assert.deepEqual(draft.host_permissions, manifest.host_permissions);
  assert.equal(draft.options_page, 'guide.html');
  for (const file of ['guide.html', 'guide.js', 'guide.css'])
    assert.equal(read('../dist/' + file), read('../' + file));
});

test('the guide switches tasks and copies the selected request without a browser connection', async () => {
  const buttons = [0, 1, 2].map(() => ({ click() { this.onclick(); }, setAttribute() {} }));
  const elements = { '#copy': {}, '#request': {}, '#hint': {} };
  let copied;
  runInNewContext(read('../dist/guide.js'), {
    document: { querySelector: id => elements[id], querySelectorAll: () => buttons },
    navigator: { clipboard: { writeText: value => { copied = value; } } },
    location: { protocol: 'file:' },
  });
  assert.match(elements['#request'].value, /example.com/);
  buttons[1].click();
  assert.match(elements['#request'].value, /article URL/);
  buttons[2].click();
  await elements['#copy'].onclick();
  assert.match(copied, /product URL 2/);
});
