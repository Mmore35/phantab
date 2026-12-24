import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const manifest = JSON.parse(read('../manifest.json'));

// What a generic build never holds: a folder on the machine that built it (a drive path, a user's home
// in any of its generic forms) or an email address. A shipped file names no person and no machine.
const local = /(?<![\w-])[A-Za-z]:[\\/]|\\Users\\|\/Users\/|\/home\/|[\w.+-]+@[\w-]+\.[a-z]{2,}/i;

// Chrome's ID for an unpacked extension with a key: sha256 of the key's DER, first 32 hex digits mapped 0-f to a-p.
const idOf = key => [...createHash('sha256').update(Buffer.from(key, 'base64')).digest('hex').slice(0, 32)]
  .map(h => String.fromCharCode(97 + parseInt(h, 16))).join('');

test('extension-id.txt is the ID of the manifest key, on one line with nothing around it', () => {
  const id = read('../extension-id.txt');
  assert.match(id, /^[a-p]{32}$/);
  assert.equal(id, idOf(manifest.key));
});

test('the key is a public RSA-2048 SPKI key', () => {
  const key = createPublicKey({ key: Buffer.from(manifest.key, 'base64'), format: 'der', type: 'spki' });
  assert.equal(key.asymmetricKeyType, 'rsa');
  assert.equal(key.asymmetricKeyDetails.modulusLength, 2048);
});

test('the README states the same ID', () => {
  assert.ok(read('../README.md').includes(read('../extension-id.txt')));
});

test('the manifest keeps the bridge permissions and is generic', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.name, 'phantab bridge');
  assert.equal(manifest.minimum_chrome_version, '125');
  assert.deepEqual(manifest.permissions, ['debugger', 'tabs', 'nativeMessaging', 'alarms', 'storage', 'scripting']);
  assert.deepEqual(manifest.host_permissions, ['<all_urls>']);
  assert.deepEqual(manifest.background, { service_worker: 'background.js', type: 'module' });
  assert.equal(manifest.action.default_title, 'phantab bridge: no agent working');
  // Generic: every text Chrome shows speaks of phantab, and nothing in the manifest names a person or a
  // machine's folder. The one web address is the project's page.
  for (const text of [manifest.name, manifest.description, manifest.action.default_title]) {
    assert.match(text, /\bphantab\b/, text);
  }
  assert.doesNotMatch(JSON.stringify(manifest), local);
  assert.match(manifest.homepage_url, /^https:\/\/github\.com\/[\w.-]+\/phantab$/);
  const { homepage_url: _homepage, ...rest } = manifest;
  assert.doesNotMatch(JSON.stringify(rest), /\bhttps?:\/\//i);
});

// A reload compares this, and the hello names it: a wrong one reloads every worker once, or hides old code.
test('the worker\'s CODE_VERSION is the manifest\'s version', () => {
  const found = read('../src/background.ts').match(/^const CODE_VERSION = '([^']+)';$/m);
  assert.ok(found, 'src/background.ts declares CODE_VERSION on one line');
  assert.equal(found[1], manifest.version);
});

test('the built folder is loadable: the worker and the manifest sit side by side', () => {
  assert.deepEqual(JSON.parse(read('../dist/manifest.json')), manifest);
  assert.match(read('../dist/background.js'), /'dev\.phantab\.bridge'/);
  assert.doesNotMatch(read('../dist/background.js'), local);
});

// THREAT-MODEL SR-18: no web page or other extension can reach the bridge. Pages get no content script
// or exposed resource, and nothing listens for external messages.
test('nothing outside the extension can message it', () => {
  for (const key of ['content_scripts', 'externally_connectable', 'web_accessible_resources']) {
    assert.equal(key in manifest, false, key);
  }
  const sources = ['background.ts', 'cdp-methods.ts', 'look-for.js', 'look-quiet.js', 'reload.js']
    .map(f => read(`../src/${f}`))
    .join('\n');
  assert.doesNotMatch(sources, /onMessageExternal|onConnectExternal/);
});

test('Chrome gets the ghost at each declared size and the build ships only those PNGs', () => {
  const icons = sizes => Object.fromEntries(sizes.map(size => [size, `icons/icon-${size}.png`]));
  assert.deepEqual(manifest.icons, icons([16, 32, 48, 128]));
  assert.deepEqual(manifest.action.default_icon, icons([16, 20, 24, 32, 40, 48]));
  const expected = { ...manifest.icons, ...manifest.action.default_icon };
  const files = readdirSync(new URL('../dist/icons/', import.meta.url)).sort();
  assert.deepEqual(files.map(name => `icons/${name}`), Object.values(expected).sort());
  for (const [size, file] of Object.entries(expected)) {
    const png = readFileSync(new URL(`../dist/${file}`, import.meta.url));
    assert.equal(png.toString('hex', 0, 8), '89504e470d0a1a0a', file);
    assert.equal(png.readUInt32BE(16), Number(size), file);
    assert.equal(png.readUInt32BE(20), Number(size), file);
  }
});

// THREAT-MODEL SR-57: the shipped folder is first-party compiled code, the icons, the manifest and the
// reload and first-task pages, nothing else.
test('the built scripts import only each other', () => {
  const files = readdirSync(new URL('../dist/', import.meta.url)).sort();
  assert.deepEqual(files, [
    'background.js',
    'cdp-methods.js',
    'guide.css',
    'guide.html',
    'guide.js',
    'icons',
    'look-for.js',
    'look-quiet.js',
    'manifest.json',
    'reload.html',
    'reload.js',
  ]);
  for (const js of files.filter(f => f.endsWith('.js'))) {
    const specifiers = [...read(`../dist/${js}`).matchAll(/\bimport\b[^'"]*['"]([^'"]+)['"]/g)].map(m => m[1]);
    for (const s of specifiers) assert.match(s, /^\.\/[a-z-]+\.js$/, `${js} imports ${s}`);
  }
  assert.equal(JSON.parse(read('../package.json')).dependencies, undefined, 'no runtime packages');
});

// THREAT-MODEL SR-20, L1: the relayed CDP methods are exact names, none of them banned. The service reads
// the same file (crates/phantab/src/cdp_methods.rs), one quoted name per line.
/** The quoted names of one `export const` part of cdp-methods.ts. */
function part(source, name) {
  const at = source.indexOf(`export const ${name}:`);
  assert.ok(at >= 0, name);
  const end = source.indexOf('export const', at + 1);
  return [...source.slice(at, end < 0 ? undefined : end).matchAll(/'([^']*)'/g)].map(m => m[1]);
}

test('the CDP allow-list is exact names and bans the dangerous domains', () => {
  const source = read('../src/cdp-methods.ts');
  const quoted = [...source.matchAll(/'([^']*)'/g)].map(m => m[1]);
  const lines = source.split('\n').filter(l => l.includes("'"));
  assert.deepEqual(lines, quoted.map(m => `  '${m}',`), 'one quoted name per line, nothing else quoted');
  const [methods, devtools, events] = ['CDP_METHODS', 'DEVTOOLS_METHODS', 'DEVTOOLS_EVENTS'].map(n => part(source, n));
  assert.equal(methods.length + devtools.length + events.length, quoted.length, 'a name outside the three parts');
  assert.ok(methods.length > 0);
  for (const m of methods) {
    assert.match(m, /^(DOM|Emulation|Input|Page|Runtime|Target|WebAuthn)\.[a-z][A-Za-z]+$/, m);
    assert.ok(!['Target.createBrowserContext', 'Page.setDownloadBehavior', 'Target.createTarget', 'Target.closeTarget'].includes(m), m);
  }
  // SR-90 and SR-91: the developer-tools part is exactly these, and its events never an ExtraInfo or cookie one.
  assert.deepEqual(devtools, ['Emulation.clearGeolocationOverride', 'Emulation.setCPUThrottlingRate', 'Emulation.setEmulatedMedia',
    'Emulation.setGeolocationOverride', 'Emulation.setUserAgentOverride', 'IO.close', 'IO.read', 'Log.enable',
    'Network.emulateNetworkConditions', 'Network.enable', 'Network.getResponseBody',
    'Runtime.terminateExecution', 'Tracing.end', 'Tracing.start']);
  for (const m of [...methods, ...devtools, ...events]) {
    assert.doesNotMatch(m, /^(Storage|Fetch|Browser|Security)\./, m);
    assert.doesNotMatch(m, /Cookie|ExtraInfo$/, m);
    if (m.startsWith('Network.')) assert.ok(devtools.includes(m) || events.includes(m), m);
  }
  for (const m of events) assert.match(m, /^(Log|Network|Runtime|Tracing)\.[a-z][A-Za-z]+$/, m);
  for (const list of [methods, devtools, events]) assert.deepEqual([...new Set(list)].sort(), list, 'sorted, no duplicates');
  assert.equal(new Set([...methods, ...devtools, ...events]).size, quoted.length, 'a name in two parts');
});

// The page the service opens to reload the bridge (crates/phantab/src/engine/reload.rs): the same page in
// the build, loading only our reload.js, which reloads the extension, closes its own window and does
// nothing else.
test('reload.html loads only reload.js, which reloads the extension and closes its window', () => {
  const page = read('../dist/reload.html');
  assert.equal(page, read('../reload.html'));
  assert.deepEqual([...page.matchAll(/<script\b[^>]*>/g)].map(m => m[0]), ['<script type="module" src="reload.js">']);
  assert.doesNotMatch(page, /https?:|<(link|img|iframe|style)\b/i);
  const js = read('../dist/reload.js');
  assert.match(js, /chrome\.runtime\.reload\(\)/);
  assert.deepEqual([...js.matchAll(/\bchrome\.[\w.]+/g)].map(m => m[0]), ['chrome.windows.getCurrent', 'chrome.runtime.reload', 'chrome.windows.remove']);
  assert.doesNotMatch(js, /\bimport\b|fetch\(|postMessage|connectNative/);
});
