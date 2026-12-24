// The Store compatibility checks of onboarding/README.md on a throwaway machine: a real installation from the
// Chrome Web Store, by its own buttons, then doctor, a task at example.com, a second profile's refusal, the
// toolbar stop, a restart, and the way back to the unpacked bridge. It drives the current user's own Chrome
// profile and phantab install, so it refuses to run outside a GitHub-hosted runner.
//   node scripts/store-test/run.mjs <unzipped release bundle> <screenshot folder> [--rehearse]
// --rehearse leaves the Store out: the same checks on the unpacked bridge, to try this script itself.
import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted')
  throw new Error('Only for a GitHub-hosted runner: this changes the Chrome profile and phantab install it finds.');
const win = process.platform === 'win32';
const [bundle, shots] = process.argv.slice(2, 4).map((p) => resolve(p));
const rehearse = process.argv.includes('--rehearse');
const here = import.meta.dirname;
const id = readFileSync(join(here, '../../extension/store-id.txt'), 'utf8').trim();
const chrome = win
  ? join(process.env.ProgramFiles, 'Google/Chrome/Application/chrome.exe')
  : '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const support = join(homedir(), 'Library/Application Support');
const userData = win ? join(process.env.LOCALAPPDATA, 'Google/Chrome/User Data') : join(support, 'Google/Chrome');
const runtime = win ? join(process.env.LOCALAPPDATA, 'phantab') : join(support, 'phantab');
const installed = join(runtime, 'bin', win ? 'phantab.exe' : 'phantab');
const claude = join(homedir(), '.claude.json');
mkdirSync(shots, { recursive: true });

const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));
function run(cmd, args, ok = true) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout: 180_000 });
  const out = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim();
  console.log(`$ ${cmd} ${args.join(' ')}\n${out}`);
  if (ok && r.status !== 0) throw new Error(`exit ${r.status ?? r.error}: ${cmd} ${args.join(' ')}`);
  return { out, code: r.status };
}
const results = [];
async function step(name, body) {
  console.log(`::group::${name}`);
  try {
    await body();
    results.push([name, 'PASS']);
  } catch (e) {
    results.push([name, `FAIL: ${e.message}`]);
    ui('list', '.', 15, false);
    throw e;
  } finally {
    shot(name);
    console.log('::endgroup::');
    console.log(results.at(-1).join(': '));
  }
}
let shotNumber = 0;
function shot(name) {
  const file = join(shots, `${String(++shotNumber).padStart(2, '0')}-${name.replace(/\W+/g, '-')}.png`);
  if (win) spawnSync('pwsh', ['-NoProfile', '-File', join(here, 'uia.ps1'), '-Mode', 'shot', '-Name', file]);
  else spawnSync('screencapture', ['-x', file]);
}
function chromePid() {
  return spawnSync('pgrep', ['-xo', 'Google Chrome'], { encoding: 'utf8' }).stdout.trim();
}
function ui(mode, name, seconds = 30, ok = true) {
  return win
    ? run('pwsh', ['-NoProfile', '-File', join(here, 'uia.ps1'), '-Mode', mode, '-Name', name, '-Seconds', `${seconds}`], ok)
    : run(join(here, 'ax'), [chromePid(), mode, name, `${seconds}`], ok);
}
function open(url, profile = 'Default') {
  const flags = [`--profile-directory=${profile}`, '--no-first-run', '--no-default-browser-check', '--force-renderer-accessibility', '--new-window', url];
  spawn(chrome, flags, { detached: true, stdio: 'ignore' }).unref();
}
const chromeRuns = () =>
  win ? run('tasklist', ['/FI', 'IMAGENAME eq chrome.exe'], false).out.includes('chrome.exe') : chromePid() !== '';
async function quitChrome() {
  if (win) spawnSync('taskkill', ['/IM', 'chrome.exe']);
  else run('osascript', ['-e', 'tell application "Google Chrome" to quit'], false);
  await sleep(5);
  if (win) spawnSync('taskkill', ['/F', '/IM', 'chrome.exe']);
  else run('pkill', ['-x', 'Google Chrome'], false);
  await sleep(2);
  need(!chromeRuns(), 'Chrome did not quit');
}
async function stopService() {
  if (win) run('taskkill', ['/F', '/IM', 'phantab.exe'], false);
  else run('pkill', ['-f', installed], false);
  await sleep(2);
}

/** One MCP client of the installed phantab. */
function client() {
  const p = spawn(installed, ['mcp'], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  let next = 1;
  createInterface({ input: p.stdout }).on('line', (line) => {
    const m = JSON.parse(line);
    waiting.get(m.id)?.(m);
    waiting.delete(m.id);
  });
  const send = (method, params) =>
    new Promise((done, fail) => {
      const n = next++;
      const timer = setTimeout(() => fail(new Error(`${method} did not answer`)), 90_000);
      waiting.set(n, (m) => (clearTimeout(timer), done(m)));
      p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: n, method, params })}\n`);
    });
  return {
    async start() {
      await send('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'store-test', version: '1' } });
      p.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
      return this;
    },
    async call(name, args = {}) {
      const { result, error } = await send('tools/call', { name, arguments: args });
      const text = result?.content?.map((c) => c.text).join('\n') ?? JSON.stringify(error);
      console.log(`> ${name} ${JSON.stringify(args)}\n${text.slice(0, 1500)}`);
      return { text, failed: Boolean(result?.isError || error) };
    },
    end: () => p.stdin.end(),
  };
}
function need(condition, what) {
  if (!condition) throw new Error(what);
}
async function until(what, seconds, check) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    if (await check()) return;
    if (Date.now() > end) throw new Error(`not within ${seconds} s: ${what}`);
    await sleep(2);
  }
}
const statusOf = async (c) => JSON.parse((await c.call('browser_status')).text);
/** doctor prints what drifted beside the service's answer, and exits 0 all the same. */
function doctor() {
  const { out } = run(installed, ['doctor']);
  need(!/^Drift: |^Could not check the install|"staleBridge"/m.test(out), 'doctor reports a problem');
}
const registration = () => JSON.stringify(JSON.parse(readFileSync(claude, 'utf8')).mcpServers?.phantab);
async function connected(c, unpacked = rehearse) {
  const status = () => statusOf(c);
  await until('the bridge connects', 90, async () => (await status()).connected);
  // Status alone re-checks only a Store bridge; the first task re-checks an unpacked one.
  if (unpacked) await exampleTask(c);
  await until('its profile is verified', 60, async () => {
    const s = await status();
    return s.profileVerified && s.profile === 'Default';
  });
}
async function exampleTask(c) {
  const opened = await c.call('browser_open', { url: 'https://example.com/', snapshot: true });
  need(!opened.failed && opened.text.includes('Example Domain'), 'example.com was not read');
  const closed = await c.call('browser_close', { pageId: JSON.parse(opened.text.split('\n')[0]).pageId });
  need(!closed.failed, 'the page did not close');
}
/** What Chrome recorded about the extensions in the Default profile, by ID. */
function recorded() {
  const all = {};
  for (const file of ['Preferences', 'Secure Preferences']) {
    const path = join(userData, 'Default', file);
    if (existsSync(path)) Object.assign(all, JSON.parse(readFileSync(path, 'utf8')).extensions?.settings);
  }
  return all;
}
const bundled = join(bundle, win ? 'phantab.exe' : 'phantab');
// The zip keeps no executable bit; the bundle's install.sh sets it too.
if (!win) chmodSync(bundled, 0o755);
// With no source, the installer picks for itself: a first install has to end up on the Store bridge.
const install = (source) =>
  run(bundled, ['install', '--claude-config', claude, '--profile', 'Default', '--user-data-dir', userData, '--chrome', chrome, ...(source ? ['--bridge-source', source] : [])]);

async function typeKeys(...lines) {
  for (const line of lines) {
    run('osascript', ['-e', `tell application "System Events" to ${line}`]);
    await sleep(2);
  }
}
/** chrome://extensions, typed: Chrome opens no such page named on its command line. */
async function extensionsPage(query = '') {
  const address = `chrome://extensions/${query}`;
  open('about:blank');
  await sleep(6);
  if (win) ui('address', address);
  else await typeKeys('keystroke "l" using {command down}', `keystroke ${JSON.stringify(address)}`, 'key code 36');
  await sleep(4);
}
async function loadUnpacked() {
  await extensionsPage();
  if (ui('find', '^Load unpacked$', 5, false).code !== 0) ui('press', '^Developer mode$', 20);
  ui('press', '^Load unpacked$', 20);
  const folder = join(runtime, 'extension');
  if (win) ui('folder', folder);
  else {
    await sleep(3);
    await typeKeys('keystroke "g" using {command down, shift down}', `keystroke ${JSON.stringify(folder)}`, 'key code 36', 'key code 36');
  }
  // 4: Chrome's own mark for an unpacked extension.
  await until('Chrome loads the unpacked bridge', 40, () => Object.values(recorded()).some((e) => e.location === 4));
}

let c;
try {
  await step('two profiles and phantab install', async () => {
    open('about:blank');
    await sleep(8);
    open('about:blank', 'Profile 1');
    await sleep(8);
    await quitChrome();
    need(existsSync(join(userData, 'Profile 1')), 'no second profile to refuse');
    if (!existsSync(claude)) writeFileSync(claude, '{}\n');
    install(rehearse ? 'unpacked' : undefined);
  });
  if (rehearse) await step('load the unpacked bridge', loadUnpacked);
  else await step('install from the Chrome Web Store', async () => {
    open(`https://chromewebstore.google.com/detail/${id}`);
    await sleep(8);
    ui('press', '^Add to Chrome$', 60);
    ui('press', '^Add extension$', 60);
    const folder = join(userData, 'Default', 'Extensions', id);
    await until('Chrome unpacks the extension', 60, () => existsSync(folder) && readdirSync(folder).length > 0);
    // Chrome writes its record some seconds after installing.
    await until('Chrome records it', 60, () => recorded()[id]);
    const { location, from_webstore, path } = recorded()[id];
    console.log({ location, from_webstore, path });
    need(location === 1 && from_webstore === true, 'not an ordinary Store installation');
  });
  await step('doctor and profile', async () => {
    c = await client().start();
    await connected(c);
    doctor();
  });
  await step('first task at example.com', () => exampleTask(c));
  if (!rehearse) await step('second profile refused', async () => {
    const r = await c.call('browser_open', { url: 'https://example.com/', profile: 'Profile 1' });
    need(r.failed && r.text.includes('works in one profile only'), 'the second profile was not refused for the Store bridge');
  });
  await step('toolbar stop', async () => {
    const r = await c.call('browser_open', { url: 'https://example.com/', mode: 'visible' });
    need(!r.failed, 'no page to stop');
    const { pageId } = JSON.parse(r.text.split('\n')[0]);
    need((await c.call('browser_pages')).text.includes(pageId), 'the page is not listed');
    ui('click', '^phantab: agents working', 30);
    await until('the stop ends the page', 20, async () => {
      const pages = await c.call('browser_pages');
      return !pages.failed && !pages.text.includes(pageId);
    });
    need(/^The owner canceled debugging/.test((await statusOf(c)).lastDisconnect?.reason), 'the stop is not recorded as the owner’s');
  });
  await step('restart', async () => {
    const { pid } = await statusOf(c);
    c.end();
    await quitChrome();
    await stopService();
    open('about:blank');
    c = await client().start();
    await connected(c);
    need((await statusOf(c)).pid !== pid, 'the service did not restart');
    await exampleTask(c);
  });
  await step('back to the unpacked bridge', async () => {
    const { pid } = await statusOf(c);
    c.end();
    const bridge = rehearse ? Object.entries(recorded()).find(([, e]) => e.location === 4)[0] : id;
    // By ID: Chrome's list may start with an extension of its own, such as Google Docs Offline.
    await extensionsPage(`?id=${bridge}`);
    ui('press', '^Remove extension$', 20);
    ui('press', '^Remove$', 20);
    await until('Chrome removes the extension', 40, () => !recorded()[bridge]?.path);
    const registered = registration();
    need(registered, 'the agent registration is gone before the way back');
    install('unpacked');
    // The switch itself stops the service, which would refuse the other bridge. A rehearsal switches nothing.
    if (rehearse) await stopService();
    await loadUnpacked();
    c = await client().start();
    await connected(c, true);
    need((await statusOf(c)).pid !== pid, 'the service did not restart for the other bridge');
    doctor();
    await exampleTask(c);
    need(registration() === registered, 'the agent registration changed');
  });
} catch (e) {
  console.error(e);
  results.push(['every later check', 'NOT RUN']);
  process.exitCode = 1;
} finally {
  c?.end();
  const table = results.map(([name, result]) => `| ${name} | ${result} |`).join('\n');
  const what = rehearse ? 'Rehearsal with the unpacked bridge, no Store installation,' : 'Store installation';
  const summary = `### ${what} on ${process.platform} ${process.arch}\n\n| Check | Result |\n|---|---|\n${table}\n`;
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) writeFileSync(process.env.GITHUB_STEP_SUMMARY, summary, { flag: 'a' });
}
process.exit();
