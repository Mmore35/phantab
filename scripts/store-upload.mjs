// Sends the latest release's extension to the Chrome Web Store (docs/AUTOMATIC-RELEASES.md § Chrome Web Store).
//   pack <released extension folder> <tag> <out.zip>   check it and write the Store package
//   send <package.zip> <tag>                           upload it and submit it for review, if the Store is ready
// It keeps no state: each run reads the Store and does the one thing that is due. `send` needs STORE_TOKEN,
// a short-lived Google access token, and STORE_PUBLISHER.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { storeManifest } from '../onboarding/store.mjs';

const file = path => fileURLToPath(new URL('../' + path, import.meta.url));

// What the owner has allowed the Store extension to do. Only the owner's own decision changes these lines:
// updating store-package.json alone must not be enough to ask everyone's Chrome for more.
const allowed = {
  permissions: ['debugger', 'tabs', 'nativeMessaging', 'alarms', 'storage', 'scripting'],
  host_permissions: ['<all_urls>'],
};
// Chrome updates the extension before people update phantab, so a new bridge protocol cannot go out this way.
const protocol = '1';

const parts = version => {
  assert.match(version, /^(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}$/, 'Not a three-number version');
  return version.split('.').map(Number);
};
export function newer(a, b) {
  const [x, y] = [parts(a), parts(b)];
  const i = x.findIndex((n, at) => n !== y[at]);
  return i >= 0 && x[i] > y[i];
}

// The Store manifest for a released extension, or a refusal that says what the owner has to decide.
export function check(released, background, tag, pinned) {
  const manifest = storeManifest(released);
  assert.equal('v' + manifest.version, tag, 'The extension is not the version of its release');
  parts(manifest.version);
  for (const [name, list] of Object.entries(allowed)) {
    assert.deepEqual(manifest[name], list, `Owner decision needed: the extension changes ${name}`);
  }
  assert.deepEqual({ ...manifest, version: '' }, { ...pinned, version: '' },
    'Owner decision needed: the manifest differs from onboarding/store-package.json, so installed phantabs would refuse it');
  assert.equal(background.match(/^const PROTOCOL = (\d+);/m)?.[1], protocol,
    'Owner decision needed: the bridge protocol changed, so installed phantabs could not talk to it');
  return manifest;
}

const version = revision => (revision?.distributionChannels ?? []).map(c => c.crxVersion)
  .reduce((a, b) => (newer(b, a) ? b : a), '0.0.0');

// Why nothing is due, or undefined when `next` should go up. Throws where a person has to look.
export function hold(status, next) {
  const { publishedItemRevisionStatus: live, submittedItemRevisionStatus: sent } = status;
  assert(!status.takenDown && !status.warned, 'Google warned about the listing or took it down. Read the dashboard');
  assert.equal(live?.state, 'PUBLISHED', 'The listing is not published');
  // One review at a time. A later run sends whatever release is the latest by then.
  if (sent?.state === 'PENDING_REVIEW') return `Google is reviewing ${version(sent)}`;
  // Rejected, cancelled or staged by hand: sending the next release over it would hide it from the owner.
  assert(!sent || sent.state === 'PUBLISHED', `The last submission is ${sent?.state}. Settle it in the dashboard`);
  if (!newer(next, version(live))) return `The Store already has ${version(live)}`;
}

export async function send(zip, next, { publisher, item, token, fetch = globalThis.fetch, wait = delay }) {
  assert(token, 'No Store token');
  assert.match(publisher ?? '', /^[a-f0-9-]{36}$/, 'No publisher ID');
  const name = `v2/publishers/${publisher}/items/${item}`;
  const call = async (method, path, body) => {
    const response = await fetch('https://chromewebstore.googleapis.com/' + path, {
      method, body, redirect: 'error', signal: AbortSignal.timeout(120000), headers: { authorization: 'Bearer ' + token },
    });
    const answer = await response.json().catch(() => ({}));
    assert(response.ok, `The Store answered ${response.status}: ${answer.error?.message ?? 'no reason'}`);
    return answer;
  };
  const status = () => call('GET', name + ':fetchStatus');

  const held = hold(await status(), next);
  if (held) return held + '. Nothing to send';

  // Never blindly repeat an upload or a submission: the next run reads what the Store made of this one.
  const uploaded = await call('POST', 'upload/' + name + ':upload', zip);
  let state = uploaded.uploadState;
  for (let n = 0; /IN_PROGRESS$/.test(state) && n < 30; n++) {
    await wait(10000);
    state = (await status()).lastAsyncUploadState;
  }
  assert.equal(state, 'SUCCEEDED', `The Store did not take the package: ${state}`);
  if (uploaded.crxVersion) assert.equal(uploaded.crxVersion, next, 'The Store read another version');

  // Live as soon as Google approves, with the visibility the dashboard has.
  const sent = await call('POST', name + ':publish', JSON.stringify({ publishType: 'DEFAULT_PUBLISH' }));
  assert(['PENDING_REVIEW', 'PUBLISHED'].includes(sent.state), `Unexpected state after submitting: ${sent.state}`);
  const warnings = (sent.warningInfo?.warnings ?? []).map(w => `\nWarning: ${w.reason}: ${w.description}`);
  return `Sent ${next} to the Chrome Web Store: ${sent.state}${warnings.join('')}`;
}

async function main([command, source, tag, out]) {
  if (command === 'pack') {
    const pinned = JSON.parse(readFileSync(file('onboarding/store-package.json'), 'utf8')).manifest;
    const path = join(source, 'manifest.json');
    const manifest = check(JSON.parse(readFileSync(path, 'utf8')), readFileSync(join(source, 'background.js'), 'utf8'), tag, pinned);
    writeFileSync(path, JSON.stringify(manifest, null, 2));
    execFileSync(process.execPath, [file('scripts/zip-deterministic.mjs'), source, out], { stdio: 'inherit' });
    return `${tag} passes the Store checks`;
  }
  assert.equal(command, 'send', 'Usage: store-upload.mjs pack <folder> <tag> <out.zip> | send <package.zip> <tag>');
  return send(readFileSync(source), tag.slice(1), {
    publisher: process.env.STORE_PUBLISHER, token: process.env.STORE_TOKEN,
    item: readFileSync(file('extension/store-id.txt'), 'utf8').trim(),
  });
}

function report(message) {
  console.log(message);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, message + '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).then(report, error => {
    // One quoted line, so nothing the Store or a package says can become a workflow command.
    report('Store upload stopped: ' + JSON.stringify(error.message.split('\n')[0].slice(0, 300)));
    process.exitCode = 1;
  });
}
