import { cpSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { createHash, createPublicKey } from 'node:crypto';

export function verifyIdentity(id, publicKey, nativeId) {
  const match = publicKey.trim().match(/^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----$/);
  if (!match) throw Error('Use only the public PEM from the Developer Dashboard');
  const key = createPublicKey(publicKey.trim());
  const der = key.export({ type: 'spki', format: 'der' });
  if (key.asymmetricKeyType !== 'rsa' || der.toString('base64') !== match[1].replace(/\s/g, ''))
    throw Error('Expected an RSA public key');
  const computed = createHash('sha256').update(der).digest('hex').slice(0, 32)
    .replace(/./g, digit => String.fromCharCode(97 + parseInt(digit, 16)));
  if (computed !== id) throw Error('The public key does not match the assigned extension ID');
  if (id !== nativeId.trim()) throw Error('Store ID differs from the native host. Hold distribution until a compatible host is tested.');
  return computed;
}

export function storeManifest(manifest) {
  const { key, ...store } = manifest;
  if (!key || store.options_page !== 'guide.html' || store.manifest_version !== 3)
    throw Error('Build the production extension first');
  store.homepage_url = 'https://mmore35.github.io/phantab/';
  store.description = 'Connect phantab on your computer to Chrome so your AI agent can work in the profile you choose.';
  return store;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.length > 2) {
    if (process.argv.length !== 5 || process.argv[2] !== '--verify-id')
      throw Error('Usage: node onboarding/store.mjs --verify-id <extension-id> <public.pem>');
    verifyIdentity(process.argv[3], readFileSync(process.argv[4], 'utf8'), readFileSync('extension/extension-id.txt', 'utf8'));
    console.log('Public key and host ID match. Still test a store install before distribution.');
    process.exit(0);
  }
  const out = 'dist/store';
  const scratch = mkdtempSync(join(tmpdir(), 'phantab-store-'));
  try {
    mkdirSync(out, { recursive: true });
    execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '-p', '.', '--outDir', scratch], { cwd: 'extension' });
    const source = JSON.parse(readFileSync('extension/manifest.json', 'utf8'));
    const manifest = storeManifest(source);
    for (const file of new Set([...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon),
      'reload.html', 'guide.html', 'guide.css', 'guide.js'])) cpSync(join('extension', file), join(scratch, file));
    writeFileSync(join(scratch, 'manifest.json'), JSON.stringify(manifest, null, 2));
    execFileSync(process.execPath, ['scripts/zip-deterministic.mjs', scratch, out + '/phantab-draft.zip'], { stdio: 'inherit' });
    cpSync('extension/icons/icon-128.png', out + '/icon.png');
    cpSync('onboarding/listing.md', out + '/listing.md');
    cpSync('extension/icons/icon-128.png', out + '/icon-128.png');
    cpSync('onboarding/tile.html', out + '/tile.html');
    console.log('Draft only. The service must support the assigned store ID before distribution.');
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
