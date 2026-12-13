import { cpSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export function storeManifest(manifest) {
  const { key, ...store } = manifest;
  if (!key || store.options_page !== 'guide.html' || store.manifest_version !== 3)
    throw Error('Build the production extension first');
  store.description = 'Connect phantab on your computer to Chrome so your AI agent can work in the profile you choose.';
  return store;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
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
