import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export function render(template, release) {
  const version = release.tag_name;
  if (!/^v\d+\.\d+\.\d+$/.test(version) || release.draft || release.prerelease)
    throw Error('Expected a published stable release');
  const setup = release.assets.some(a => a.name === 'Phantab-Setup.exe');
  const macSetup = release.assets.some(a => a.name === 'Phantab-Setup-macos-arm64.zip');
  const platforms = [
    [setup ? 'Phantab-Setup.exe' : 'phantab-windows-x64-bundle.zip',
      setup ? 'Windows x64 · Setup' : 'Windows x64 · ZIP',
      setup ? 'Open Phantab Setup and choose your Chrome profile. Follow the prompts.'
        : 'Extract all files. Open PowerShell in the extracted phantab-windows-x64 folder. Run <code>powershell -NoProfile -ExecutionPolicy Bypass -File .&#92;install.ps1</code>.'],
    [macSetup ? 'Phantab-Setup-macos-arm64.zip' : 'phantab-macos-arm64-bundle.zip',
      macSetup ? 'Mac · Apple silicon Setup' : 'Mac · Apple silicon ZIP',
      macSetup ? 'Unzip the file, open Phantab Setup and choose your Chrome profile. Follow the prompts.' :
      'Unzip the download. Open Terminal in the phantab-macos-arm64 folder and run <code>bash install.sh</code>.'],
  ];
  let links = '', instructions = '';
  for (const [name, label, directions] of platforms) {
    const asset = release.assets.find(a => a.name === name);
    if (!/^sha256:[0-9a-f]{64}$/.test(asset?.digest) || !Number.isSafeInteger(asset.size) || asset.size <= 0)
      throw Error('Missing verified release metadata for ' + name);
    const hash = asset.digest.slice(7);
    const url = 'https://github.com/Mmore35/phantab/releases/download/' + version + '/' + name;
    links += '<a class="button' + (links ? ' secondary' : '') + '" href="' + url + '">↓ ' + label + '</a>';
    instructions += '<details><summary>' + label + '</summary><p>Check the original download on this device before opening it. Nothing is uploaded.</p>' +
      '<label>Choose ' + name + ' <input type="file" data-bytes="' + asset.size + '" data-hash="' + hash + '"></label>' +
      '<output aria-live="polite"></output><small>SHA-256 <code>' + hash + '</code></small><p>' + directions + '</p></details>';
  }
  return template.replace('{{links}}', links).replace('{{instructions}}', instructions).replace('{{version}}', version);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const release = process.argv[2] ? JSON.parse(readFileSync(process.argv[2], 'utf8'))
    : await fetch('https://api.github.com/repos/Mmore35/phantab/releases/latest').then(r => {
      if (!r.ok) throw Error('Release lookup failed: ' + r.status);
      return r.json();
    });
  const out = 'dist/site';
  const page = render(readFileSync('onboarding/index.html', 'utf8'), release);
  mkdirSync(join(out, 'icons'), { recursive: true });
  for (const file of ['guide.html', 'guide.css', 'guide.js', 'icons/icon-48.png'])
    copyFileSync(join('extension', file), join(out, file));
  for (const file of ['privacy.html', 'verify.js']) copyFileSync(join('onboarding', file), join(out, file));
  copyFileSync('docs/images/phantab-banner.png', join(out, 'banner.png'));
  writeFileSync(join(out, 'index.html'), page);
  console.log('Local website built for ' + release.tag_name);
}
