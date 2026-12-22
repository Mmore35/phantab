// Pure transformation. Never run a package manager or a build with the publisher's token.
import assert from 'node:assert/strict';

export const paths = ['Cargo.toml', 'Cargo.lock', 'extension/package.json', 'extension/package-lock.json',
  'extension/manifest.json', 'extension/src/background.ts', 'CHANGELOG.md'];

export function version(text) {
  const match = text.match(/^\[workspace\.package\]\nversion = "(\d+\.\d+\.\d+)"$/m);
  assert(match, 'Missing workspace version');
  return match[1];
}

export function next(v) {
  assert(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v), 'Expected stable version');
  const n = v.split('.').map(Number);
  n[2]++;
  assert(n.every(i => i <= 65535), 'Choose a new extension version manually');
  return n.join('.');
}

function once(text, before, after) {
  assert.equal(text.split(before).length, 2, 'Missing or ambiguous version field');
  return text.replace(before, () => after);
}

export function prepare(files, from, date) {
  const to = next(from);
  assert.equal(new Date(date).toISOString().slice(0, 10), date);
  const current = version(files['Cargo.toml']);
  assert(current === from || current === to, 'Unexpected workspace version');
  const out = {};
  function bump(path, pattern) {
    out[path] = once(out[path] ?? files[path], pattern.replace('%', current), pattern.replace('%', to));
  }
  bump('Cargo.toml', '[workspace.package]\nversion = "%"');
  for (const name of ['phantab', 'phantab-window', 'phantab-testkit', 'phantab-cdp']) {
    bump('Cargo.lock', `[[package]]\nname = "${name}"\nversion = "%"`);
  }
  for (const path of paths.slice(2, 5)) {
    const data = JSON.parse(files[path]);
    assert.equal(data.version, current);
    data.version = to;
    if (path.endsWith('-lock.json')) {
      assert.equal(data.packages[''].version, current);
      data.packages[''].version = to;
      bump(path, '\n      "version": "%",');
    }
    bump(path, '\n  "version": "%",');
    assert.deepEqual(JSON.parse(out[path]), data);
  }
  bump('extension/src/background.ts', "\nconst CODE_VERSION = '%';\n");
  const heading = `## ${to} (${date})`;
  const log = files['CHANGELOG.md'];
  const headings = log.match(/^## .+$/gm);
  assert.equal(headings?.[0], current === from ? '## Unreleased' : heading, 'Missing release notes');
  assert(headings[1]?.startsWith(`## ${from} (`), 'Previous changelog heading mismatch');
  assert(!headings.slice(1).some(h => h.startsWith(`## ${to} (`) || h === '## Unreleased'));
  const notes = log.slice(log.indexOf(headings[0]) + headings[0].length, log.indexOf(headings[1])).trim();
  assert(/^- \S/m.test(notes) && notes.length < 100000, 'Missing or oversized release notes');
  out['CHANGELOG.md'] = once(log, '\n' + headings[0] + '\n', '\n' + heading + '\n');
  return { files: out, notes, tag: 'v' + to };
}
