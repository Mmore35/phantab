import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { batchDelay, trustedWake, authorize, classify, due, gate, downloads, assets, routineNotes, strictMain, diagnosticOnly, profiles, page, mouseOnly, inputState, transactionsOnly } from './release-policy.mjs';
import { next, prepare, paths } from './prepare-release.mjs';
import { Github, git } from './release-github.mjs';
import { reconcile, waitForBatch } from './reconcile-release.mjs';

const repo = 'Mmore35/phantab';
const bot = 'test-release[bot]';
const owner = 57111855;
const fixer = 42;
const branch = 'auto-release/v0.6.21';
const release = 'v0.6.21';
const input = {
  'Cargo.toml': '[workspace.package]\nversion = "0.6.20"\n',
  'Cargo.lock': ['phantab', 'phantab-window', 'phantab-cdp', 'phantab-testkit', 'unrelated']
    .map(n => `[[package]]\nname = "${n}"\nversion = "0.6.20"\n`).join('\n'),
  'extension/manifest.json': '{\n  "version": "0.6.20",\n  "key": "untouched"\n}',
  'extension/package.json': '{\n  "version": "0.6.20",\n  "private": true\n}',
  'extension/package-lock.json': '{\n  "version": "0.6.20",\n  "packages": { "": {\n      "version": "0.6.20",\n      "private": true }}\n}',
  'extension/src/background.ts': "\nconst CODE_VERSION = '0.6.20';\n",
  'CHANGELOG.md': '# Changes\n\n## Unreleased\n\n### Fixed\n- A fix\n\n## 0.6.20 (2026-12-22)\n',
};
const stamp = '2026-12-22';
const prepared = prepare(input, '0.6.20', stamp);

test('version only the workspace and bridge, exactly once', () => {
  assert.deepEqual(Object.keys(prepared.files).sort(), [...paths].sort());
  assert.deepEqual(prepare(prepared.files, '0.6.20', stamp), prepared);
  assert.equal(prepared.notes, '### Fixed\n- A fix');
  assert.equal(prepared.files['Cargo.lock'].match(/0\.6\.20/g).length, 1);
  assert.equal(next('0.6.99'), '0.6.100');
  assert.throws(() => next('1.2.65535'));
  for (const path of paths) {
    assert.throws(() => prepare({ ...input, [path]: '' }, '0.6.20', stamp));
  }
  assert.throws(() => prepare({ ...input, 'CHANGELOG.md': input['CHANGELOG.md'].replace('- A fix', '') }, '0.6.20', stamp));
});

test('ignore only known support files, bound batching and expedite only actual changes', () => {
  assert.equal(classify(['CHANGELOG.md', 'crates/phantab/tests/verification.rs', 'docs/TESTING.md']), 'skip');
  assert.equal(classify(['docs/INSTALL-MAC.md']), 'owner');
  assert.equal(classify(['scripts/store-test/run.mjs', '.github/workflows/store-test.yml']), 'skip');
  assert.equal(classify([inputState, 'CHANGELOG.md']), 'owner');
  for (const p of ['.github/workflows/release.yml', 'crates/phantab/src/engine/signin_host.rs',
    'Cargo.toml', 'unknown', 'extension/manifest.json', 'scripts/release.sh']) {
    assert.equal(classify([p, inputState], { transactions: true }), 'owner');
  }
  const minutes = (...times) => times.map(m => ({ at: m * 60000 }));
  assert.equal(batchDelay([], 0), 0);
  assert.equal(batchDelay(minutes(0), 0), 1800000);
  assert.equal(batchDelay(minutes(0, 15), 16 * 60000), 29 * 60000);
  assert.equal(batchDelay(minutes(0, 110), 111 * 60000), 9 * 60000);
  assert.equal(batchDelay(minutes(0, 110), 121 * 60000), 0);
  assert.throws(() => batchDelay(minutes(1), 0), /Invalid merge time/);
  assert(!due([], 0, true));
  assert(!due(minutes(0, 15), 44 * 60000));
  assert(due(minutes(0, 15), 45 * 60000));
  assert(due(minutes(0, 110), 120 * 60000));
  assert(due(minutes(0), 0, true));
});

const required = [{ type: 'pull_request', parameters: {
  require_code_owner_review: true, dismiss_stale_reviews_on_push: true,
} }, { type: 'required_status_checks', parameters: {
  strict_required_status_checks_policy: true,
  required_status_checks: ['windows', 'macos'].map(context => ({ context, integration_id: 15368 })),
} }];

test('controls require a decision without starting a batch, even with a routine fix', () => {
  const product = inputState;
  assert.equal(classify([product, 'crates/phantab-cdp/src/page/tests.rs'], { transactions: true }), 'routine');
  for (const path of ['scripts/check.sh', '.github/CODEOWNERS', '.github/workflows/ci.yml',
    '.github/workflows/prepare-release.yml', 'scripts/reconcile-release.mjs', 'scripts/release-policy.mjs']) {
    assert.equal(classify([path, 'README.md']), 'control');
    assert.equal(classify([product, path], { transactions: true }), 'owner');
  }
  strictMain(required);
  for (const key of ['require_code_owner_review', 'dismiss_stale_reviews_on_push']) {
    assert.throws(() => strictMain([{ type: 'pull_request', parameters: { ...required[0].parameters, [key]: false } },
      required[1]]), /code owner review/);
  }
  for (const property of [{ strict_required_status_checks_policy: false }, { required_status_checks: [] }]) {
    assert.throws(() => strictMain([required[0], { ...required[1], parameters: { ...required[1].parameters, ...property } }]));
  }
});

test('only newly added notes under Unreleased Fixed or Performance qualify', () => {
  const text = '## Unreleased\n- Bad\n### Added\n- Other\n### Fixed\n- Real fix\n  Detail\n### Performance\n- Faster\n## 0.6.19\n### Fixed\n- Past\n';
  const add = line => `@@ -0,0 +${line} @@\n+${text.split('\n')[line - 1]}\n`;
  assert(routineNotes(text, add(6) + add(7) + add(9)));
  for (const bad of [2, 4, 12]) {
    assert(!routineNotes(text, add(bad)));
    assert(!routineNotes(text, add(6) + add(bad)));
  }
  assert(!routineNotes(text, add(7)));
  assert(!routineNotes(text, ''));
});

test('mouse transactions never authorize keyboard or confirmation logic changes', () => {
  const source = readFileSync(new URL('../' + inputState, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  const repair = source.replace('self.next += 1;', 'self.next = self.next.wrapping_add(1);');
  const decide = after => classify([inputState, page, 'CHANGELOG.md'],
    { transactions: transactionsOnly(source, after), mouse: true });
  assert.notEqual(repair, source);
  assert.equal(decide(repair), 'routine');
  for (const edit of [repair.replace('impl Keyboard {', 'impl Keyboard {\n    // change key dispatch'),
    repair.replace('pub fn combo_keys', 'pub fn changed_combo_keys'),
    repair.replace('impl Mouse {', 'impl Keyboard {}\nimpl Mouse {'),
    repair.replace('fn move_to(', 'fn move_other('),
    repair.replace('#[cfg(test)]\nmod tests', 'mod tests'), repair + source, repair + '\nextra']) {
    assert.notEqual(edit, repair);
    assert.equal(decide(edit), 'owner');
  }
});

test('mouse repairs cannot carry a passkey, fill guard, handoff or redaction edit', () => {
  const source = readFileSync(new URL('../' + page, import.meta.url), 'utf8').replaceAll('\r\n', '\n');
  const repair = source.replace('settle.ok = r.is_ok();', 'settle.ok = !r.is_err();');
  const passkey = s => s.replace('"enableUI": false', '"enableUI": true');
  const files = [page, 'CHANGELOG.md'];
  const kind = (after, ...extra) => classify([...files, ...extra], { mouse: mouseOnly(source, after) });
  assert.notEqual(repair, source);
  assert.notEqual(passkey(source), source);
  assert.equal(kind(repair), 'routine');
  for (const edit of [passkey(source), passkey(repair), repair + '\nother', repair + source,
    repair.replace('fn mouse_click', 'fn different'), repair.replace('async fn send_mouse', 'pub async fn send_mouse')]) {
    assert.equal(kind(edit), 'owner');
  }
  for (const module of ['marks', 'read', 'recover', 'echo', 'combobox', 'steps', 'follow', 'measure',
    'observe', 'cast', 'record', 'window', 'quiet']) {
    const path = 'crates/phantab/src/engine/' + module + '.rs';
    assert.equal(classify([path, 'CHANGELOG.md']), 'owner');
    assert.equal(kind(repair, path), 'owner');
  }
  assert.equal(kind(repair, 'crates/phantab-cdp/src/events.rs'), 'owner');
});

test('profile diagnostics can be routine but profile access changes cannot', () => {
  const before = 'target\n    /// Explanation\n    fn not_allowed(&self) -> EngineError {\n        error("old")\n    }\nnext';
  const after = before.replace('old', 'new');
  assert.equal(classify([profiles]), 'owner');
  assert.equal(classify([profiles], { diagnostic: diagnosticOnly(before, after) }), 'routine');
  for (const edit of [after.replace('target', 'changed'), after + 'new selection', after.replace('error', 'fn extra'),
    after.replace('EngineError', 'String'), '', after + '\n' + before]) assert(!diagnosticOnly(before, edit));
});

const decision = (body, id = owner, time = stamp) => ({ body, user: { id }, created_at: time, updated_at: time });
test('trusted identities, owner refuses, stale or spoofed evidence and same-second races', () => {
  const pr = { head: { sha: 'head', repo: { full_name: repo } }, base: { repo: { full_name: repo } },
    merged_by: { id: fixer }, user: { id: fixer } };
  const check = (comments, kind = 'owner', reviews = []) => authorize({ pr, comments, reviews, kind, owner, fixer });
  const ok = decision('/release-approve head');
  assert(check([], 'routine'));
  assert(!check([]));
  assert(check([ok]));
  assert(!check([ok, decision('/release-hold head')], 'routine'));
  assert(!check([decision('/release-approve head', 43), decision('/release-approve old')]));
  assert(!check([{ ...ok, updated_at: '2026-12-23' }]));
  assert(!check([{ ...ok, performed_via_github_app: {} }]));
  assert(check([], 'owner', [{ state: 'APPROVED', user: { id: owner }, commit_id: 'head', submitted_at: stamp }]));
  pr.user.id = owner;
  assert(check([], 'routine'));
  assert(!check([]));
  pr.user.id++;
  assert(!check([], 'routine'));
  pr.merged_by.id = owner;
  assert(check([], 'routine'));
  assert(!check([]));
});

test('a green aggregate cannot replace the right jobs at the right commit', () => {
  const run = { head_sha: 'good', path: '.github/workflows/ci.yml', event: 'push', head_branch: 'main',
    head_repository: { full_name: repo }, conclusion: 'success' };
  const spec = { sha: 'good', workflow: 'ci', event: 'push', branch: 'main', repo, jobs: ['windows', 'macos'] };
  const jobs = spec.jobs.map(name => ({ name, head_sha: 'good', conclusion: 'success' }));
  gate(run, jobs, spec);
  for (const fault of [{ head_sha: 'other' }, { path: 'ci.yml' }, { conclusion: 'cancelled' }, { event: 'pull_request' }]) {
    assert.throws(() => gate({ ...run, ...fault }, jobs, spec));
  }
  assert.throws(() => gate(run, [jobs[0]], spec));
  assert.throws(() => gate(run, [jobs[0], { ...jobs[1], conclusion: 'skipped' }], spec));
});

test('disabled controller and explicit pause stop every write', async () => {
  for (const write of [false, true]) {
    const api = new Github(write);
    api.get = async () => ({ state: 'disabled_manually' });
    await assert.rejects(api.mutate('POST', 'never', {}), write ? /Paused/ : /Read-only/);
  }
});

// Isolated real git objects exercise commit attribution, no checkout of candidate code.
test('reconcile from stable through tag, attested draft and a lost publication response', async t => {
  const cwd = process.cwd();
  const dir = mkdtempSync(join(tmpdir(), 'release-test-'));
  process.chdir(dir);
  t.after(() => { process.chdir(cwd); rmSync(dir, { recursive: true, force: true }); });
  const command = (...args) => execFileSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false',
    '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', '-c', 'core.hooksPath=empty-hooks', ...args],
    { encoding: 'utf8', stdio: 'pipe', env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot,
      GIT_AUTHOR_DATE: stamp + 'T00:00Z', GIT_COMMITTER_DATE: stamp + 'T00:00Z' } }).trim();
  command('init', '-b', 'main');
  mkdirSync('extension/src', { recursive: true });
  const commit = (data, ...parents) => {
    for (const [name, content] of Object.entries(data)) writeFileSync(name, content);
    command('add', '.');
    return command('commit-tree', command('write-tree'), ...parents.flatMap(p => ['-p', p]), '-m', 'test');
  };
  const base = commit(input);
  command('tag', 'v0.6.20', base);
  const feature = commit({ 'product.rs': 'change' }, base);
  const main = commit({}, base, feature);
  const head = commit(prepared.files, main);
  const merge = commit({}, main, head);
  const later = commit({ 'product.rs': 'later' }, merge);
  const foreign = commit({ 'product.rs': 'unexpected' }, main);
  const injected = commit({ ...input, 'product.rs': 'change', 'unreviewed.rs': 'not in either parent' }, base, feature);
  const changes = [];
  let tip = main, ref, pr, tag, draft, checked = true, approved = true, moved = false, verified = false;
  let latest = { id: 1, tag_name: 'v0.6.20', body: 'Built from ' + base + ' on two machines' };
  const mainPR = { number: 10, merged: true, merge_commit_sha: main, merged_at: stamp,
    base: { ref: 'main', repo: { full_name: repo } }, head: { sha: feature }, user: { id: 1 }, merged_by: { id: 1 } };
  const object = sha => sha && { object: { sha } };
  const api = {
    async get(path) {
      const values = { 'releases/latest': latest, 'git/ref/tags/v0.6.20': object(base),
        'git/ref/heads/main': object(moved ? later : tip), ['git/ref/tags/' + release]: object(tag),
        ['git/ref/heads/' + branch]: object(ref), 'pulls/10': mainPR, 'pulls/11': pr,
        ['commits/' + head]: { sha: head, author: { login: bot }, parents: [{ sha: main }] } };
      assert(Object.hasOwn(values, path), path);
      return values[path];
    },
    async list(path) {
      if (path === 'rules/branches/main') return required;
      if (path.startsWith('pulls?')) return pr ? [pr] : [];
      if (path === 'commits/' + main + '/pulls') return [mainPR];
      if (path === 'commits/' + merge + '/pulls') return [pr];
      if (path === 'issues/10/comments') return approved ? [decision('/release-approve ' + feature)] : [];
      if (path === 'pulls/10/reviews') return [];
      if (path === 'releases') return draft ? [draft] : [];
      assert.fail(path);
    },
    async checks() { return checked; },
    async verify() { assert(verified, 'Untrusted build'); },
    async mutate(method, path, body) {
      changes.push(path);
      if (path === 'git/trees') { assert.equal(body.tree.length, 7); return { sha: 'tree' }; }
      if (path === 'git/commits') return { sha: head };
      if (path === 'git/refs' && body.ref.startsWith('refs/heads/')) { ref = head; return; }
      if (path === 'pulls') {
        pr = { ...mainPR, merged: false, number: 11, state: 'open', user: { login: bot },
          head: { sha: head, repo: { full_name: repo }, ref: branch } };
        return pr;
      }
      if (path === 'pulls/11/merge') {
        assert.equal(body.sha, head);
        tip = merge;
        Object.assign(pr, { merged: true, state: 'closed', merge_commit_sha: merge, merged_by: { login: bot } });
        return pr;
      }
      if (path === 'git/refs') { assert.equal(body.sha, merge); tag = merge; return; }
      if (path === 'releases/2') {
        assert.equal(body.draft, false);
        latest = { ...draft, ...body };
        throw Error('lost response');
      }
      assert.fail(path);
    },
  };
  const go = (dry = false) => reconcile(api, { tip, bot, fixer, dry, now: Date.parse('2026-12-23') });
  const clock = () => Date.parse(stamp) + 300000;
  const waits = [];
  const timer = async ms => { waits.push(ms); };
  assert(await waitForBatch(api, main, clock, timer));
  assert.deepEqual(waits, [1500000]);
  assert(!await waitForBatch(api, main, clock, async () => { moved = true; }));
  moved = false;
  ref = head;
  assert(await waitForBatch(api, main, clock, timer));
  ref = undefined;
  tip = merge;
  assert(await waitForBatch(api, merge, clock, timer));
  assert.deepEqual(waits, [1500000]);
  tip = later;
  assert(await waitForBatch(api, later, clock, timer));
  assert.deepEqual(waits, [1500000, 1500000]);
  assert.deepEqual(changes, []);
  tip = injected;
  await assert.rejects(go(), /Merge differs from reviewed content/);
  tip = main;
  assert.match(await go(true), /Would open/);
  approved = false;
  assert.match(await go(), /Hold/);
  approved = true;
  moved = true;
  await assert.rejects(go(), /Main moved/);
  moved = false;
  assert.deepEqual(changes, []);
  assert.match(await go(), /Prepared/);
  checked = false;
  assert.match(await go(), /Waiting/);
  checked = true;
  pr.head.sha = foreign;
  await assert.rejects(go(), /branch changed/);
  pr.head.sha = head;
  assert.match(await go(), /Merged/);
  tip = later;
  checked = false;
  assert.match(await go(), /Waiting/);
  checked = true;
  assert.match(await go(), /Tagged/);
  tag = foreign;
  await assert.rejects(go(), /Tag conflict/);
  tag = merge;
  await assert.rejects(go(), /Missing or duplicate/);
  draft = { draft: true, author: { login: 'github-actions[bot]' }, assets: [], name: release, tag_name: release, id: 2,
    body: `Built from ${merge} on macos-arm64 and windows-x64. Hashes beside each file.` };
  await assert.rejects(go(), /missing release assets/);
  draft.assets = downloads.flatMap(n => [n, n + '.sha256']).map((name, id) =>
    ({ id, name, state: 'uploaded', size: 10, digest: 'sha256:' + 'a'.repeat(64) }));
  assert.equal(assets(draft).length, 14);
  await assert.rejects(go(), /Untrusted build/);
  verified = true;
  api.verify = async () => { approved = false; };
  await assert.rejects(go(), /approval changed/);
  approved = true;
  api.verify = async () => { draft.assets[0].id++; };
  await assert.rejects(go(), /Draft changed/);
  api.verify = async () => {};
  await assert.rejects(go(), /lost response/);
  command('tag', release, merge);
  tip = merge;
  assert.match(await go(), /No shipping/);
  assert.equal(changes.filter(p => p === 'releases/2').length, 1);
  assert.equal(git('rev-parse', 'v0.6.21').trim(), merge);
});

test('accept only owner approval notifications and publisher builds from this repository', () => {
  const wake = (event, payload) => trustedWake(event, payload, repo, owner);
  const comment = { user: { id: owner }, body: '/release-approve ' + 'a'.repeat(40) };
  const request = { action: 'created', issue: { pull_request: { url: 'ignored' } }, comment };
  assert(wake('issue_comment', request));
  for (const change of [{ action: 'edited' }, { issue: {} }, { comment: { ...comment, user: { id: fixer } } },
    { comment: { ...comment, performed_via_github_app: {} } }, { comment: { ...comment, body: 'unrelated' } }]) {
    assert(!wake('issue_comment', { ...request, ...change }));
  }
  const ci = '.github/workflows/ci.yml';
  const build = '.github/workflows/release.yml';
  const run = { conclusion: 'success', actor: { id: 372438868 }, head_repository: { full_name: repo },
    event: 'pull_request', path: ci, head_branch: branch };
  const complete = change => wake('workflow_run', { action: 'completed', workflow_run: { ...run, ...change } });
  assert(complete({}));
  assert(complete({ path: build }));
  assert(complete({ event: 'push', head_branch: 'main' }));
  assert(complete({ event: 'push', head_branch: release, path: build }));
  for (const change of [{ actor: { id: owner } }, { head_repository: { full_name: 'fork/phantab' } },
    { head_repository: null }, { conclusion: 'failure' }, { event: 'workflow_dispatch' }, { head_branch: 'main' },
    { head_branch: branch + '/extra' }, { path: '.github/workflows/other.yml' },
    { event: 'push', head_branch: release }, { event: 'push', head_branch: 'main', path: build }]) {
    assert(!complete(change));
  }
  assert(!wake('workflow_run', { action: 'requested', workflow_run: run }));
  for (const event of ['pull_request', 'pull_request_target', 'unknown']) assert(!wake(event, {}));
  for (const event of ['push', 'schedule', 'workflow_dispatch']) assert(wake(event, {}));
});

test('publisher takes only a wake signal and checks out the default branch revision', () => {
  const workflow = readFileSync(new URL('../.github/workflows/prepare-release.yml', import.meta.url), 'utf8');
  assert.doesNotMatch(workflow, /^  (pull_request|pull_request_target):|uses: .*\/(?:cache|download-artifact)@/m);
  const [wake, writer] = workflow.split('\n  reconcile:');
  assert.match(wake, /workflow_run:\n    workflows: \[ci, release\]\n    types: \[completed\]/);
  assert.match(wake, /permissions:\n      contents: read\n    outputs:/);
  assert.match(wake, /node scripts\/reconcile-release.mjs --wake/);
  assert.doesNotMatch(wake, /environment:|secrets\.|concurrency:|--apply/);
  assert.match(writer, /needs\.wake\.outputs\.ready == 'true'/);
  assert.match(writer, /group: phantab-stable/);
  assert.match(writer, /if: steps\.transition\.outputs\.published == 'true'[\s\S]*EXPEDITE: 'false'/);
  assert.doesNotMatch(writer, /github\.event\./);
  for (const job of [wake, writer]) {
    assert.match(job, /ref: \$\{\{ github\.sha \}\}/);
    assert.doesNotMatch(job, /\$\{\{\s*github\.event\./);
  }
  assert.match(workflow, /github.ref == 'refs\/heads\/main'/);
  assert.match(workflow, /environment: phantab-publisher/);
  assert.match(workflow, /persist-credentials: false/);
  assert.match(workflow, /cancel-in-progress: false/);
});
