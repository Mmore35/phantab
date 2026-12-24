// One transition per invocation. The PR, merge, tag, build and draft are the journal.
// Read git objects as data. Never check out or execute a candidate branch.
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { Github, git, history, workflow } from './release-github.mjs';
import { batchDelay, trustedWake, classify, due, authorize, assets, routineNotes, strictMain, profiles, diagnosticOnly, page, mouseOnly, inputState, transactionsOnly } from './release-policy.mjs';
import { paths, next, prepare, version } from './prepare-release.mjs';

const builds = ['build (windows-2025, windows-x64)', 'build (macos-26, macos-arm64)'];
const platforms = ['windows', 'macos'];
const repo = 'Mmore35/phantab';
const owner = 57111855;
const field = (sha, path) => git('show', sha + ':' + path);
const files = sha => Object.fromEntries(paths.map(p => [p, field(sha, p)]));
const date = at => new Date(at).toISOString().slice(0, 10);
const tagRef = tag => 'git/ref/tags/' + tag;
const branchRef = branch => 'git/ref/heads/' + branch;
const stable = async api => {
  const latest = await api.get('releases/latest');
  assert(!latest.draft && !latest.prerelease && /^v\d+\.\d+\.\d+$/.test(latest.tag_name));
  const ref = await api.get(tagRef(latest.tag_name));
  const sha = git('rev-parse', 'refs/tags/' + latest.tag_name + '^{commit}').trim();
  assert.equal(ref.object.sha, git('rev-parse', 'refs/tags/' + latest.tag_name).trim(), 'Tag drift');
  assert.equal(version(field(sha, 'Cargo.toml')), latest.tag_name.slice(1));
  assert(latest.body.includes('Built from ' + sha + ' '), 'Latest release provenance mismatch');
  return { sha, from: latest.tag_name.slice(1), id: latest.id };
};

async function pull(api, commit) {
  assert(commit.head, 'Unexplained direct change on main ' + commit.sha);
  // A merge can contain content absent from both parents. Only a clean merge
  // of the reviewed head onto this exact base establishes what was authorized.
  assert.equal(git('merge-tree', '--write-tree', commit.parent, commit.head).trim(),
    git('rev-parse', commit.sha + '^{tree}').trim(), 'Merge differs from reviewed content');
  const matches = (await api.list('commits/' + commit.sha + '/pulls'))
    .filter(p => p.merge_commit_sha === commit.sha && p.base.ref === 'main' && p.merged_at);
  assert.equal(matches.length, 1, 'Cannot attribute ' + commit.sha);
  const pr = await api.get('pulls/' + matches[0].number);
  assert(pr.merged && pr.base.repo.full_name === repo && pr.base.ref === 'main' &&
    pr.merge_commit_sha === commit.sha && pr.head.sha === commit.head, 'PR revision changed');
  return pr;
}

async function approvals(api, changes, fixer) {
  for (const c of changes) {
    const pr = await pull(api, c);
    const comments = await api.list(`issues/${pr.number}/comments`);
    const reviews = await api.list(`pulls/${pr.number}/reviews`);
    if (!authorize({ pr, kind: c.kind, comments, reviews, owner, fixer })) {
      return `Hold #${pr.number} for owner review at ${pr.head.sha}`;
    }
  }
}

function checkVersionCommit(data, base, prepared) {
  assert.equal(data.parents[0].sha, base);
  const actual = git('diff', '--no-renames', '--name-only', '-z', base, data.sha).split('\0').filter(Boolean);
  assert.deepEqual(actual.sort(), [...paths].sort());
  for (const path of paths) {
    assert(field(data.sha, path) === prepared.files[path], 'Unexpected changes to ' + path);
    assert(git('ls-tree', data.sha, '--', path).startsWith('100644 blob '), 'Unexpected file mode');
  }
}

async function candidate(api, base, branch, prepared, previous) {
  const tree = await api.mutate('POST', 'git/trees', {
    base_tree: git('rev-parse', base + '^{tree}').trim(),
    tree: paths.map(path => ({ path, mode: '100644', type: 'blob', content: prepared.files[path] })),
  });
  const commit = await api.mutate('POST', 'git/commits', {
    message: 'Prepare Phantab ' + prepared.tag, tree: tree.sha, parents: previous ? [base, previous] : [base],
  });
  if (previous) await api.mutate('PATCH', 'git/refs/heads/' + branch, { sha: commit.sha, force: false });
  else await api.mutate('POST', 'git/refs', { ref: 'refs/heads/' + branch, sha: commit.sha });
  return commit.sha;
}

async function stage(api, ctx) {
  const { branch, base, prepared, bot, dry, recheck } = ctx;
  const prs = await api.list('pulls?state=all&base=main&head=' + encodeURIComponent('Mmore35:' + branch));
  assert(prs.length <= 1, 'Ambiguous release PR');
  const [pr] = prs;
  if (pr) assert(pr.state === 'open' && !pr.draft && pr.user.login === bot && pr.head.repo?.full_name === repo,
    'Closed, merged, draft or foreign release PR');
  const ref = await api.get(branchRef(branch), true);
  let sha = ref?.object.sha;
  if (pr) assert.equal(pr.head.sha, sha, 'Release branch changed');
  if (sha) {
    const data = await api.get('commits/' + sha);
    assert.equal(data.author?.login, bot, 'Unexpected release branch author');
    const old = data.parents[0].sha;
    git('merge-base', '--is-ancestor', old, base);
    const original = prepare(files(old), ctx.from, date(Number(git('show', '-s', '--format=%ct', old)) * 1000));
    checkVersionCommit(data, old, original);
    if (old !== base) {
      if (dry) return 'Would refresh ' + branch;
      await recheck();
      await candidate(api, base, branch, prepared, sha);
      return 'Refreshed stale candidate. Wait for checks.';
    }
  }
  if (!pr) {
    if (dry) return 'Would open ' + branch;
    await recheck();
    if (!sha) sha = await candidate(api, base, branch, prepared);
    await recheck();
    const opened = await api.mutate('POST', 'pulls', { base: 'main', head: branch,
      title: 'Release Phantab ' + prepared.tag, body: 'Version metadata only. Release notes are in CHANGELOG.md. Both platform gates and both bundle builds must pass.' });
    assert.equal(opened.head.sha, sha);
    return 'Prepared #' + opened.number;
  }
  if (!await api.checks(sha, branch, 'pull_request', 'ci', platforms) ||
      !await api.checks(sha, branch, 'pull_request', 'release', builds)) return 'Waiting for PR checks';
  if (dry) return 'Would merge #' + pr.number;
  await recheck();
  assert(!await api.get(tagRef(prepared.tag), true), 'Release tag appeared');
  const result = await api.mutate('PUT', 'pulls/' + pr.number + '/merge', { sha, merge_method: 'merge' });
  assert(result.merged, 'Release PR was not merged');
  return 'Merged #' + pr.number + '. Wait for main CI.';
}

async function ship(api, ctx, commit) {
  const { bot, branch, base, prepared, dry, recheck } = ctx;
  const { sha, head } = commit;
  const { tag, notes } = prepared;
  const pr = await pull(api, commit);
  assert(pr.user.login === bot && pr.merged_by.login === bot && pr.head.ref === branch &&
    pr.head.repo?.full_name === repo, 'Manual release in progress');
  checkVersionCommit(await api.get('commits/' + head), base, prepared);
  assert.equal(git('rev-parse', head + '^{tree}'), git('rev-parse', sha + '^{tree}'), 'Merge tree changed');
  if (!await api.checks(head, branch, 'pull_request', 'ci', platforms) ||
      !await api.checks(head, branch, 'pull_request', 'release', builds) ||
      !await api.checks(sha, 'main', 'push', 'ci', platforms)) return 'Waiting for exact release checks';
  const ref = await api.get(tagRef(tag), true);
  const existing = async () => (await api.list('releases')).filter(r => r.tag_name === tag);
  if (!ref) {
    assert.equal((await existing()).length, 0, 'Conflicting release');
    if (dry) return 'Would tag ' + sha;
    await recheck();
    await api.mutate('POST', 'git/refs', { ref: 'refs/tags/' + tag, sha });
    return 'Tagged ' + tag;
  }
  assert.equal(ref.object.sha, sha, 'Tag conflict');
  if (!await api.checks(sha, tag, 'push', 'release', [...builds, 'draft'], bot)) return 'Waiting for tag build ' + tag;
  const draft = async () => {
    const releases = await existing();
    assert.equal(releases.length, 1, 'Missing or duplicate draft');
    const [r] = releases;
    assert(r.draft && !r.prerelease && r.author.login === 'github-actions[bot]' && r.name === tag &&
      ['macos-arm64 and windows-x64', 'windows-x64 and macos-arm64'].some(platforms =>
        r.body === `Built from ${sha} on ${platforms}. Hashes beside each file.`), 'Unexpected draft');
    return r;
  };
  if (dry && !(await existing()).length) return 'Tag checks passed. Draft may be hidden from this read-only token.';
  const release = await draft();
  const before = assets(release);
  await api.verify(release, sha);
  if (dry) return 'Verified draft ' + tag;
  await recheck();
  const checked = await draft();
  assert.equal(checked.id, release.id);
  assert.deepEqual(assets(checked), before, 'Draft changed');
  assert.equal((await api.get(tagRef(tag))).object.sha, sha);
  await api.mutate('PATCH', 'releases/' + release.id,
    { draft: false, prerelease: false, make_latest: 'true', body: release.body + '\n\n' + notes });
  const live = await api.get('releases/latest');
  assert(!live.draft && !live.prerelease && live.id === release.id && live.tag_name === tag);
  assert.deepEqual(assets(live), before);
  return 'Published and verified ' + tag;
}

async function pending(api, tip) {
  const last = await stable(api);
  const { from } = last;
  const commits = history(last.sha, tip);
  const tag = 'v' + next(from);
  const index = commits.findIndex(c => c.paths.includes('Cargo.toml') && version(field(c.sha, 'Cargo.toml')) !== from);
  const commit = commits[index];
  const base = commit?.parent ?? tip;
  const range = commit ? commits.slice(0, index) : commits;
  const changes = range.map(c => {
    const limited = (path, check) => c.paths.includes(path) &&
      git('ls-tree', c.parent, '--', path).startsWith('100644 blob ') &&
      git('ls-tree', c.sha, '--', path).startsWith('100644 blob ') &&
      check(field(c.parent, path), field(c.sha, path));
    let kind = classify(c.paths, {
      diagnostic: limited(profiles, diagnosticOnly),
      mouse: limited(page, mouseOnly),
      transactions: limited(inputState, transactionsOnly),
    });
    if (kind === 'routine') {
      // A changelog can narrow automation, never grant authority. A new feature,
      // missing entry or unclassified note requires explicit owner approval.
      const patch = git('diff', '-U0', c.parent, c.sha, '--', 'CHANGELOG.md');
      if (!routineNotes(field(c.sha, 'CHANGELOG.md'), patch)) kind = 'owner';
    }
    return { ...c, kind };
  }).filter(c => c.kind !== 'skip');
  const shipped = changes.filter(c => c.kind !== 'control');
  // Once a version has merged, later products have their own batching deadline.
  // Detailed approval checks still run against the next published base.
  const queued = commit ? commits.slice(index + 1).filter(c =>
    !['skip', 'control'].includes(classify(c.paths))) : [];
  return { last, from, tag, commit, base, range, changes, shipped, queued };
}

// A push can be the only event for a batch. Wait once without an App token
// or the writer lock. A later main push has its own timer and supersedes this one.
export async function waitForBatch(api, tip, now = Date.now, wait = delay) {
  const { tag, commit, shipped, queued } = await pending(api, tip);
  const ms = batchDelay(commit ? queued : shipped, now());
  if (ms && (commit || !await api.get(branchRef('auto-release/' + tag), true))) await wait(ms);
  return (await api.get(branchRef('main'))).object.sha === tip;
}

export async function reconcile(api, { tip, bot, fixer, dry = true, now = Date.now(), expedite = false }) {
  const { last, from, tag, commit, base, range, changes, shipped } = await pending(api, tip);
  if (!shipped.length && !commit) return 'No shipping changes since v' + from;
  assert(shipped.length, 'Manual version change');
  if (!commit && !due(shipped, now, expedite) && !await api.get(branchRef('auto-release/' + tag), true)) {
    return 'Batching since ' + new Date(shipped[0].at).toISOString();
  }
  const hold = await approvals(api, changes, fixer);
  if (hold) return hold;
  assert(/^[a-z0-9-]+\[bot\]$/.test(bot), 'Missing release identity');
  const prepared = prepare(files(base), from, date(range.at(-1).at));
  const branch = 'auto-release/' + tag;
  const recheck = async () => {
    assert(!dry);
    assert.equal((await api.get(branchRef('main'))).object.sha, tip, 'Main moved');
    assert.deepEqual(await stable(api), last, 'Stable release changed');
    assert.equal(await approvals(api, changes, fixer), undefined, 'Release approval changed');
    strictMain(await api.list('rules/branches/main'));
  };
  const ctx = { base, branch, prepared, from, bot, dry, recheck };
  if (commit) return ship(api, ctx, commit);
  assert(!await api.get(tagRef(tag), true), 'Reserved version already tagged');
  return stage(api, ctx);
}

function report(message) {
  console.log(message);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, message + '\n');
}

async function main() {
  const env = process.env;
  const write = process.argv[2] === '--apply';
  const api = new Github(write);
  if (process.argv[2] === '--wake') {
    const payload = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
    if (!trustedWake(env.GITHUB_EVENT_NAME, payload, repo, owner)) return;
    if (env.GITHUB_EVENT_NAME === 'push' && env.RELEASE_ENABLED === 'true' &&
        !await waitForBatch(api, env.GITHUB_SHA)) return;
    appendFileSync(env.GITHUB_OUTPUT, 'ready=true\n');
    return;
  }
  if (write) {
    assert(env.GITHUB_REPOSITORY === repo && env.GITHUB_REF === 'refs/heads/main' &&
      env.GITHUB_WORKFLOW_REF === repo + '/.github/workflows/' + workflow + '@refs/heads/main' &&
      env.RELEASE_ENABLED === 'true' && env.GITHUB_SHA === git('rev-parse', 'HEAD').trim());
    assert(trustedWake(env.GITHUB_EVENT_NAME, JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')), repo, owner),
      'Unexpected release wake');
    if (env.GITHUB_EVENT_NAME !== 'workflow_dispatch') {
      const previous = (await api.get(`actions/workflows/${workflow}/runs?branch=main&status=completed&per_page=100`)).workflow_runs
        .filter(r => r.conclusion !== 'skipped').slice(0, 3);
      assert(previous.length < 3 || !previous.every(r => r.conclusion === 'failure' && r.head_sha === env.GITHUB_SHA),
        'Three failed attempts. Inspect the release and dispatch manually to resume.');
    }
  }
  const expedite = env.EXPEDITE === 'true' && env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
    env.GITHUB_ACTOR_ID === String(owner) && env.GITHUB_TRIGGERING_ACTOR === env.GITHUB_ACTOR;
  const result = await reconcile(api, { tip: git('rev-parse', 'HEAD').trim(), bot: env.RELEASE_BOT,
    fixer: Number(env.FIXER_ID), dry: !write, expedite });
  report(result);
  if (write && result.startsWith('Published and verified ')) appendFileSync(env.GITHUB_OUTPUT, 'published=true\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    // Never copy candidate content or CLI stderr to workflow commands.
    report('Release stopped. Inspect the exact revision, resolve the hold, then dispatch again.');
    console.error(JSON.stringify(error.message.split('\n')[0].slice(0, 240)));
    process.exitCode = 1;
  });
}
