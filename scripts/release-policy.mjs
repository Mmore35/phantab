import assert from 'node:assert/strict';

// Only known non-distribution paths can disappear from the release clock.
// Reconsider this list if packaging changes. README files inside packages may ship.
const support = /^(?:docs\/(?!INSTALL-(?:MAC|WINDOWS)\.md$)|bench\/|trials\/|crates\/[^/]+\/tests\/|crates\/phantab\/src\/engine\/tests(?:\.rs$|\/)|extension\/test\/|scripts\/store-test\/|scripts\/(?:security-tests\.txt|check\.sh|(?:prepare-release|reconcile-release|release-policy|release-github)(?:\.test)?\.mjs)$|\.github\/(?:CODEOWNERS|workflows\/(?:ci|store-test|prepare-release)\.yml)$|(?:README|CONTRIBUTING|CHANGELOG|SECURITY|onboarding\/README)\.md$)/;
// Only the narrow routine surface is delegated. Identity, permissions, interfaces,
// installer, updater and release tooling always need a revision-bound owner decision.
const routine = /^crates\/phantab\/src\/engine\/(?:combobox|follow|measure|read|steps|echo|marks|quiet|observe)\.rs$/;

export function classify(paths) {
  const shipped = paths.filter(path => !support.test(path));
  if (!shipped.length) return 'skip';
  return shipped.every(path => routine.test(path)) ? 'routine' : 'owner';
}

export function due(changes, now, expedite) {
  if (!changes.length) return false;
  assert(changes.every(c => Number.isFinite(c.at) && c.at <= now), 'Invalid merge time');
  const times = changes.map(c => c.at);
  return expedite || now >= Math.min(Math.min(...times) + 7200000, Math.max(...times) + 1800000);
}

// The reviewer posts a standalone decision on the PR. No quotes, branch labels,
// author-supplied instructions, edited comments or approval for an earlier revision.
export function authorize({ pr, kind, comments, reviews, owner, fixer }) {
  const sha = pr.head.sha;
  const decisions = comments.filter(c => c.user.id === owner && !c.performed_via_github_app)
    .map(c => ({ text: c.body.trim(), time: c.updated_at, edited: c.created_at !== c.updated_at }))
    .filter(c => [`/release-approve ${sha}`, `/release-hold ${sha}`].includes(c.text));
  for (const r of reviews) {
    if (r.user.id === owner && r.commit_id === sha && ['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)) {
      decisions.push({ text: r.state, time: r.submitted_at });
    }
  }
  const last = decisions.sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
  if (last.length) {
    const yes = d => !d.edited && (d.text === 'APPROVED' || d.text === `/release-approve ${sha}`);
    return last.filter(d => d.time === last[0].time).every(yes);
  }
  // The designated fix-only account can land tested fixes, never feature or security approvals.
  const trusted = pr.merged_by.id === owner ||
    (Number.isSafeInteger(fixer) && fixer > 0 && pr.user.id === fixer && pr.merged_by.id === fixer);
  return kind === 'routine' && trusted && pr.head.repo?.full_name === pr.base.repo.full_name;
}

export function gate(run, jobs, expected) {
  assert(run && run.head_sha === expected.sha && run.path === '.github/workflows/' + expected.workflow + '.yml'
    && run.event === expected.event && run.head_branch === expected.branch &&
    run.head_repository?.full_name === expected.repo, 'Wrong workflow revision or source');
  assert.equal(run.conclusion, 'success', 'Workflow is pending or failed');
  for (const name of expected.jobs) {
    const matches = jobs.filter(j => j.name === name);
    assert(matches.length === 1 && matches[0].conclusion === 'success' && matches[0].head_sha === expected.sha,
      `Missing successful ${name} job on ${expected.sha}`);
  }
}

export const downloads = ['Phantab-Setup.exe', 'Phantab-Setup-macos-arm64.zip', 'extension.zip',
  'phantab-windows-x64.exe', 'phantab-macos-arm64', 'phantab-macos-arm64-bundle.zip', 'phantab-windows-x64-bundle.zip'];

export function assets(release) {
  const names = [...downloads, ...downloads.map(n => n + '.sha256')].sort();
  assert.deepEqual(release.assets.map(a => a.name).sort(), names, 'Unexpected or missing release assets');
  for (const a of release.assets) {
    assert(a.state === 'uploaded' && a.size > 0 && a.size <= 300000000 && /^sha256:[a-f0-9]{64}$/.test(a.digest));
  }
  return release.assets.map(a => [a.name, a.id, a.digest]).sort();
}
